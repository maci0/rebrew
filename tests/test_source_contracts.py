"""Source contract contradictions are independent of matching object bytes."""

from pathlib import Path
from typing import Any, override
from unittest.mock import patch

import pytest
from cli_json import cli_payload
from hash_seeds import outputs_for_project
from tree_snapshot import snapshot, snapshot_with_stat

from rebrew.config import ProjectConfig
from rebrew.metadata.bindings import SourceRefusal
from rebrew.metadata.functions import record_function_identity
from rebrew.source.contracts import audit_contracts, contract_contexts, reconcile_contract
from rebrew.source.rename_ops import RenameError


def _project(tmp_path: Path) -> ProjectConfig:
    source = tmp_path / "src"
    source.mkdir()
    (source / "api.h").write_text("#ifndef API_H\n#define API_H\n#endif\n")
    (source / "owner.c").write_text("int queue(int id) { return id; }\n")
    (source / "user.c").write_text(
        "extern void queue(int value);\nint wrapper(void) { queue(1); return 0; }\n"
    )
    cfg = ProjectConfig(root=tmp_path, reversed_dir=source, module="GAME")
    for filename, name, va in [("owner.c", "queue", 0x401000), ("user.c", "wrapper", 0x401100)]:
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=va,
            file=f"src/{filename}",
            name=name,
            symbol=f"_{name}",
            kind="FUNCTION",
            size=8,
        )
    return cfg


class TestContracts:
    def test_site_rows_are_independent_of_findings_and_each_other(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        src = cfg.reversed_dir
        (src / "api.h").write_text("extern void queue(int value);\n")
        (src / "owner.c").write_text(
            '#include "api.h"\nstatic int queue(int value) { return value; }\n'
        )
        (src / "user.c").write_text('#include "api.h"\nint wrapper(void) { return 0; }\n')
        report = audit_contracts(cfg, name="queue")
        rows = [row for row in report["sites"] if row["file"] == str(src / "api.h")]
        assert len(rows) == 2
        assert {row["context"] for row in rows} == {str(src / f) for f in ("owner.c", "user.c")}
        assert list(rows[0]) == [
            "name",
            "kind",
            "file",
            "context",
            "line",
            "start",
            "end",
            "prototype",
            "key",
            "definition",
            "static",
            "conditional",
        ]
        owner = next(row for row in rows if row["context"] == str(src / "owner.c"))
        views = [row for f in report["findings"] for row in f["sites"] if row == owner]
        assert len(views) == 2
        views[0]["name"] = "edited"
        assert views[1] == owner
        owner.clear()
        assert views[1]["name"] == "queue"
        assert sum(bool(row) for row in rows) == 1

    def test_reports_equivalent_visible_header_declarations(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        source = cfg.reversed_dir / "user.c"
        header = cfg.reversed_dir / "api.h"
        header.write_text("int queue(int value);\nextern int counter;\n")
        source.write_text(
            '#include "api.h"\nextern int queue(int id);\n'
            "extern int counter;\nint wrapper(void) { return queue(counter); }\n"
        )
        report = audit_contracts(cfg)
        assert [(row["name"], row["header"]) for row in report["header_duplicates"]] == [
            ("queue", str(header)),
            ("counter", str(header)),
        ]
        header.write_text("int queue(long value);\nextern int counter;\n")
        report = audit_contracts(cfg)
        assert [row["name"] for row in report["header_duplicates"]] == ["counter"]
        source.write_text(
            'extern int counter;\n#include "api.h"\nint wrapper(void) { return counter; }\n'
        )
        report = audit_contracts(cfg)
        assert report["header_duplicates"] == []

    def test_msvc_context_searches_nested_parent_directories(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        source = cfg.reversed_dir / "user.c"
        nested = cfg.reversed_dir / "nested"
        sdk = tmp_path / "sdk"
        nested.mkdir()
        sdk.mkdir()
        source.write_text('#include "nested/top.h"\n')
        (nested / "top.h").write_text("#include <mid.h>\n")
        (sdk / "mid.h").write_text('#include "target.h"\n')
        (nested / "target.h").write_text("int chosen;\n")
        (cfg.reversed_dir / "target.h").write_text("int wrong;\n")
        cfg.base_cflags = f'/I"{sdk}"'
        contexts, unknown = contract_contexts(cfg, selected_sources={source.resolve()})
        assert not unknown
        assert (nested / "target.h").resolve() in contexts
        assert (cfg.reversed_dir / "target.h").resolve() not in contexts

    def test_unknown_compiler_keeps_include_order_unknown(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        cfg.compiler_profile = "unknown-compiler"
        _, unknown = contract_contexts(cfg)
        assert any("unknown compiler profile" in item["reason"] for item in unknown)

    def test_a_refused_stored_source_stops_the_audit(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        source = cfg.reversed_dir / "owner.c"
        source.write_text("/* STATUS: EXACT */\n" + source.read_text())
        with pytest.raises(SourceRefusal, match="STATUS is not a source field"):
            audit_contracts(cfg)

    @pytest.mark.parametrize("name", [None, "queue", "g"])
    def test_shared_header_is_extracted_once_with_each_context_preserved(
        self, tmp_path: Path, name: str | None
    ) -> None:
        import rebrew.source.contracts as contracts

        cfg = _project(tmp_path)
        header = cfg.reversed_dir / "api.h"
        header.write_text("int queue(int value);\nextern int g;\n")
        units = [cfg.reversed_dir / filename for filename in ("owner.c", "user.c")]
        for source in units:
            source.write_text('#include "api.h"\n' + source.read_text())
        with (
            patch.object(contracts, "_functions", wraps=contracts._functions) as functions,
            patch.object(
                contracts, "find_extern_variables", wraps=contracts.find_extern_variables
            ) as variables,
            patch.object(
                contracts,
                "non_external_function_declarations",
                wraps=contracts.non_external_function_declarations,
            ) as non_external,
        ):
            report = audit_contracts(cfg, name=name)
        assert sum(call.args[0] == header for call in functions.call_args_list) == 1
        assert sum(call.args[0] == header.read_text() for call in variables.call_args_list) == 1
        if name is not None:
            assert (
                sum(
                    call.args[0].data == header.read_bytes() for call in non_external.call_args_list
                )
                == 1
            )
        for symbol in ("queue", "g") if name is None else (name,):
            assert {
                site["context"]
                for site in report["sites"]
                if site["file"] == str(header) and site["name"] == symbol
            } == {str(source) for source in units}
        assert [finding["differences"] for finding in report["findings"]] == (
            [["return_value_type"]] if name != "g" else []
        )
        assert len(report["calls"]) == (0 if name == "g" else 1)

    @pytest.mark.parametrize("shared", [True, False])
    def test_nested_context_uses_the_compilers_shared_include_root(
        self, tmp_path: Path, shared: bool
    ) -> None:
        cfg = _project(tmp_path)
        cfg.shared_dir = cfg.reversed_dir if shared else None
        nested = cfg.reversed_dir / "nested"
        nested.mkdir()
        source = nested / "nested.c"
        source.write_text('#include "api.h"\nint nested(void) { return 1; }\n')
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x401200,
            file="src/nested/nested.c",
            name="nested",
            symbol="_nested",
            kind="FUNCTION",
            size=8,
        )
        contexts, unknown = contract_contexts(cfg, selected_sources={source.resolve()})
        header = (cfg.reversed_dir / "api.h").resolve()
        if shared:
            assert not unknown
            assert contexts[header] == {source}
        else:
            assert header not in contexts
            assert unknown[0]["missing"] == ["api.h"]

    def test_return_mismatch_and_return_use_are_independent(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "other.c").write_text(
            "int queue(int q); int consume(void) { return queue(3); }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert report["findings"][0]["differences"] == ["return_value_type"]
        assert {call["return_used"] for call in report["calls"]} == {False, True}
        assert not report["verdicts_changed"] and not report["preprocessed"]

    def test_unmarked_globals_do_not_hide_behind_marked_types(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "one.c").write_text("extern int g;\n")
        (cfg.reversed_dir / "two.c").write_text("extern char *g;\n")
        findings = audit_contracts(cfg, name="g")["findings"]
        assert findings[0]["differences"] == ["pointer_value"]
        assert len(findings[0]["sites"]) == 2

    def test_opaque_pointer_views_are_reported_separately(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "one.c").write_text("extern struct Opaque *g;\n")
        (cfg.reversed_dir / "two.c").write_text("extern void *g;\n")
        report = audit_contracts(cfg, name="g")
        assert report["findings"][0]["severity"] == "review"
        assert report["findings"][0]["differences"] == ["pointer_view"]

    def test_static_definitions_in_distinct_units_are_independent(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "one.c").write_text("static int f(void) { return 1; }\n")
        (cfg.reversed_dir / "two.c").write_text("static void f(int x) {}\n")
        assert not audit_contracts(cfg, name="f")["findings"]

    def test_foreign_target_providers_do_not_participate(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "foreign.c").write_text("void queue(char *x) {}\n")
        record_function_identity(
            cfg.metadata_dir,
            module="OTHER",
            va=0x501000,
            file="src/foreign.c",
            name="queue",
            symbol="_queue",
            kind="FUNCTION",
            size=8,
        )
        report = audit_contracts(cfg, name="queue")
        # Exact GAME sites: ``all(not foreign)`` passes vacuously with no sites.
        assert [site["file"] for site in report["sites"]] == [
            str(cfg.reversed_dir / "owner.c"),
            str(cfg.reversed_dir / "user.c"),
        ]

    def test_selected_sources_filter_still_excludes_foreign(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "foreign.c").write_text("void queue(char *x) {}\n")
        record_function_identity(
            cfg.metadata_dir,
            module="OTHER",
            va=0x501000,
            file="src/foreign.c",
            name="queue",
            symbol="_queue",
            kind="FUNCTION",
            size=8,
        )
        owner = cfg.reversed_dir / "owner.c"
        foreign = cfg.reversed_dir / "foreign.c"
        contexts, _unknown = contract_contexts(
            cfg, selected_sources={owner.resolve(), foreign.resolve()}
        )
        assert owner.resolve() in contexts
        assert foreign.resolve() not in contexts

    def test_header_declaration_is_attributed_to_each_real_context(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "api.h").write_text("int queue(int id);\n")
        (cfg.reversed_dir / "user.c").write_text(
            '#include "api.h"\nint wrapper(void) { return queue(1); }\n'
        )
        assert any(
            site["file"].endswith("api.h") and site["context"].endswith("user.c")
            for site in audit_contracts(cfg, name="queue")["sites"]
        )


class TestContractReconciliation:
    def test_verified_reconcile_rolls_back_header_and_callers(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text("[targets.game]\n")
        inputs = [cfg.reversed_dir / name for name in ("owner.c", "api.h", "user.c")]
        original = [path.read_bytes() for path in inputs]
        args = [cfg], "queue", Path("src/api.h"), "int queue(int value)"
        preview = reconcile_contract(*args, dry_run=True, verify=True)
        key = inputs[0], "game", 0x401000
        with (
            patch(
                "rebrew.source.rewrite_gate._measure",
                side_effect=[{key: {"status": "EXACT"}}, {key: {"status": "RELOC"}}],
            ),
            pytest.raises(ValueError, match="native verification changed"),
        ):
            reconcile_contract(*args, expected_digest=preview["input_digest"], verify=True)
        assert [path.read_bytes() for path in inputs] == original

    def test_preview_no_write_apply_preserves_parameter_names_and_metadata(
        self, tmp_path: Path
    ) -> None:
        cfg = _project(tmp_path)
        before = snapshot_with_stat(tmp_path)
        preview = reconcile_contract(
            [cfg], "queue", Path("src/api.h"), "int queue(int value)", dry_run=True
        )
        assert before == snapshot_with_stat(tmp_path)
        assert preview["verification_required"] and len(preview["calls"]) == 1
        metadata = (tmp_path / "rebrew-functions.toml").read_bytes()
        reconcile_contract(
            [cfg],
            "queue",
            Path("src/api.h"),
            "int queue(int value)",
            expected_digest=preview["input_digest"],
        )
        owner = (cfg.reversed_dir / "owner.c").read_text()
        assert "queue(int id)" in owner and "return id;" in owner
        user = (cfg.reversed_dir / "user.c").read_text()
        assert '#include "api.h"' in user and "extern void queue" not in user
        assert "int queue(int value);\n#endif" in (cfg.reversed_dir / "api.h").read_text()
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == metadata
        assert not audit_contracts(cfg, name="queue")["findings"]
        repeated = reconcile_contract(
            [cfg], "queue", Path("src/api.h"), "int queue(int value)", dry_run=True
        )
        assert repeated["files"] == []

    @pytest.mark.parametrize(
        "prototype",
        [
            "int queue(int x, int y)",
            "int other(int x)",
            "int queue(int x); int evil;",
            "static int queue(int x)",
            "int queue(...)",
        ],
    )
    def test_bad_replacement_writes_nothing(self, tmp_path: Path, prototype: str) -> None:
        cfg = _project(tmp_path)
        before = snapshot(tmp_path)
        with pytest.raises(ValueError):
            reconcile_contract([cfg], "queue", Path("src/api.h"), prototype)
        assert before == snapshot(tmp_path)

    def test_stale_preview_rejected(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        preview = reconcile_contract(
            [cfg], "queue", Path("src/api.h"), "int queue(int value)", dry_run=True
        )
        (cfg.reversed_dir / "user.c").write_text("/* changed */\n")
        with pytest.raises(ValueError, match="changed"):
            reconcile_contract(
                [cfg],
                "queue",
                Path("src/api.h"),
                "int queue(int value)",
                expected_digest=preview["input_digest"],
            )

    @pytest.mark.parametrize(
        "source",
        [
            "#ifdef FLAG\nvoid queue(int x);\n#endif\n",
            '#include "missing.h"\nvoid queue(int x);\n',
            "int queue(int), other(void);\n",
        ],
    )
    def test_uncertain_context_requires_explicit_repair(self, tmp_path: Path, source: str) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "user.c").write_text(source)
        with pytest.raises(ValueError):
            reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")

    def test_uncertain_context_refusal_names_file_and_reason(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "user.c").write_text("int queue(int), other(void);\n")
        with pytest.raises(ValueError, match=r"user\.c.*multi-declarator"):
            reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")

    def test_failed_publication_restores_earlier_source(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        before = {p: p.read_bytes() for p in cfg.reversed_dir.iterdir()}
        from rebrew.utils import atomic_write_text

        def write(path: Path, text: str, **kwargs: Any) -> None:
            if path.name == "owner.c":
                raise OSError("cannot write")
            atomic_write_text(path, text, **kwargs)

        with (
            patch("rebrew.source.rename_ops.atomic_write_text", side_effect=write),
            pytest.raises(RenameError, match="failed"),
        ):
            reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")
        assert before == {p: p.read_bytes() for p in cfg.reversed_dir.iterdir()}


class TestAdversarialContracts:
    def test_external_sdk_header_is_never_rewritten(self, tmp_path: Path) -> None:
        project = tmp_path / "project"
        project.mkdir()
        cfg = _project(project)
        sdk = tmp_path / "sdk"
        sdk.mkdir()
        external = sdk / "api_sdk.h"
        external.write_text("void queue(int id);\n")
        (cfg.reversed_dir / "user.c").write_text(
            '#include "../../sdk/api_sdk.h"\nint wrapper(void) { queue(1); return 0; }\n'
        )
        before = external.read_bytes()
        with pytest.raises(ValueError, match="external"):
            reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")
        assert external.read_bytes() == before

    def test_calling_convention_conflict_is_an_error(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "user.c").write_text("int __stdcall queue(int value);\n")
        report = audit_contracts(cfg, name="queue")
        assert "calling_convention" in report["findings"][0]["differences"]
        assert report["findings"][0]["severity"] == "error"

    def test_c_file_ifndef_is_not_a_header_guard(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "user.c").write_text(
            "#ifndef FEATURE\n#define SOMETHING\nvoid queue(int x);\n#endif\n"
        )
        with pytest.raises(ValueError, match="conditional"):
            reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")

    def test_existing_unused_header_signature_is_replaced(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        header = cfg.reversed_dir / "api.h"
        header.write_text("#ifndef API_H\n#define API_H\nvoid queue(int id);\n#endif\n")
        reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")
        assert "void queue" not in header.read_text()
        assert header.read_text().count("queue(") == 1

    def test_fresh_snapshot_cannot_use_stale_decoded_source(self, tmp_path: Path) -> None:
        import os

        from rebrew.utils import read_source_text

        cfg = _project(tmp_path)
        owner = cfg.reversed_dir / "owner.c"
        read_source_text(owner)
        stat = owner.stat()
        owner.write_text(owner.read_text().replace("return id", "return 99"))
        os.utime(owner, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")
        assert "return 99" in owner.read_text()

    def test_comment_cannot_suppress_include_insertion(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        user = cfg.reversed_dir / "user.c"
        user.write_text('// #include "api.h"\n' + user.read_text())
        reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")
        assert '\n#include "api.h"\n' in user.read_text()

    def test_header_claims_follow_each_translation_units_linkage(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        src = cfg.reversed_dir
        (src / "api.h").write_text("int queue(int id);\nint unrelated(int id);\n")
        (src / "user.c").write_text(
            '#include "api.h"\nextern int queue(int id);\nint wrapper(void) { return 0; }\n'
        )
        (src / "owner.c").write_text('#include "api.h"\nstatic int queue(int id) { return id; }\n')
        report = audit_contracts(cfg)
        conflicts = [f for f in report["findings"] if f["differences"] == ["linkage"]]
        assert len(conflicts) == 1
        assert {s["context"] for s in conflicts[0]["sites"]} == {str(src / "owner.c")}
        assert [(r["source"], r["name"]) for r in report["header_duplicates"]] == [
            (str(src / "user.c"), "queue")
        ]
        assert sum(s["name"] == "unrelated" for s in report["sites"]) == 2

    @pytest.mark.parametrize("count", [1, 16, 128])
    def test_linkage_reads_each_offset_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, count: int
    ) -> None:
        from rebrew.source import contracts

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "static int queue(int id);\n" * count + "extern int queue(int id);\n" * count
        )
        (cfg.reversed_dir / "user.c").write_text("int wrapper(void) { return 0; }\n")
        reads: list[int] = []

        class _ObservedRow(dict[str, Any]):
            @override
            def __getitem__(self, name: str) -> Any:
                value = super().__getitem__(name)
                if name == "start":
                    reads.append(value)
                return value

        in_context = contracts._in_context
        monkeypatch.setattr(
            contracts,
            "_in_context",
            lambda rows, context: [_ObservedRow(row) for row in in_context(rows, context)],
        )
        report = audit_contracts(cfg, name="queue")
        assert not report["findings"]
        assert len(report["sites"]) == count * 2
        observed = sorted(reads)
        assert observed == sorted(row["start"] for row in report["sites"])

    def test_a_second_audit_reads_the_stored_facts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.cache_scope import PERSISTENT_CACHES
        from rebrew.source import contracts

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "api.h").write_text(
            "typedef unsigned int id_t;\ntypedef int (*handler)(id_t id);\n"
            "int queue(id_t id);\nvoid install(handler callback);\nextern id_t last;\n"
        )
        (cfg.reversed_dir / "broken.c").write_text('#include "api.h"\nint broken(id_t id {\n')
        monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
        expected = {name: audit_contracts(cfg, name=name) for name in (None, "queue", "", "*")}
        assert expected[None]["unknown"] and expected[None]["calls"] and expected["queue"]["sites"]
        token = PERSISTENT_CACHES.set(True)
        try:
            assert {name: audit_contracts(cfg, name=name) for name in expected} == expected

            def _unexpected(*_args: object) -> None:
                raise AssertionError("parsed again")

            monkeypatch.setattr(contracts, "_syntax_facts", _unexpected)
            monkeypatch.setattr(contracts, "_declaration_facts", _unexpected)
            assert {name: audit_contracts(cfg, name=name) for name in expected} == expected
        finally:
            PERSISTENT_CACHES.reset(token)

    def test_conflicting_same_tu_linkage_is_reported(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "extern int queue(int x);\nstatic int queue(int x) { return x; }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert any(finding["differences"] == ["linkage"] for finding in report["findings"])

    @pytest.mark.parametrize("middle", ["int", "long"])
    def test_repeated_typedef_cannot_hide_a_conflict(self, tmp_path: Path, middle: str) -> None:
        cfg = _project(tmp_path)
        src = cfg.reversed_dir
        (src / "api.h").write_text("typedef int Handle;\n")
        (src / "owner.c").write_text(
            '#include "api.h"\n'
            f"typedef {middle} Handle;\ntypedef int Handle;\n"
            "int queue(Handle id) { return id; }\n"
        )
        (src / "user.c").write_text(
            '#include "api.h"\nint queue(Handle id);\nint wrapper(void) { return queue(1); }\n'
        )
        report = audit_contracts(cfg, name="queue")
        if middle == "int":
            assert report["unknown"] == []
            assert {row["key"] for row in report["sites"]} == {"int(int)"}
        else:
            assert [(row["context"], row["types"]) for row in report["unknown"]] == [
                (str(src / "owner.c"), ["Handle"])
            ]
        assert [call["name"] for call in report["calls"]] == ["queue"]

    def test_context_specific_typedef_meanings_cannot_look_equal(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "typedef int Handle;\nint queue(Handle id) { return id; }\n"
        )
        (cfg.reversed_dir / "user.c").write_text(
            'typedef char *Handle;\nextern int queue(Handle id);\nint wrapper(void) { return queue("x"); }\n'
        )
        report = audit_contracts(cfg, name="queue")
        assert report["findings"][0]["differences"] == ["argument_0_pointer_value"]

    def test_unresolved_equal_aliases_are_explicitly_unknown(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text("int queue(Handle id) { return 1; }\n")
        (cfg.reversed_dir / "user.c").write_text("int queue(Handle value);\n")
        assert any(
            row.get("types") == ["Handle"] for row in audit_contracts(cfg, name="queue")["unknown"]
        )

    def test_existing_variadic_definition_cannot_lose_ellipsis(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        owner = cfg.reversed_dir / "owner.c"
        owner.write_text("int queue(int id, ...) { __builtin_va_start(ap, id); return id; }\n")
        before = owner.read_bytes()
        with pytest.raises(ValueError):
            reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")
        assert owner.read_bytes() == before


class TestReleaseContractControls:
    @pytest.mark.parametrize("header", [False, True])
    def test_parse_recovery_is_unknown_and_blocks_writes(
        self, tmp_path: Path, header: bool
    ) -> None:
        cfg = _project(tmp_path)
        malformed = cfg.reversed_dir / ("api.h" if header else "owner.c")
        malformed.write_text("int queue(int x) { if (\n")
        if header:
            (cfg.reversed_dir / "user.c").write_text('#include "api.h"\n')
        before = snapshot(tmp_path)
        report = audit_contracts(cfg, name="queue")
        assert any(
            row["file"] == str(malformed) and "parse errors" in row["reason"]
            for row in report["unknown"]
        )
        from typer.testing import CliRunner

        from rebrew.c_syntax.types_cli import app

        with patch("rebrew.c_syntax.types_cli.require_config", return_value=cfg):
            result = CliRunner().invoke(app, ["contracts", "--name", "queue", "--json"])
        assert result.exit_code == 1, result.output
        assert cli_payload(result)["unknown"]
        with pytest.raises(ValueError, match="incomplete"):
            reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")
        assert before == snapshot(tmp_path)

    def test_unused_canonical_header_parse_errors_block_writes(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "api.h").write_text("int queue(int value);\nint broken(\n")
        before = snapshot(tmp_path)
        with pytest.raises(ValueError, match="canonical header.*parse errors"):
            reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")
        assert before == snapshot(tmp_path)

    @pytest.mark.parametrize("convention", ["", "__cdecl", "__stdcall", "__fastcall", "WINAPI"])
    @pytest.mark.parametrize("return_type", ["int", "void", "void *"])
    def test_void_return_validation_is_independent_of_calling_convention(
        self, tmp_path: Path, convention: str, return_type: str
    ) -> None:
        cfg = _project(tmp_path)
        body = "" if return_type == "void" else "return 0;"
        (cfg.reversed_dir / "owner.c").write_text(
            f"{return_type} {convention} queue(int id) {{ {body} }}\n"
        )
        proposed_return = "void *" if return_type == "void *" else "void"
        prototype = f"{proposed_return} {convention} queue(int value)"
        before = snapshot(tmp_path)
        if return_type == "int":
            with pytest.raises(ValueError, match="return statements"):
                reconcile_contract([cfg], "queue", Path("src/api.h"), prototype, dry_run=True)
        else:
            preview = reconcile_contract([cfg], "queue", Path("src/api.h"), prototype, dry_run=True)
            assert preview["verification_required"]
        assert before == snapshot(tmp_path)


class TestCallbackTypedefContracts:
    @pytest.mark.parametrize("chained", [False, True])
    def test_callback_parameter_equals_inline_form(self, tmp_path: Path, chained: bool) -> None:
        cfg = _project(tmp_path)
        alias = "Chained" if chained else "Callback"
        header = "typedef\nint (__cdecl* Callback)(char* event);\n"
        if chained:
            header += "typedef Callback Chained;\n"
        (cfg.reversed_dir / "api.h").write_text(header)
        (cfg.reversed_dir / "owner.c").write_text(
            f'#include "api.h"\nint queue({alias} check) {{ return 1; }}\n'
        )
        (cfg.reversed_dir / "user.c").write_text(
            "int queue(int (__cdecl* handler)(char* value));\nint wrapper(void) { return 0; }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert not report["unknown"]
        assert not report["findings"]
        assert {site["key"] for site in report["sites"]} == {"int(int(*)(char*))"}

    @pytest.mark.parametrize(
        "other_callback",
        [
            "void (__cdecl* Callback)(char* value)",
            "int (__stdcall* Callback)(char* value)",
            "int (__cdecl* Callback)(int* value)",
            "int (__cdecl* Callback)(char* value, ...)",
        ],
    )
    def test_callback_contract_changes_stay_distinct(
        self, tmp_path: Path, other_callback: str
    ) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "typedef int (__cdecl* Callback)(char* event);\n"
            "int queue(Callback check) { return 1; }\n"
        )
        (cfg.reversed_dir / "user.c").write_text(
            f"typedef {other_callback};\nint queue(Callback handler);\n"
            "int wrapper(void) { return 0; }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert not report["unknown"]
        assert report["findings"][0]["severity"] == "error"
        assert report["findings"][0]["differences"] == ["signature"]

    def test_conditional_callback_remains_unknown(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "#if OTHER_ABI\ntypedef int (__stdcall* Callback)(char* event);\n"
            "#else\ntypedef int (__cdecl* Callback)(char* event);\n#endif\n"
            "int queue(Callback check) { return 1; }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert any(row.get("types") == ["Callback"] for row in report["unknown"])

    def test_qualified_callback_parameter_remains_unknown(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "typedef int (*Callback)(char* event);\nint queue(Callback const check) { return 1; }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert any(row.get("types") == ["Callback"] for row in report["unknown"])

    def test_callback_object_remains_unknown(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "typedef int (*Callback)(char* event);\nextern Callback check;\n"
            "int queue(int value) { return value; }\n"
        )
        report = audit_contracts(cfg, name="check")
        assert any(row.get("types") == ["Callback"] for row in report["unknown"])

    def test_nested_alias_is_resolved_after_callback_expansion(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "typedef int Value; typedef int (*Callback)(Value inner);\n"
            "int queue(Callback check, Value id) { return id; }\n"
        )
        (cfg.reversed_dir / "user.c").write_text(
            "int queue(int (*handler)(int value), int id);\nint wrapper(void) { return 0; }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert not report["unknown"] and not report["findings"]

    def test_alias_cycle_remains_unknown(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "typedef Second First; typedef First Second;\nint queue(First value) { return 1; }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert any("cyclic typedef" in row.get("types", []) for row in report["unknown"])

    def test_named_record_pointer_alias_keeps_its_declarator(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "typedef struct Event { int id; } *EventPtr;\nint queue(EventPtr event) { return 1; }\n"
        )
        (cfg.reversed_dir / "user.c").write_text(
            "struct Event; int queue(struct Event *value);\nint wrapper(void) { return 0; }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert not report["unknown"] and not report["findings"]
        assert {site["key"] for site in report["sites"]} == {"int(struct Event*)"}

    def test_record_returning_callback_keeps_its_declarator(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text(
            "struct Event { int id; };\n"
            "typedef struct Event (*Callback)(int id);\n"
            "int queue(Callback check) { return 1; }\n"
        )
        (cfg.reversed_dir / "user.c").write_text(
            "struct Event; int queue(struct Event (*handler)(int value));\n"
            "int wrapper(void) { return 0; }\n"
        )
        report = audit_contracts(cfg, name="queue")
        assert not report["unknown"] and not report["findings"]
        assert {site["key"] for site in report["sites"]} == {"int(struct Event(*)(int))"}


def test_unrelated_unknown_context_still_blocks_reconciliation(tmp_path: Path) -> None:
    cfg = _project(tmp_path)
    (cfg.reversed_dir / "unrelated.c").write_text(
        '#include "unreadable.h"\nint unrelated(void) { return 1; }\n'
    )
    before = snapshot(tmp_path)
    with pytest.raises(ValueError, match=r"unrelated\.c.*incomplete"):
        reconcile_contract([cfg], "queue", Path("src/api.h"), "int queue(int value)")
    assert before == snapshot(tmp_path)


class TestScopedUnknowns:
    @pytest.mark.parametrize("affecting", [False, True])
    def test_multi_declarator_unknown_is_name_scoped(self, tmp_path: Path, affecting: bool) -> None:
        cfg = _project(tmp_path)
        symbol = "queue" if affecting else "unrelated"
        (cfg.reversed_dir / "extra.c").write_text(f"int {symbol}(int), other(void);\n")
        if affecting:
            with pytest.raises(ValueError, match="multi-declarator"):
                reconcile_contract(
                    [cfg], "queue", Path("src/api.h"), "int queue(int value)", dry_run=True
                )
        else:
            assert reconcile_contract(
                [cfg], "queue", Path("src/api.h"), "int queue(int value)", dry_run=True
            )
            assert audit_contracts(cfg)["unknown"]

    def test_unrelated_parse_failure_cannot_prove_independence(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "extra.c").write_text("typedef int Other INVALID(;\n")
        with pytest.raises(ValueError, match="parse errors"):
            reconcile_contract(
                [cfg], "queue", Path("src/api.h"), "int queue(int value)", dry_run=True
            )

    def test_affecting_typedef_uncertainty_still_refuses(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "owner.c").write_text("int queue(Handle value) { return 1; }\n")
        with pytest.raises(ValueError, match="typedef"):
            reconcile_contract(
                [cfg], "queue", Path("src/api.h"), "int queue(int value)", dry_run=True
            )

    def test_unrelated_typedef_uncertainty_does_not_refuse(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        (cfg.reversed_dir / "extra.c").write_text("Unknown unrelated(Unknown value);\n")
        assert reconcile_contract(
            [cfg], "queue", Path("src/api.h"), "int queue(int value)", dry_run=True
        )
        assert any(
            row["reason"] == "unresolved context-specific typedef"
            for row in audit_contracts(cfg)["unknown"]
        )


def test_named_audit_does_not_extract_unrelated_bodies(tmp_path: Path) -> None:
    import rebrew.source.contracts as contracts

    cfg = _project(tmp_path)
    other = cfg.reversed_dir / "extra.c"
    other.write_text("int other(void) { return 1; }\n")
    with patch.object(
        contracts,
        "non_external_function_declarations",
        wraps=contracts.non_external_function_declarations,
    ) as declarations:
        report = audit_contracts(cfg, name="queue")
    assert not report["unknown"]
    assert all(call.args[0].data != other.read_bytes() for call in declarations.call_args_list)
    assert str(other) in report["input_hashes"]


def test_unknown_rows_and_contexts_come_in_one_order_in_every_process(tmp_path: Path) -> None:
    """A source's compile flags and its include closure were iterated as sets, which differ per process."""
    from rebrew.metadata.functions import update_field

    (tmp_path / "p").mkdir()
    cfg = _project(tmp_path / "p")
    owner = cfg.reversed_dir / "owner.c"
    extra = "".join(f"int t{k}(void) {{ return {k}; }}\n" for k in range(6))
    owner.write_text('#include "api.h"\n' + owner.read_text() + extra)
    for k in range(6):
        va = 0x402000 + 0x10 * k
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=va,
            file="src/owner.c",
            name=f"t{k}",
            symbol=f"_t{k}",
            kind="FUNCTION",
            size=8,
        )
        update_field(cfg.metadata_dir, va, "toolchain", f"nope{k}", "GAME")
    script = (
        "import os, sys\n"
        "from pathlib import Path\n"
        "from rebrew.config import ProjectConfig\n"
        "from rebrew.source.contracts import contract_contexts\n"
        "root = Path(sys.stdin.read()) / os.environ['PYTHONHASHSEED']\n"
        "cfg = ProjectConfig(root=root, reversed_dir=root / 'src', module='GAME')\n"
        "contexts, unknown = contract_contexts(cfg)\n"
        "print([row['reason'] for row in unknown])\n"
        "print([Path(p).relative_to(root.resolve()).as_posix() for p in contexts])\n"
    )
    outputs = outputs_for_project(script, tmp_path / "p")
    reasons = [f"unknown compiler profile: nope{k}" for k in range(6)]
    assert outputs[0] == f"{reasons!r}\n{['src/api.h', 'src/owner.c', 'src/user.c']!r}\n"
    assert set(outputs) == {outputs[0]}

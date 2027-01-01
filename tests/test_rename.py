"""Tests for rebrew.source.rename_ops: cross-reference rename with dry-run and file renaming."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from cli_json import cli_payload
from source_util import SourceFixture, write_source, write_store_fixture
from tree_snapshot import snapshot, top_level_snapshot

from rebrew.source import rename_ops
from rebrew.source.rename_ops import rename_function_everywhere
from rebrew.utils import redact_log_personal_data
lazy from rebrew.config import ProjectConfig


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(reversed_dir=tmp_path, metadata_dir=tmp_path)


def test_reapplying_a_crlf_rename_plan_is_a_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A landed CRLF rename re-applies as zero files, not a stale-input refusal.

    ``read_source_text`` keeps CRs in the planned text, so the already-landed
    guard must compare without universal-newline translation; a translating
    read never equals the planned text and the retry hits the input-hash
    refusal.
    """
    path = tmp_path / "old.c"
    path.write_bytes(b"int old(void) { return 1; }\r\n")
    caller = tmp_path / "caller.c"
    caller.write_bytes(b"extern int old(void);\r\nint call(void) { return old(); }\r\n")
    _patch_sources(monkeypatch, [path, caller])
    plan = rename_ops.plan_symbol_rename(
        _cfg(tmp_path),
        "old",
        "new",
        store="function",
        definition_file=path,
        require_ack=False,
        rename_file=False,
    )
    assert plan.files
    assert rename_ops.apply_rename_plan(_cfg(tmp_path), plan) == len(plan.files)
    assert rename_ops.apply_rename_plan(_cfg(tmp_path), plan) == 0


def _src(tmp_path: Path, name: str, content: str) -> Path:
    f = tmp_path / name
    write_source(f, content, encoding="utf-8")
    return f


def _patch_sources(monkeypatch: pytest.MonkeyPatch, files: list[Path]) -> None:
    monkeypatch.setattr("rebrew.source.rename_ops.iter_sources_and_headers", lambda _d, _c: files)


@pytest.mark.parametrize("backend", ["toml", "sqlite"])
@pytest.mark.parametrize("failure", ["function", "data"])
def test_move_owner_failure_restores_source_and_all_stores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str, failure: str
) -> None:
    from rebrew.metadata import data, functions
    from rebrew.metadata.source_provenance import set_source_file
    from rebrew.metadata.storage import metadata_store

    (tmp_path / "rebrew-project.toml").write_text(f'[metadata]\nbackend = "{backend}"\n')
    old, new = tmp_path / "old.c", tmp_path / "new.c"
    old.write_bytes(b"int f(void) { return 1; }\nint g = 0;\n")
    functions.record_function_identity(
        tmp_path,
        module="GOLD",
        va=0x1234,
        file="old.c",
        name="f",
        symbol="_f",
        kind="FUNCTION",
        size=8,
    )
    data.set_data_fields_batch(
        tmp_path,
        [{"module": "GOLD", "va": 0x2000, "fields": {"file": "old.c", "name": "g", "size": 4}}],
    )
    set_source_file(tmp_path, "old.c", "GOLD", "support evidence")
    stores = [metadata_store(tmp_path / n) for n in ("rebrew-functions.toml", "rebrew-data.toml")]
    before = [s.snapshot() for s in stores]
    plan = rename_ops.RenamePlan("function", "f", "f", move=(old, new))
    plan.rows = [
        rename_ops.RowChange("function", "GOLD", 0x1234, {"file": "old.c"}, {"file": "new.c"}),
        rename_ops.RowChange("data", "GOLD", 0x2000, {"file": "old.c"}, {"file": "new.c"}),
    ]

    def fail(*args: Any, **kwargs: Any) -> None:
        raise OSError("injected owner failure")

    monkeypatch.setattr(
        functions if failure == "function" else data,
        "record_function_rows" if failure == "function" else "set_data_fields_batch",
        fail,
    )
    with pytest.raises(rename_ops.RenameError, match="injected owner failure"):
        rename_ops.apply_rename_plan(_cfg(tmp_path), plan)
    assert old.read_bytes() == b"int f(void) { return 1; }\nint g = 0;\n"
    assert not new.exists()
    assert [s.snapshot() for s in stores] == before


@pytest.mark.parametrize("change", ["existing", "new", "response"])
def test_guarded_rename_rechecks_other_sources_during_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    from rebrew.metadata.coordinated import CoordinatedStage
    from rebrew.metadata.functions import save_metadata

    (tmp_path / "rebrew-project.toml").write_text('[metadata]\nbackend = "toml"\n')
    old = _src(tmp_path, "old.c", "int old(void) { return 1; }\n")
    other = _src(tmp_path, "other.c", "int unrelated(void) { return 0; }\n")
    save_metadata(
        tmp_path,
        {
            ("CLIENT", 0x1000): {
                "file": "old.c",
                "kind": "FUNCTION",
                "name": "old",
                "symbol": "_old",
                "size": 6,
                "status": "EXACT",
            }
        },
    )
    cfg = SimpleNamespace(
        reversed_dir=tmp_path,
        metadata_dir=tmp_path,
        root=tmp_path,
        module="CLIENT",
        source_ext=".c",
    )
    plan = rename_ops.plan_symbol_rename(
        cfg,
        "old",
        "new",
        store="function",
        definition_file=old,
        require_ack=False,
        rename_file=True,
        guarded=True,
    )
    publish = CoordinatedStage.publish
    if change == "response":
        (tmp_path / "layout").mkdir()
    changed = (
        other
        if change == "existing"
        else tmp_path / "layout" / "new.rsp"
        if change == "response"
        else tmp_path / "new-collision.c"
    )

    def concurrent(
        self: CoordinatedStage, path: Path, content: bytes, *, mode: int | None = None
    ) -> None:
        changed.write_text("int new(void) { return 2; }\n")
        publish(self, path, content, mode=mode)

    monkeypatch.setattr(CoordinatedStage, "publish", concurrent)
    with pytest.raises(rename_ops.RenameError, match="changed during publication"):
        rename_ops.apply_rename_plan(cfg, plan)
    assert old.read_text() == "int old(void) { return 1; }\n"
    assert not (tmp_path / "new.c").exists()
    assert changed.read_text() == "int new(void) { return 2; }\n"


def test_unconfigured_rename_rejects_config_created_during_publication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.metadata.coordinated import CoordinatedStage

    old = _src(tmp_path, "old.c", "int old(void) { return 1; }\n")
    new = tmp_path / "new.c"
    config = tmp_path / "rebrew-project.toml"
    plan = rename_ops.RenamePlan("function", "old", "new", move=(old, new))
    publish = CoordinatedStage.publish

    def concurrent(
        self: CoordinatedStage, path: Path, content: bytes, *, mode: int | None = None
    ) -> None:
        config.write_text('[metadata]\nbackend = "sqlite"\n')
        publish(self, path, content, mode=mode)

    monkeypatch.setattr(CoordinatedStage, "publish", concurrent)
    with pytest.raises(rename_ops.RenameError, match="config changed during publication"):
        rename_ops.apply_rename_plan(_cfg(tmp_path), plan)
    assert old.read_text() == "int old(void) { return 1; }\n"
    assert not new.exists()
    assert config.is_file()


@pytest.mark.parametrize("backend", ["toml", "sqlite"])
def test_backend_change_during_owner_write_uses_pinned_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
) -> None:
    from rebrew.metadata import functions
    from rebrew.metadata.storage import metadata_store

    (tmp_path / "rebrew-project.toml").write_text(f'[metadata]\nbackend = "{backend}"\n')
    old = _src(tmp_path, "old.c", "int old(void) { return 1; }\n")
    functions.save_metadata(
        tmp_path,
        {
            ("CLIENT", 0x1000): {
                "file": "old.c",
                "kind": "FUNCTION",
                "name": "old",
                "symbol": "_old",
                "size": 6,
                "status": "EXACT",
            }
        },
    )
    cfg = SimpleNamespace(
        reversed_dir=tmp_path,
        metadata_dir=tmp_path,
        root=tmp_path,
        module="CLIENT",
        source_ext=".c",
    )
    plan = rename_ops.plan_symbol_rename(
        cfg,
        "old",
        "new",
        store="function",
        definition_file=old,
        require_ack=False,
        rename_file=True,
        guarded=True,
    )
    selected = metadata_store(tmp_path / "rebrew-functions.toml", backend=backend, root=tmp_path)
    before = selected.snapshot()
    record = functions.record_function_rows

    def concurrent(*args: Any, **kwargs: Any) -> Any:
        other = "sqlite" if backend == "toml" else "toml"
        (tmp_path / "rebrew-project.toml").write_text(f'[metadata]\nbackend = "{other}"\n')
        return record(*args, **kwargs)

    monkeypatch.setattr(functions, "record_function_rows", concurrent)
    with pytest.raises(rename_ops.RenameError, match="config changed during publication"):
        rename_ops.apply_rename_plan(cfg, plan)
    assert old.exists() and not (tmp_path / "new.c").exists()
    assert selected.snapshot() == before
    other = "sqlite" if backend == "toml" else "toml"
    assert not metadata_store(
        tmp_path / "rebrew-functions.toml", backend=other, root=tmp_path
    ).exists()


def test_move_refuses_to_strand_type_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.c_syntax.type_metadata as types

    old = _src(tmp_path, "old.c", "typedef struct { int x; } T;\n")
    new = tmp_path / "new.c"
    monkeypatch.setattr(types, "load_types", lambda _directory: [{"file": "old.c"}])
    plan = rename_ops.RenamePlan("function", "f", "f", move=(old, new))
    with pytest.raises(rename_ops.RenameError, match="type-bound source move"):
        rename_ops.apply_rename_plan(_cfg(tmp_path), plan)
    assert old.exists() and not new.exists()


class TestRenameFunctionEverywhere:
    @pytest.mark.parametrize(
        "macro",
        [
            "#define {name} ((int (*)(unsigned char)) {name})\n",
            "#define {name}(_value) \\\n\t{name}((unsigned char) (_value))\n",
        ],
    )
    def test_self_wrapping_macro_keeps_its_cast_after_a_rename(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, macro: str
    ) -> None:
        definition = _src(tmp_path, "target.c", "int target(int value) { return value; }\n")
        caller = _src(
            tmp_path,
            "caller.c",
            "extern int target(int);\n"
            + macro.format(name="target")
            + "int call(int value) { return target(value); }\n"
            "#undef target\n",
        )
        _patch_sources(monkeypatch, [definition, caller])
        rename_function_everywhere(
            cast("ProjectConfig", _cfg(tmp_path)), definition, "target", "_target", "renamed"
        )
        assert caller.read_text() == (
            "extern int renamed(int);\n"
            + macro.format(name="renamed")
            + "int call(int value) { return renamed(value); }\n"
            "#undef renamed\n"
        )

    def test_unrelated_function_macros_keep_their_names(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        definition = _src(tmp_path, "target.c", "int target(int value) { return value; }\n")
        source = (
            "#if FIRST\n"
            "#define target(target) ((unsigned char) (target))\n"
            "#else\n"
            '#define target(_value) (record.target + (_value) + sizeof("target"))\n'
            "#endif\n"
        )
        unrelated = _src(tmp_path, "unrelated.c", source)
        wrapper = _src(
            tmp_path, "wrapper.h", "#define wrap(_value) target((unsigned char) (_value))\n"
        )
        _patch_sources(monkeypatch, [definition, unrelated, wrapper])

        rename_function_everywhere(
            cast("ProjectConfig", _cfg(tmp_path)), definition, "target", "_target", "renamed"
        )

        assert unrelated.read_text() == source
        assert wrapper.read_text() == "#define wrap(_value) renamed((unsigned char) (_value))\n"

    def test_temporary_header_alias_moves_with_function_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        header = _src(tmp_path, "target.h", "extern int target(int);\n")
        definition = _src(
            tmp_path,
            "target.c",
            "#define target target_in_header\n"
            '#include "target.h"\n'
            "#undef target\n"
            "int target(void *pointer) { return pointer != 0; }\n",
        )
        _patch_sources(monkeypatch, [definition, header])
        rename_function_everywhere(
            cast("ProjectConfig", _cfg(tmp_path)),
            definition,
            "target",
            "_target",
            "renamed",
            rename_file=False,
        )
        assert definition.read_text() == (
            "#define renamed target_in_header\n"
            '#include "target.h"\n'
            "#undef renamed\n"
            "int renamed(void *pointer) { return pointer != 0; }\n"
        )
        assert header.read_text() == "extern int renamed(int);\n"

    @pytest.mark.parametrize(
        ("undef_guard", "expected_alias"),
        [("GOLD", "renamed"), ("OTHER_EDITION", "target")],
    )
    def test_temporary_header_alias_in_matching_conditional_blocks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, undef_guard: str, expected_alias: str
    ) -> None:
        header = _src(tmp_path, "target.h", "extern int target(int);\n")
        source = (
            "#if defined(GOLD)\n"
            "#define {alias} target_in_header\n"
            '#include "gold_calls.h"\n'
            "#else\n"
            '#include "other_calls.h"\n'
            "#endif\n"
            '#include "target.h"\n'
            f"#if defined({undef_guard})\n"
            "#undef {name}\n"
            "#endif\n"
            "int {name}(void *pointer) {{ return pointer != 0; }}\n"
        )
        definition = _src(
            tmp_path,
            "target.c",
            source.format(alias="target", name="target"),
        )
        _patch_sources(monkeypatch, [definition, header])
        rename_function_everywhere(
            cast("ProjectConfig", _cfg(tmp_path)),
            definition,
            "target",
            "_target",
            "renamed",
            rename_file=False,
        )
        assert definition.read_text() == source.format(alias=expected_alias, name="renamed")
        assert header.read_text() == "extern int renamed(int);\n"

    def test_decorated_symbol_renames_when_the_name_is_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A vectorcall or fastcall symbol still names the C function.

        The name was taken from the symbol only when it started with ``_``,
        so ``hook@@12`` and ``@keeps@4`` were an empty name and the rename
        refused.
        """
        hook = _src(
            tmp_path,
            "hook.c",
            "void __vectorcall hook(int a) { return; }\n",
        )
        _patch_sources(monkeypatch, [hook])
        count = rename_function_everywhere(
            _cfg(tmp_path), hook, "", "hook@@12", "new_hook", rename_file=False
        )
        assert count == 1
        assert hook.read_text(encoding="utf-8") == (
            "void __vectorcall new_hook(int a) { return; }\n"
        )

        keeps = _src(
            tmp_path,
            "keeps.c",
            "void __fastcall keeps(int a) { return; }\n",
        )
        _patch_sources(monkeypatch, [keeps])
        count = rename_function_everywhere(
            _cfg(tmp_path), keeps, "", "@keeps@4", "new_keeps", rename_file=False
        )
        assert count == 1
        assert keeps.read_text(encoding="utf-8") == (
            "void __fastcall new_keeps(int a) { return; }\n"
        )

    def test_dry_run_counts_without_writing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        a = _src(tmp_path, "func_a.c", "int func_a(void) { return 1; }\n")
        b = _src(tmp_path, "other.c", "extern int func_a(void);\n")
        _patch_sources(monkeypatch, [a, b])
        count = rename_function_everywhere(
            _cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn", dry_run=True
        )
        assert count == 2  # both files reference func_a
        # Nothing written.
        assert "func_a" in a.read_text()
        assert "func_a" in b.read_text()

    def test_renames_primary_and_cross_refs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        a = _src(tmp_path, "func_a.c", "int func_a(void) { return func_a(); }\n")
        b = _src(tmp_path, "other.c", "extern int func_a(void);\n")
        _patch_sources(monkeypatch, [a, b])
        count = rename_function_everywhere(_cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn")
        assert count == 2
        renamed = tmp_path / "renamed_fn.c"  # file auto-renamed to match
        assert "renamed_fn" in renamed.read_text()
        assert "func_a" not in renamed.read_text()
        assert "renamed_fn" in b.read_text()

    def test_renames_a_call_inside_a_long_expression(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A 2,000-term sum is a tree 2,000 levels deep; a per-level walk raised RecursionError."""
        terms = " + ".join(f"z{k}" for k in range(2000))
        a = _src(
            tmp_path,
            "func_a.c",
            "".join(f"extern int z{k};\n" for k in range(2000))
            + f"int func_a(void) {{ return func_a() + {terms}; }}\n",
        )
        _patch_sources(monkeypatch, [a])
        count = rename_function_everywhere(_cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn")
        assert count == 1
        text = (tmp_path / "renamed_fn.c").read_text()
        assert "func_a" not in text
        assert text.count("renamed_fn") == 2

    def test_renames_shared_definition_after_unparsable_body(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = _src(
            tmp_path,
            "shared.c",
            SourceFixture(
                """\
#define LEAVE return;
int target(int x);

void before(int x) {
    if (x) {
        LEAVE
    }
    LEAVE
}

/* ADDRESS: ALT 0x10001000 */
/* ADDRESS: BASE 0x10002000 */
int target(int x) {
#ifdef ALT
    if (x) {
#else
    if (!x) {
#endif
        return 1;
    }
    return 0;
}

int call(void) { return target(1); }
""",
                {
                    "ALT.0x10001000": {"kind": "FUNCTION", "name": "target", "symbol": "_target"},
                    "BASE.0x10002000": {"kind": "FUNCTION", "name": "target", "symbol": "_target"},
                },
            ),
        )
        _patch_sources(monkeypatch, [source])
        plan = rename_ops.plan_symbol_rename(
            _cfg(tmp_path), "target", "renamed", store="function", all_modules=True, dry_run=True
        )
        assert plan.notes == []
        assert [(row.module, row.va, row.new["symbol"]) for row in plan.rows] == [
            ("ALT", 0x10001000, "_renamed"),
            ("BASE", 0x10002000, "_renamed"),
        ]
        assert len(plan.files) == 1
        assert plan.files[0].new_text == source.read_text().replace("target", "renamed")

    def test_renames_bindings_after_conditional_block_openers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        source = _src(
            tmp_path,
            "shared.c",
            SourceFixture(
                """\
void before(int x) {
    while (x) {
        while (x) {
#ifdef ALT
            if (x) {
#else
            if (!x) {
#endif
                x--;
            }
        }
    }
}
int unrelated(void) { return 0; }
#ifdef ALT
/* ADDRESS: ALT 0x10001000 */
int target(void) { return 1; }
#else
/* ADDRESS: BASE 0x10002000 */
int target(void) { return 2; }
#endif
""",
                {
                    "ALT.0x10001000": {"kind": "FUNCTION", "name": "target", "symbol": "_target"},
                    "BASE.0x10002000": {"kind": "FUNCTION", "name": "target", "symbol": "_target"},
                },
            ),
        )
        caller = _src(
            tmp_path, "caller.c", "int target(void);\nint call(void) { return target(); }\n"
        )
        _patch_sources(monkeypatch, [source, caller])
        plan = rename_ops.plan_symbol_rename(
            _cfg(tmp_path), "target", "renamed", store="function", all_modules=True, dry_run=True
        )
        assert plan.notes == []
        assert [(r.module, r.va, r.new["symbol"]) for r in plan.rows] == [
            ("ALT", 0x10001000, "_renamed"),
            ("BASE", 0x10002000, "_renamed"),
        ]
        edits = {change.path: change.new_text for change in plan.files}
        assert edits[source].count("int renamed(void)") == 2
        assert "return renamed();" in edits[caller]

    def test_underscore_symbol_stripped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        a = _src(tmp_path, "func_a.c", "int func_a(void) { return 1; }\n")
        _patch_sources(monkeypatch, [a])
        # old_sym "_func_a" → matches "func_a" via underscore stripping.
        count = rename_function_everywhere(_cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn")
        assert count == 1
        renamed = tmp_path / "renamed_fn.c"
        assert "renamed_fn" in renamed.read_text()

    def test_file_renamed_when_stem_matches(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        a = _src(tmp_path, "func_a.c", "int func_a(void) { return 1; }\n")
        _patch_sources(monkeypatch, [a])
        rename_function_everywhere(_cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn")
        assert (tmp_path / "renamed_fn.c").exists()
        assert not a.exists()

    def test_new_filename_suffix_added(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        a = _src(tmp_path, "func_a.c", "int func_a(void) { return 1; }\n")
        _patch_sources(monkeypatch, [a])
        rename_function_everywhere(
            _cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn", new_filename="custom"
        )
        # The explicit stem names the file, and the body is rewritten inside it.
        assert (tmp_path / "custom.c").read_text() == "int renamed_fn(void) { return 1; }\n"
        assert not (tmp_path / "func_a.c").exists()

    def test_target_exists_raises(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        a = _src(tmp_path, "func_a.c", "int func_a(void) { return 1; }\n")
        _src(tmp_path, "renamed_fn.c", "int renamed_fn(void) { return 2; }\n")
        _patch_sources(monkeypatch, [a])
        with pytest.raises(FileExistsError, match="already exists"):
            rename_function_everywhere(_cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn")

    def test_dry_run_target_exists_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        a = _src(tmp_path, "func_a.c", "int func_a(void) { return 1; }\n")
        _src(tmp_path, "renamed_fn.c", "int renamed_fn(void) { return 2; }\n")
        _patch_sources(monkeypatch, [a])
        with pytest.raises(FileExistsError, match="already exists"):
            rename_function_everywhere(
                _cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn", dry_run=True
            )
        assert "func_a" in a.read_text()

    def test_multi_function_file_not_auto_renamed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        a = _src(
            tmp_path,
            "func_a.c",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint func_a(void) { return 1; }\n/* ADDRESS: SERVER 0x10002000 */\nint func_b(void) { return 2; }\n",
                {
                    "SERVER.0x10001000": {"kind": "FUNCTION"},
                    "SERVER.0x10002000": {"kind": "FUNCTION"},
                },
            ),
        )
        _patch_sources(monkeypatch, [a])
        rename_function_everywhere(_cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn")
        # File not renamed (multi-function), content still updated.
        assert a.exists()
        assert "renamed_fn" in a.read_text()


class TestRenameTargetIsolation:
    def test_migrated_shared_identity_and_file_follow_the_rename(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import read_source_bindings
        from rebrew.metadata.functions import get_entry, save_metadata

        src = tmp_path / "src"
        src.mkdir()
        primary = _src(src, "old_fn.c", "int old_fn(void) { return 1; }\n")
        server = _src(src, "server.c", "int old_fn(void) { return 2; }\n")
        _src(
            src,
            "caller.c",
            SourceFixture(
                "/* ADDRESS: TL 0x403000 */\nint call(void) { return old_fn(); }\n",
                {"TL.0x403000": {"kind": "FUNCTION"}},
            ),
        )
        save_metadata(
            tmp_path,
            {
                (module, va): {
                    "file": filename,
                    "name": "old_fn",
                    "symbol": "_old_fn",
                    "kind": "FUNCTION",
                    "size": 6,
                    "status": "EXACT",
                }
                for module, va, filename in [
                    ("TL", 0x401000, "src/old_fn.c"),
                    ("GOLD", 0x402000, "src/old_fn.c"),
                    ("SERVER", 0x10001000, "src/server.c"),
                ]
            },
        )
        original_server = get_entry(tmp_path, 0x10001000, "SERVER")
        cfg = SimpleNamespace(root=tmp_path, reversed_dir=src, metadata_dir=tmp_path)
        count = rename_function_everywhere(
            cfg, primary, "old_fn", "_old_fn", "new_fn", new_filename="new_fn.c"
        )
        assert count == 2
        assert not primary.exists()
        renamed = src / "new_fn.c"
        assert "new_fn" in renamed.read_text()
        assert "old_fn" in server.read_text()
        assert get_entry(tmp_path, 0x10001000, "SERVER") == original_server
        parsed = read_source_bindings(renamed, metadata_dir=tmp_path)
        assert {(e.module, e.name, e.symbol) for e in parsed} == {
            ("TL", "new_fn", "_new_fn"),
            ("GOLD", "new_fn", "_new_fn"),
        }
        for module, va in [("TL", 0x401000), ("GOLD", 0x402000)]:
            assert get_entry(tmp_path, va, module)["file"] == "src/new_fn.c"
            assert get_entry(tmp_path, va, module)["status"] == "EXACT"

    def test_globals_follow_the_renamed_file(self, tmp_path: Path) -> None:
        import tomllib

        from rebrew.metadata.functions import save_metadata

        src = tmp_path / "src"
        src.mkdir()
        primary = _src(src, "old_fn.c", "int g_hits;\nint old_fn(void) { return g_hits; }\n")
        save_metadata(
            tmp_path,
            {
                ("TL", 0x401000): {
                    "file": "src/old_fn.c",
                    "name": "old_fn",
                    "symbol": "_old_fn",
                    "kind": "FUNCTION",
                }
            },
        )
        data_toml = 'format = 2\n["TL.0x500000"]\nname = "g_hits"\nfile = "src/old_fn.c"\n\n["TL.0x500004"]\nname = "g_else"\nfile = "src/else.c"\n'
        write_source(tmp_path / "rebrew-data.toml", data_toml, encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path, reversed_dir=src, metadata_dir=tmp_path)
        rename_function_everywhere(
            cfg, primary, "old_fn", "_old_fn", "new_fn", new_filename="new_fn.c", dry_run=True
        )
        assert (tmp_path / "rebrew-data.toml").read_text(encoding="utf-8") == data_toml
        rename_function_everywhere(
            cfg, primary, "old_fn", "_old_fn", "new_fn", new_filename="new_fn.c"
        )
        data = tomllib.loads((tmp_path / "rebrew-data.toml").read_text(encoding="utf-8"))
        assert data["TL.0x500000"]["file"] == "src/new_fn.c"
        assert data["TL.0x500000"]["updated_by"] == "rename"
        assert data["TL.0x500004"]["file"] == "src/else.c"

    @pytest.mark.parametrize("dry_run", [False, True])
    def test_shared_owner_does_not_rename_independent_server_symbol(
        self, tmp_path: Path, dry_run: bool
    ) -> None:
        primary = _src(
            tmp_path,
            "client.c",
            SourceFixture(
                "/* ADDRESS: TL 0x401000 */\n/* ADDRESS: GOLD 0x402000 */\nint old_fn(void) { return 1; }\n",
                {"TL.0x401000": {"kind": "FUNCTION"}, "GOLD.0x402000": {"kind": "FUNCTION"}},
            ),
        )
        server = _src(
            tmp_path,
            "server.c",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint old_fn(void) { return 2; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            ),
        )
        server_caller = _src(
            tmp_path,
            "server_caller.c",
            SourceFixture(
                "extern int old_fn(void);\n/* ADDRESS: SERVER 0x10002000 */\nint server_call(void) { return old_fn(); }\n",
                {"SERVER.0x10002000": {"kind": "FUNCTION"}},
            ),
        )
        callers = [
            _src(
                tmp_path,
                f"{module}.c",
                SourceFixture(
                    f"extern int old_fn(void);\n/* ADDRESS: {module} 0x403000 */\nint {module}_call(void) {{ return old_fn(); }}\n",
                    {f"{module}.0x403000": {"kind": "FUNCTION"}},
                ),
            )
            for module in ["TL", "GOLD"]
        ]
        original = {p: p.read_bytes() for p in tmp_path.glob("*.c")}
        count = rename_function_everywhere(
            _cfg(tmp_path), primary, "old_fn", "_old_fn", "new_fn", dry_run=dry_run
        )
        assert count == 3
        assert server.read_bytes() == original[server]
        assert server_caller.read_bytes() == original[server_caller]
        for p in [primary, *callers]:
            if dry_run:
                assert p.read_bytes() == original[p]
            else:
                assert "new_fn" in p.read_text()
                assert "old_fn" not in p.read_text()

    @pytest.mark.parametrize("dry_run", [False, True])
    @pytest.mark.parametrize("mixed", [False, True])
    def test_ambiguous_common_reference_fails_before_writing(
        self, tmp_path: Path, dry_run: bool, mixed: bool
    ) -> None:
        primary = _src(
            tmp_path,
            "client.c",
            SourceFixture(
                "/* ADDRESS: TL 0x401000 */\nint old_fn(void) { return 1; }\n",
                {"TL.0x401000": {"kind": "FUNCTION"}},
            ),
        )
        _src(
            tmp_path,
            "server.c",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nint old_fn(void) { return 2; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            ),
        )
        text = "extern int old_fn(void);\n"
        if mixed:
            text += SourceFixture(
                "/* ADDRESS: TL 0x402000 */\nint tl_call(void) { return old_fn(); }\n/* ADDRESS: SERVER 0x10002000 */\nint srv_call(void) { return old_fn(); }\n",
                {"TL.0x402000": {"kind": "FUNCTION"}, "SERVER.0x10002000": {"kind": "FUNCTION"}},
            )
        ambiguous = _src(tmp_path, "common.c" if mixed else "common.h", text)
        original = top_level_snapshot(tmp_path)
        with pytest.raises(rename_ops.RenameError, match="ambiguous") as excinfo:
            rename_function_everywhere(
                _cfg(tmp_path), primary, "old_fn", "_old_fn", "new_fn", dry_run=dry_run
            )
        assert ambiguous in excinfo.value.files
        assert top_level_snapshot(tmp_path) == original

    def test_unrelated_main_tokens_do_not_block_real_users(self, tmp_path: Path) -> None:
        """Comments, strings and locals are not function references.

        An independent ``main`` provider stays put. Direct calls, function
        pointers, address expressions and MSVC assembly operands of the
        selected definition are rewritten. A shared declaration or macro, and
        a call compiled into both providers, still refuse.
        """
        gold = _src(
            tmp_path,
            "gold.c",
            SourceFixture(
                "/* ADDRESS: GOLD 0x53cf50 */\n"
                "int main(void)\n{\n"
                "    /* Ghidra name: main */\n"
                "    return 0;\n}\n",
                {"GOLD.0x53cf50": {"kind": "FUNCTION"}},
            ),
        )
        goldtl = _src(
            tmp_path,
            "goldtl.c",
            SourceFixture(
                "/* ADDRESS: GOLDTL 0x544c50 */\nint main(void) { return 0; }\n",
                {"GOLDTL.0x544c50": {"kind": "FUNCTION"}},
            ),
        )
        minigzip = _src(
            tmp_path,
            "minigzip.c",
            SourceFixture(
                "/* ADDRESS: ZLIB 0x800000 */\nint main(int argc, char **argv) { return argc; }\n",
                {"ZLIB.0x800000": {"kind": "FUNCTION"}},
            ),
        )
        server = _src(
            tmp_path,
            "server.c",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\n"
                "/* ServerMainThread: the main server orchestration loop. */\n"
                "int server_loop(void) { return 1; }\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            ),
        )
        script = _src(
            tmp_path,
            "script.c",
            SourceFixture(
                "/* ADDRESS: GOLDTL 0x428230 */\n"
                'int evt_RunScript(char *script) { return lookup(script, "main"); }\n',
                {"GOLDTL.0x428230": {"kind": "FUNCTION"}},
            ),
        )
        local = _src(
            tmp_path,
            "local.c",
            SourceFixture(
                "/* ADDRESS: GOLDTL 0x43b8f0 */\n"
                "int use_local(void)\n{\n"
                "    int main;\n"
                "    main = 1;\n"
                "    return main;\n}\n",
                {"GOLDTL.0x43b8f0": {"kind": "FUNCTION"}},
            ),
        )
        caller = _src(
            tmp_path,
            "caller.c",
            SourceFixture(
                "/* ADDRESS: GOLD 0x410000 */\n"
                "int call_main(void)\n"
                "{\n"
                "    extern int main(void);\n"
                "    int (*saved)(void);\n"
                "    int (*addressed)(void);\n"
                "    saved = main;\n"
                "    addressed = &main;\n"
                "    return main();\n"
                "}\n",
                {"GOLD.0x410000": {"kind": "FUNCTION"}},
            ),
        )
        asm = _src(
            tmp_path,
            "asm.c",
            SourceFixture(
                "/* ADDRESS: GOLD 0x410100 */\n"
                "int asm_main(void)\n{\n"
                "    __asm {\n"
                "        call main\n"
                "        mov eax, offset main\n"
                "        // main\n"
                "    }\n"
                "    return 0;\n}\n",
                {"GOLD.0x410100": {"kind": "FUNCTION"}},
            ),
        )
        note = _src(tmp_path, "note.h", "/* the main entry is documented here */\n")
        kept = {path: path.read_bytes() for path in (goldtl, minigzip, server, script, local, note)}
        count = rename_function_everywhere(
            _cfg(tmp_path), gold, "main", "_main", "WinMain", rename_file=False
        )
        assert count == 3
        assert "int WinMain(void)" in gold.read_text(encoding="utf-8")
        assert "/* Ghidra name: main */" in gold.read_text(encoding="utf-8")
        caller_text = caller.read_text(encoding="utf-8")
        assert "extern int WinMain(void);" in caller_text
        assert "return WinMain();" in caller_text
        assert "saved = WinMain;" in caller_text
        assert "addressed = &WinMain;" in caller_text
        asm_text = asm.read_text(encoding="utf-8")
        assert "call WinMain" in asm_text
        assert "offset WinMain" in asm_text
        assert "// main" in asm_text
        assert {path: path.read_bytes() for path in kept} == kept
        count = rename_function_everywhere(
            _cfg(tmp_path), goldtl, "main", "_main", "WinMain", rename_file=False
        )
        assert count == 1
        assert "int WinMain(void)" in goldtl.read_text(encoding="utf-8")
        assert "int main(int argc, char **argv)" in minigzip.read_text(encoding="utf-8")

    def test_same_target_name_collision_still_refuses(self, tmp_path: Path) -> None:
        gold = _src(
            tmp_path,
            "gold.c",
            SourceFixture(
                "/* ADDRESS: GOLD 0x53cf50 */\nint main(void) { return 0; }\n",
                {"GOLD.0x53cf50": {"kind": "FUNCTION"}},
            ),
        )
        occupied = _src(
            tmp_path,
            "occupied.c",
            SourceFixture(
                "/* ADDRESS: GOLD 0x410000 */\nint WinMain(void) { return 1; }\n",
                {"GOLD.0x410000": {"kind": "FUNCTION"}},
            ),
        )
        original = {path: path.read_bytes() for path in (gold, occupied)}
        with pytest.raises(rename_ops.RenameError, match="already used") as excinfo:
            rename_function_everywhere(
                _cfg(tmp_path), gold, "main", "_main", "WinMain", rename_file=False
            )
        assert occupied in excinfo.value.files
        assert {path: path.read_bytes() for path in original} == original

    def test_unknown_and_cross_target_main_references_still_refuse(self, tmp_path: Path) -> None:
        gold = _src(
            tmp_path,
            "gold.c",
            SourceFixture(
                "/* ADDRESS: GOLD 0x53cf50 */\nint main(void) { return 0; }\n",
                {"GOLD.0x53cf50": {"kind": "FUNCTION"}},
            ),
        )
        _src(
            tmp_path,
            "minigzip.c",
            SourceFixture(
                "/* ADDRESS: ZLIB 0x800000 */\nint main(int argc, char **argv) { return argc; }\n",
                {"ZLIB.0x800000": {"kind": "FUNCTION"}},
            ),
        )
        _src(
            tmp_path,
            "goldtl.c",
            SourceFixture(
                "/* ADDRESS: GOLDTL 0x544c50 */\nint main(void) { return 0; }\n",
                {"GOLDTL.0x544c50": {"kind": "FUNCTION"}},
            ),
        )
        shared = _src(
            tmp_path,
            "shared.h",
            "extern int main(void);\n#define LAUNCH main()\n",
        )
        both = _src(
            tmp_path,
            "both.c",
            SourceFixture(
                "/* ADDRESS: GOLD 0x410000 */\n"
                "/* ADDRESS: GOLDTL 0x410000 */\n"
                "int both_call(void) { return main(); }\n",
                {
                    "GOLD.0x410000": {"kind": "FUNCTION"},
                    "GOLDTL.0x410000": {"kind": "FUNCTION"},
                },
            ),
        )
        original = top_level_snapshot(tmp_path)
        with pytest.raises(rename_ops.RenameError, match="ambiguous") as excinfo:
            rename_function_everywhere(
                _cfg(tmp_path), gold, "main", "_main", "WinMain", rename_file=False
            )
        assert shared in excinfo.value.files
        assert both in excinfo.value.files
        assert top_level_snapshot(tmp_path) == original

    def test_empty_vectorcall_name_does_not_rename_another_target(self, tmp_path: Path) -> None:
        """``hook@@12`` with an empty name owns only its module.

        Stripping one ``@N`` left ``hook@``, so the owner set was empty and
        the rename also rewrote the other target's cdecl ``hook``.
        """
        from rebrew.metadata.functions import save_metadata

        primary = _src(tmp_path, "hook.c", "void __vectorcall hook(int a) { return; }\n")
        other = _src(tmp_path, "other.c", "int hook(void) { return 2; }\n")
        save_metadata(
            tmp_path,
            {
                ("TL", 0x401000): {
                    "file": "hook.c",
                    "name": "",
                    "symbol": "hook@@12",
                    "kind": "FUNCTION",
                },
                ("SERVER", 0x10001000): {
                    "file": "other.c",
                    "name": "hook",
                    "symbol": "_hook",
                    "kind": "FUNCTION",
                },
            },
        )
        count = rename_function_everywhere(
            _cfg(tmp_path), primary, "", "hook@@12", "new_hook", rename_file=False
        )
        assert count == 1
        assert primary.read_text(encoding="utf-8") == (
            "void __vectorcall new_hook(int a) { return; }\n"
        )
        assert other.read_text(encoding="utf-8") == "int hook(void) { return 2; }\n"


class TestRenameEdgeCases:
    def test_dry_run_unreadable_file_fails(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Preview and apply both reject unreadable sources during preflight.

        The scan must include unreadable candidates so the plan can report
        them before the definition or any call site changes.
        """
        from rebrew.source.rename_ops import RenameError, rename_function_everywhere

        src = tmp_path / "src"
        src.mkdir()
        (src / "bad.c").mkdir()  # directory matching *.c → read raises OSError
        cfg = SimpleNamespace(reversed_dir=src, source_ext=".c")
        with pytest.raises(RenameError) as excinfo:
            rename_function_everywhere(
                cfg, src / "bad.c", "old_fn", "_old_fn", "new_fn", dry_run=True
            )
        assert excinfo.value.files == [src / "bad.c"]

    def test_primary_file_oserror_warns(self, tmp_path: Path, monkeypatch: Any) -> None:
        """A missing/unreadable primary file aborts the rename BEFORE any
        reference is rewritten (regression: the old code warned and renamed
        every call site but not the definition)."""
        import pytest

        from rebrew.source.rename_ops import rename_function_everywhere

        src = tmp_path / "src"
        src.mkdir()
        cfg = SimpleNamespace(reversed_dir=src, source_ext=".c")
        # Missing primary file → abort with a clean error, nothing mutated.
        with pytest.raises(FileNotFoundError):
            rename_function_everywhere(cfg, src / "missing.c", "old_fn", "_old_fn", "new_fn")
        # No reference rewrite happened: a sibling file keeps the old name.
        sibling = src / "e.c"
        sibling.write_text("extern int old_fn(void);\n", encoding="utf-8")
        with pytest.raises(FileNotFoundError):
            rename_function_everywhere(cfg, src / "missing.c", "old_fn", "_old_fn", "new_fn")
        assert "old_fn" in sibling.read_text(encoding="utf-8")

    def test_extern_oserror_raises(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.source.rename_ops import RenameError, rename_function_everywhere

        src = tmp_path / "src"
        src.mkdir()
        primary = src / "f.c"
        primary.write_text("int old_fn(void) { return 0; }\n", encoding="utf-8")
        bad = src / "bad.c"
        bad.write_text("extern int old_fn(void);\n", encoding="utf-8")
        (src / "e.c").write_text("extern int old_fn(void);\n", encoding="utf-8")
        real_read = rename_ops.read_source_text

        def _read(path: Path) -> tuple[str, str]:
            if path == bad:
                raise PermissionError(f"cannot read {path}")
            return real_read(path)

        monkeypatch.setattr(rename_ops, "read_source_text", _read)
        cfg = SimpleNamespace(reversed_dir=src, source_ext=".c")
        # The same preflight plan protects both preview and writes: an
        # unreadable reference aborts before changing the definition.
        with pytest.raises(RenameError) as excinfo:
            rename_function_everywhere(cfg, primary, "old_fn", "_old_fn", "new_fn")
        assert excinfo.value.files == [bad]
        assert "old_fn" in primary.read_text(encoding="utf-8")
        assert "old_fn" in (src / "e.c").read_text(encoding="utf-8")
        assert "old_fn" in bad.read_text(encoding="utf-8")

    def test_new_filename_absolute_path(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.source.rename_ops import rename_function_everywhere

        src = tmp_path / "src"
        src.mkdir()
        primary = src / "old_fn.c"
        primary.write_text("int old_fn(void) { return 0; }\n", encoding="utf-8")
        (src / "sub").mkdir()  # nested target dir must exist for Path.rename
        cfg = SimpleNamespace(reversed_dir=src, source_ext=".c")
        rename_function_everywhere(
            cfg, primary, "old_fn", "_old_fn", "new_fn", new_filename="sub/new_file"
        )
        assert (src / "sub" / "new_file.c").read_text() == "int new_fn(void) { return 0; }\n"
        assert not primary.exists()

    def test_stem_not_matching_keeps_file(self, tmp_path: Path, monkeypatch: Any) -> None:
        from rebrew.source.rename_ops import rename_function_everywhere

        src = tmp_path / "src"
        src.mkdir()
        primary = src / "unrelated.c"
        primary.write_text("int old_fn(void) { return 0; }\n", encoding="utf-8")
        cfg = SimpleNamespace(reversed_dir=src, source_ext=".c")
        rename_function_everywhere(cfg, primary, "old_fn", "_old_fn", "new_fn")
        # stem != old name → the file keeps its name, but the body still renames.
        # The source-only path takes the project lock (rebrew-project.toml.lock
        # sidecar beside the sources when no cfg.root is set); it is not a
        # renamed/created source file.
        assert (src / "unrelated.c").read_text() == "int new_fn(void) { return 0; }\n"
        assert [p.name for p in src.iterdir() if p.name != "rebrew-project.toml.lock"] == [
            "unrelated.c"
        ]


class TestRenameCli:
    @pytest.mark.parametrize("preview", [False, True])
    @pytest.mark.parametrize("json_output", [False, True])
    @pytest.mark.parametrize("stored_file", [None, ""])
    def test_native_only_identity_reports_missing_source_binding(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        preview: bool,
        json_output: bool,
        stored_file: str | None,
    ) -> None:
        """A native name cannot select a C provider or be a path escape."""
        source = tmp_path / "src" / "SERVER" / "provisional.c"
        source.parent.mkdir(parents=True)
        source.write_text("int NativeName(void) { return 1; }\n")
        store = tmp_path / "rebrew-functions.toml"
        write_store_fixture(
            store,
            'format = 3\n["SERVER.0x00001000"]\nname = "NativeName"\nsize = 8\n'
            + ('file = ""\n' if stored_file is not None else ""),
        )
        before = {path: path.read_bytes() for path in (source, store)}
        result = self._invoke(
            tmp_path,
            monkeypatch,
            *(["--dry-run"] if preview else []),
            *(["--json"] if json_output else []),
            "SERVER.0x1000",
            "Renamed",
            entries=[],
        )
        assert result.exit_code == 2, result.output
        assert "function row SERVER.0x1000 has no source binding" in result.output
        assert "source register" in result.output
        assert "escapes" not in result.output
        for path, content in before.items():
            assert path.read_bytes() == content

    def test_json_preserves_stdcall_suffix(self, tmp_path: Path, monkeypatch: Any) -> None:

        source = tmp_path / "src" / "SERVER" / "old_fn.c"
        source.parent.mkdir(parents=True)
        write_source(
            source,
            "/* ADDRESS: SERVER 0x1000 */\nint __stdcall old_fn(int a, int b, int c) { return 1; }\n",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        result = self._invoke(
            tmp_path,
            monkeypatch,
            "--dry-run",
            "--json",
            "old_fn",
            "new_fn",
            entries=[
                SimpleNamespace(name="old_fn", symbol="_old_fn@12", filepath="old_fn.c", va=0x1000)
            ],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["new_symbol"] == "_new_fn@12"

    def test_json_preserves_vectorcall_and_fastcall(self, tmp_path: Path, monkeypatch: Any) -> None:
        """``name@@N`` and ``@name@N`` stay decorated after a rename.

        The reported symbol kept only one ``@N`` and always added ``_``,
        so ``hook@@12`` became ``_new_hook@12``.
        """

        source = tmp_path / "src" / "SERVER" / "hook.c"
        source.parent.mkdir(parents=True)
        write_source(
            source,
            "/* ADDRESS: SERVER 0x1000 */\nvoid __vectorcall hook(int a, int b, int c) { return; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        result = self._invoke(
            tmp_path,
            monkeypatch,
            "--dry-run",
            "--json",
            "hook",
            "new_hook",
            entries=[SimpleNamespace(name="hook", symbol="hook@@12", filepath="hook.c", va=0x1000)],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["new_symbol"] == "new_hook@@12"

        fast = tmp_path / "src" / "SERVER" / "keeps.c"
        write_source(
            fast,
            "/* ADDRESS: SERVER 0x1004 */\nvoid __fastcall keeps(int a) { return; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1004": {"kind": "FUNCTION"}},
        )
        result = self._invoke(
            tmp_path,
            monkeypatch,
            "--dry-run",
            "--json",
            "keeps",
            "new_keeps",
            entries=[
                SimpleNamespace(name="keeps", symbol="@keeps@4", filepath="keeps.c", va=0x1004)
            ],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["new_symbol"] == "@new_keeps@4"

    def _invoke(
        self, tmp_path: Path, monkeypatch: Any, *args: str, entries: list[Any] | None = None
    ) -> Any:
        from typer.testing import CliRunner

        from rebrew.source.rename import app

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True, exist_ok=True)
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            module="SERVER",
            metadata_dir=tmp_path,
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        if entries is None:
            entries = [
                SimpleNamespace(name="old_fn", symbol="_old_fn", filepath="old_fn.c", va=0x1000)
            ]
        monkeypatch.setattr(
            "rebrew.source.rename.scan_reversed_dir",
            lambda d, cfg=None, similarity=True, inventory_only=False: entries,
        )
        return CliRunner().invoke(app, list(args))

    def test_json_output(self, tmp_path: Path, monkeypatch: Any) -> None:

        f = tmp_path / "src" / "SERVER" / "old_fn.c"
        f.parent.mkdir(parents=True)
        write_source(
            f,
            "/* ADDRESS: SERVER 0x1000 */\nint old_fn(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        result = self._invoke(tmp_path, monkeypatch, "--json", "old_fn", "new_fn")
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["new_name"] == "new_fn"
        assert data["files_updated"] >= 1

    def test_identity_whose_definition_already_has_another_name_is_refused(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The row says old_fn, the file defines new_fn: no edit can land, so say how to rebind."""
        f = tmp_path / "src" / "SERVER" / "old_fn.c"
        f.parent.mkdir(parents=True)
        text = "/* ADDRESS: SERVER 0x1000 */\nint new_fn(void) { return 0; }\n"
        write_source(
            f, text, encoding="utf-8", metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}}
        )
        result = self._invoke(tmp_path, monkeypatch, "--json", "old_fn", "new_fn")
        assert result.exit_code != 0, result.output
        message = json.loads(result.output.strip().splitlines()[-1])["error"]["message"]
        assert "defines new_fn" in message
        assert "rebrew source binding rebind 0x00001000" in message
        assert f.read_text(encoding="utf-8") == text

    def test_typo_old_name_onto_an_existing_function_is_not_found(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """No record ties ``existing_fn`` to ``no_such_fn``: refuse, never "already renamed"."""
        f = tmp_path / "src" / "SERVER" / "other_fn.c"
        f.parent.mkdir(parents=True)
        text = (
            "/* ADDRESS: SERVER 0x1000 */\nint other_fn(void) { return 0; }\n"
            "int existing_fn(void) { return 1; }\n"
        )
        write_source(
            f, text, encoding="utf-8", metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}}
        )
        entries = [
            SimpleNamespace(name="other_fn", symbol="_other_fn", filepath="other_fn.c", va=0x1000)
        ]
        result = self._invoke(
            tmp_path, monkeypatch, "--json", "no_such_fn", "existing_fn", entries=entries
        )
        assert result.exit_code == 2, result.output
        assert "existing_fn is already used" in result.output
        assert f.read_text(encoding="utf-8") == text

    def test_rerun_is_a_noop(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Running the same rename twice ends where one run ends."""
        f = tmp_path / "src" / "SERVER" / "old_fn.c"
        f.parent.mkdir(parents=True)
        write_source(
            f,
            "/* ADDRESS: SERVER 0x1000 */\nint old_fn(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        first = self._invoke(tmp_path, monkeypatch, "--json", "old_fn", "new_fn")
        assert first.exit_code == 0
        moved = f.parent / "new_fn.c"
        landed = moved.read_text(encoding="utf-8")
        assert "int new_fn(void)" in landed
        for target in ("old_fn", "new_fn"):
            again = self._invoke(tmp_path, monkeypatch, "--json", target, "new_fn")
            assert again.exit_code == 0, again.output
            assert moved.read_text(encoding="utf-8") == landed

    def test_rerun_after_the_renamed_file_is_deleted_names_it_missing(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """No record says where the definition went: refuse, and say the file is
        gone rather than blaming permissions or encoding."""
        f = tmp_path / "src" / "SERVER" / "old_fn.c"
        f.parent.mkdir(parents=True)
        write_source(
            f,
            "/* ADDRESS: SERVER 0x1000 */\nint old_fn(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        assert self._invoke(tmp_path, monkeypatch, "--json", "old_fn", "new_fn").exit_code == 0
        (f.parent / "new_fn.c").unlink()
        again = self._invoke(tmp_path, monkeypatch, "--json", "new_fn", "new_fn", entries=[])
        assert again.exit_code == 2, again.output
        message = json.loads(again.output.strip().splitlines()[-1])["error"]["message"]
        assert "these sources do not exist" in message, message
        assert "permissions" not in message
        assert "already_named" not in again.output

    @pytest.mark.parametrize("cause", ["disk", "store"])
    def test_a_disk_or_store_failure_is_no_usage_error(
        self, tmp_path: Path, monkeypatch: Any, cause: str
    ) -> None:
        """A rename that cannot publish (read-only source directory) or whose metadata
        store is busy is the engine's failure, not a request to change (D-engines10-1806)."""
        import stat

        from rebrew.metadata.sqlite import MetadataStorageError

        f = tmp_path / "src" / "SERVER" / "old_fn.c"
        f.parent.mkdir(parents=True)
        write_source(
            f,
            "/* ADDRESS: SERVER 0x1000 */\nint old_fn(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        if cause == "disk":
            f.parent.chmod(stat.S_IRUSR | stat.S_IXUSR)
        else:

            def busy(*_args: Any, **_kwargs: Any) -> None:
                raise MetadataStorageError("database is locked")

            monkeypatch.setattr("rebrew.metadata.source_provenance.rename_source_provenance", busy)
        try:
            result = self._invoke(tmp_path, monkeypatch, "--json", "old_fn", "new_fn")
        finally:
            f.parent.chmod(stat.S_IRWXU)
        assert result.exit_code != 0
        error = json.loads(result.output.strip().splitlines()[-1])["error"]
        assert error["kind"] == "failure", error

    def test_not_found_errors(self, tmp_path: Path, monkeypatch: Any) -> None:
        result = self._invoke(tmp_path, monkeypatch, "--json", "nope", "new_fn")
        assert result.exit_code != 0
        assert "Could not find function" in result.output

    def test_failure_names_the_files_it_could_not_rewrite(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A stale call site is the actionable half of a rename failure.

        ``RenameError`` carries the offending sources; the CLI reported only
        the message, which named the operation but not the files.
        """
        from rebrew.source.rename_ops import RenameError

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True, exist_ok=True)
        stale = src / "stale.c"
        stale.write_text("extern int old_fn(void);\n", encoding="utf-8")
        monkeypatch.setattr(
            "rebrew.source.rename.plan_symbol_rename",
            lambda *a, **kw: (_ for _ in ()).throw(
                RenameError("call sites not rewritten", files=[stale])
            ),
        )
        result = self._invoke(tmp_path, monkeypatch, "old_fn", "new_fn")
        assert result.exit_code != 0
        assert "call sites not rewritten" in result.output
        assert "stale.c" in result.output

    def test_failure_output_stays_within_the_file_cap(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        from rebrew.source.rename import _RENAME_FAILURE_FILE_LIMIT
        from rebrew.source.rename_ops import RenameError

        src = tmp_path / "src" / "SERVER"
        many = [src / f"f{i:03d}.c" for i in range(_RENAME_FAILURE_FILE_LIMIT + 5)]
        monkeypatch.setattr(
            "rebrew.source.rename.plan_symbol_rename",
            lambda *a, **kw: (_ for _ in ()).throw(
                RenameError("call sites not rewritten", files=many)
            ),
        )
        result = self._invoke(tmp_path, monkeypatch, "old_fn", "new_fn")
        assert result.exit_code != 0
        assert "5 more" in result.output
        assert f"f{_RENAME_FAILURE_FILE_LIMIT + 4:03d}.c" not in result.output

    def test_zero_padded_va_identifier(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Regression: discovery writes zero-padded VAs (0x00001000);
        rename must accept them like every other VA-taking tool."""
        f = tmp_path / "src" / "SERVER" / "old_fn.c"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("int old_fn(void) { return 0; }\n", encoding="utf-8")
        result = self._invoke(tmp_path, monkeypatch, "--dry-run", "0x00001000", "new_fn")
        assert result.exit_code == 0, result.output
        assert "new_fn" in result.output

    def test_unicode_normalization_nfc_nfd_target_ident(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        f = tmp_path / "src" / "SERVER" / "func_é.c"
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("int func_é(void) { return 0; }\n", encoding="utf-8")
        # Stored name is NFC (precomposed é)
        entries = [
            SimpleNamespace(
                name="func_\u00e9",
                symbol="_func_\u00e9",
                filepath="func_\u00e9.c",
                va=0x1000,
            )
        ]
        # Query with NFD decomposed form (e + combining acute)
        nfd_ident = "func_\u0065\u0301"
        result = self._invoke(
            tmp_path, monkeypatch, "--dry-run", nfd_ident, "new_fn", entries=entries
        )
        assert result.exit_code == 0, result.output
        assert "new_fn" in result.output

    def test_source_file_outside_reversed_dir_errors(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """A metadata filepath escaping reversed_dir must fail before any write."""
        outside = tmp_path / "outside.c"
        outside.write_text("int old_fn(void) { return 0; }\n", encoding="utf-8")
        entries = [
            SimpleNamespace(name="old_fn", symbol="_old_fn", filepath="../outside.c", va=0x1000)
        ]
        result = self._invoke(tmp_path, monkeypatch, "--json", "old_fn", "new_fn", entries=entries)
        assert result.exit_code != 0
        assert "escapes reversed_dir" in result.output
        assert outside.read_text(encoding="utf-8") == "int old_fn(void) { return 0; }\n"

    def test_multiple_matches_errors(self, tmp_path: Path, monkeypatch: Any) -> None:
        from typer.testing import CliRunner

        from rebrew.source.rename import app

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            module="SERVER",
            metadata_dir=tmp_path,
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.source.rename.scan_reversed_dir",
            lambda d, cfg=None, similarity=True, inventory_only=False: [
                SimpleNamespace(name="dup", symbol="_dup", filepath="a.c", va=0x1000),
                SimpleNamespace(name="dup", symbol="_dup", filepath="b.c", va=0x2000),
            ],
        )
        result = CliRunner().invoke(app, ["--json", "dup", "new_fn"])
        assert result.exit_code != 0
        assert "Be more specific" in result.output

    @pytest.mark.parametrize("flags", [[], ["--data"]])
    def test_scan_reads_inventory_bindings_without_similarity(
        self, tmp_path: Path, monkeypatch: Any, flags: list[str]
    ) -> None:
        from unittest.mock import Mock

        from typer.testing import CliRunner

        from rebrew.source.rename import app

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            module="SERVER",
            metadata_dir=tmp_path,
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        scan = Mock(return_value=[])
        monkeypatch.setattr("rebrew.source.rename.scan_reversed_dir", scan)
        result = CliRunner().invoke(app, ["--json", *flags, "old_fn", "new_fn"])
        # Empty scan → usage error; without the exit check a crash after the
        # call still looked green as long as the kwargs matched.
        assert result.exit_code == 2, result.output
        assert "Could not find" in result.output
        scan.assert_called_once_with(src, cfg=cfg, inventory_only=True, similarity=False)

    def test_rename_onto_existing_symbol_errors(self, tmp_path: Path, monkeypatch: Any) -> None:
        """Renaming onto an existing function's symbol is rejected (duplicate
        definition)."""
        from typer.testing import CliRunner

        from rebrew.source.rename import app

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            module="SERVER",
            metadata_dir=tmp_path,
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.source.rename.scan_reversed_dir",
            lambda d, cfg=None, similarity=True, inventory_only=False: [
                SimpleNamespace(name="old_fn", symbol="_old_fn", filepath="old_fn.c", va=0x1000),
                SimpleNamespace(name="taken", symbol="_taken", filepath="taken.c", va=0x2000),
            ],
        )
        result = CliRunner().invoke(app, ["--json", "old_fn", "taken"])
        assert result.exit_code != 0
        assert "duplicate symbol" in result.output

    def test_rename_onto_stdcall_decorated_symbol_errors(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """The plain-name check catches a decorated __stdcall collision
        (_foo@8)."""
        from typer.testing import CliRunner

        from rebrew.source.rename import app

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            module="SERVER",
            metadata_dir=tmp_path,
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.source.rename.scan_reversed_dir",
            lambda d, cfg=None, similarity=True, inventory_only=False: [
                SimpleNamespace(name="old_fn", symbol="_old_fn", filepath="old_fn.c", va=0x1000),
                SimpleNamespace(name="taken2", symbol="_taken2@8", filepath="taken2.c", va=0x2000),
            ],
        )
        result = CliRunner().invoke(app, ["--json", "old_fn", "taken2"])
        assert result.exit_code != 0
        assert "duplicate symbol" in result.output

    def test_rename_onto_vectorcall_or_fastcall_symbol_errors(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        """``name@@N`` and ``@name@N`` are the C function ``name``.

        The stored label can differ. The collision check only looked for
        ``_name@``, so these decorated symbols were not duplicates.
        ``taken`` is not ``taken2``.
        """
        from typer.testing import CliRunner

        from rebrew.source.rename import app

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        cfg = SimpleNamespace(
            root=tmp_path,
            reversed_dir=src,
            module="SERVER",
            metadata_dir=tmp_path,
            source_ext=".c",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)

        def scan_for(symbol: str):
            return lambda d, cfg=None, similarity=True, inventory_only=False: [
                SimpleNamespace(name="old_fn", symbol="_old_fn", filepath="old_fn.c", va=0x1000),
                SimpleNamespace(name="ghidra_taken", symbol=symbol, filepath="taken.c", va=0x2000),
            ]

        for symbol in ("taken2@@12", "@taken2@4"):
            monkeypatch.setattr("rebrew.source.rename.scan_reversed_dir", scan_for(symbol))
            result = CliRunner().invoke(app, ["--json", "old_fn", "taken2"])
            assert result.exit_code != 0
            assert "duplicate symbol" in result.output

        monkeypatch.setattr("rebrew.source.rename.scan_reversed_dir", scan_for("taken2@@12"))
        result = CliRunner().invoke(app, ["--json", "old_fn", "taken"])
        assert "duplicate symbol" not in result.output

    def test_invalid_identifier_rejected(self, tmp_path: Path, monkeypatch: Any) -> None:
        # C keyword and non-identifier names must fail before any rename.
        result = self._invoke(tmp_path, monkeypatch, "--json", "old_fn", "int")
        assert result.exit_code != 0
        assert "not a valid C identifier" in result.output

        result = self._invoke(tmp_path, monkeypatch, "--json", "old_fn", "bad name")
        assert result.exit_code != 0
        assert "not a valid C identifier" in result.output

    def test_non_ascii_identifier_rejected(self, tmp_path: Path, monkeypatch: Any) -> None:
        # `str.isidentifier()` accepts these; a C89 compiler does not.
        for name in ("café", "名前"):
            result = self._invoke(tmp_path, monkeypatch, "--json", "old_fn", name)
            assert result.exit_code != 0
            assert "not a valid C identifier" in result.output

    def test_rename_by_va(self, tmp_path: Path, monkeypatch: Any) -> None:

        f = tmp_path / "src" / "SERVER" / "old_fn.c"
        f.parent.mkdir(parents=True)
        write_source(
            f,
            "/* ADDRESS: SERVER 0x1000 */\nint old_fn(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        result = self._invoke(tmp_path, monkeypatch, "--json", "0x1000", "new_fn")
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["new_name"] == "new_fn"

    def test_json_dry_run_flag(self, tmp_path: Path, monkeypatch: Any) -> None:

        f = tmp_path / "src" / "SERVER" / "old_fn.c"
        f.parent.mkdir(parents=True)
        write_source(
            f,
            "/* ADDRESS: SERVER 0x1000 */\nint old_fn(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        result = self._invoke(tmp_path, monkeypatch, "--json", "--dry-run", "old_fn", "new_fn")
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["dry_run"] is True
        # The count is what the run would rewrite, not what it did.
        assert data["files_updated"] == 1
        # Dry run must not have rewritten the file.
        assert "new_fn" not in f.read_text(encoding="utf-8")


class TestRenameData:
    def _cfg(self, tmp_path: Path):
        from types import SimpleNamespace

        return SimpleNamespace(
            root=tmp_path,
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path,
            source_ext=".c",
            module="SERVER",
        )

    def _project(self, tmp_path: Path) -> None:
        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        write_source(
            src / "g.c",
            "/* ADDRESS: SERVER 0x2000 */\nint g_old;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x2000": {"kind": "GLOBAL"}},
        )
        write_source(
            src / "use.c",
            "/* ADDRESS: SERVER 0x1000 */\nint f(void){return g_old;}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n["SERVER.0x2000"]\nname = "g_old"\nsize = 4\nsection = ".data"\n',
            encoding="utf-8",
        )

    def test_rename_data(self, tmp_path: Path, monkeypatch) -> None:
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        self._project(tmp_path)
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        res = CliRunner().invoke(app, ["g_old", "g_new", "--data"])
        assert res.exit_code == 0, res.output
        assert get_data_entry(tmp_path, 0x2000, "SERVER").get("name") == "g_new"
        text = (tmp_path / "src" / "use.c").read_text(encoding="utf-8")
        assert "g_new" in text and "g_old" not in text

    @pytest.mark.parametrize("stale", [False, True])
    def test_guarded_data_rename(self, tmp_path: Path, monkeypatch, stale: bool) -> None:
        import typer
        from typer.testing import CliRunner

        from rebrew.source.rename import main

        self._project(tmp_path)
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        app = typer.Typer()
        app.command()(main)
        runner = CliRunner()
        args = ["g_old", "g_new", "--data", "--json"]
        preview = runner.invoke(app, [*args, "--dry-run"])
        assert preview.exit_code == 0, preview.output
        digest = cli_payload(preview)["input_digest"]
        assert len(digest) == 64
        if stale:
            path = tmp_path / "src" / "use.c"
            path.write_text(path.read_text() + "/* changed */\n")
        before = snapshot(tmp_path)
        result = runner.invoke(app, [*args, "--expected-digest", digest])
        if stale:
            assert result.exit_code == 2, result.output
            assert snapshot(tmp_path) == before
        else:
            assert result.exit_code == 0, result.output
            assert "g_new" in (tmp_path / "src" / "use.c").read_text()

    def test_guarded_additional_data_row(self, tmp_path: Path, monkeypatch) -> None:
        import typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main

        self._project(tmp_path)
        store = tmp_path / "rebrew-data.toml"
        store.write_text(
            store.read_text() + '\n["CLIENT.0x3000"]\nname = "g_old"\nsize = 4\nsection = ".data"\n'
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        (tmp_path / "stubs").mkdir()
        scaffold = tmp_path / "stubs" / "symbols.c"
        scaffold.write_text("int g_old;\n")
        app = typer.Typer()
        app.command()(main)
        runner = CliRunner()
        args = [
            "g_old",
            "g_new",
            "--data",
            "--include-data-row",
            "client.0x3000",
            "--include-scaffold",
            "stubs/symbols.c",
            "--json",
        ]
        preview = runner.invoke(app, [*args, "--dry-run"])
        assert preview.exit_code == 0, preview.output
        report = cli_payload(preview)
        assert {r["module"] for r in report["rows"]} == {"SERVER", "CLIENT"}
        assert runner.invoke(app, args).exit_code == 2
        scaffold.write_text("int g_old; /* changed */\n")
        before = snapshot(tmp_path)
        stale = runner.invoke(app, [*args, "--expected-digest", report["input_digest"]])
        assert stale.exit_code == 2, stale.output
        assert snapshot(tmp_path) == before
        scaffold.write_text("int g_old;\n")
        applied = runner.invoke(app, [*args, "--expected-digest", report["input_digest"]])
        assert applied.exit_code == 0, applied.output
        assert get_data_entry(tmp_path, 0x3000, "CLIENT")["name"] == "g_new"
        assert scaffold.read_text() == "int g_new;\n"

    @pytest.mark.parametrize(
        ("body", "reason"),
        [
            ("int other;\n", "does not exclusively define data g_old"),
            ("int g_old; int g_new;\n", "already uses g_new"),
            ("int g_old(void) { return 1; }\n", "does not exclusively define data g_old"),
            ("#define g_new 1\nint g_old;\n", "already uses g_new"),
        ],
    )
    def test_scaffold_must_define_old_without_collision(
        self, tmp_path: Path, monkeypatch, body: str, reason: str
    ) -> None:
        import typer
        from typer.testing import CliRunner

        from rebrew.source.rename import main

        self._project(tmp_path)
        (tmp_path / "stubs").mkdir()
        (tmp_path / "stubs" / "symbols.c").write_text(body)
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        app = typer.Typer()
        app.command()(main)
        result = CliRunner().invoke(
            app, ["g_old", "g_new", "--data", "--include-scaffold", "stubs/symbols.c", "--dry-run"]
        )
        assert result.exit_code == 2, result.output
        assert reason in result.output

    @pytest.mark.parametrize("backing", ["stubs/symbols.c", "stubs/missing.c"])
    def test_additional_row_requires_its_bound_source(
        self, tmp_path: Path, monkeypatch, backing: str
    ) -> None:
        import typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main

        self._project(tmp_path)
        store = tmp_path / "rebrew-data.toml"
        store.write_text(
            store.read_text()
            + f'\n["CLIENT.0x3000"]\nname = "g_old"\nfile = "{backing}"\nsize = 4\n'
        )
        (tmp_path / "stubs").mkdir()
        scaffold = tmp_path / "stubs" / "symbols.c"
        scaffold.write_text("int g_old;\n")
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        app = typer.Typer()
        app.command()(main)
        runner = CliRunner()
        args = ["g_old", "g_new", "--data", "--include-data-row", "client.0x3000", "--json"]
        before = snapshot(tmp_path)
        refused = runner.invoke(app, [*args, "--dry-run"])
        assert refused.exit_code == 2, refused.output
        assert snapshot(tmp_path) == before
        selected = [*args, "--include-scaffold", "stubs/symbols.c"]
        preview = runner.invoke(app, [*selected, "--dry-run"])
        if backing.endswith("missing.c"):
            assert preview.exit_code == 2, preview.output
            assert snapshot(tmp_path) == before
            return
        assert preview.exit_code == 0, preview.output
        result = runner.invoke(
            app, [*selected, "--expected-digest", cli_payload(preview)["input_digest"]]
        )
        assert result.exit_code == 0, result.output
        assert get_data_entry(tmp_path, 0x3000, "CLIENT")["name"] == "g_new"
        assert scaffold.read_text() == "int g_new;\n"

    def test_rename_data_follows_link_symbol(self, tmp_path: Path, monkeypatch) -> None:
        """The native linker symbol of the renamed definition keeps its decoration."""
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        self._project(tmp_path)
        store = tmp_path / "rebrew-data.toml"
        write_store_fixture(
            store, store.read_text(encoding="utf-8") + 'link_symbol = "_g_old"\n', encoding="utf-8"
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        res = CliRunner().invoke(app, ["g_old", "g_new", "--data"])
        assert res.exit_code == 0, res.output
        assert get_data_entry(tmp_path, 0x2000, "SERVER").get("link_symbol") == "_g_new"

    def test_rename_data_updates_header(self, tmp_path: Path, monkeypatch) -> None:
        """A header extern is a declaration of the same global and is renamed."""
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        self._project(tmp_path)
        (tmp_path / "src" / "g.h").write_text("extern int g_old;\n", encoding="utf-8")
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        res = CliRunner().invoke(app, ["g_old", "g_new", "--data"])
        assert res.exit_code == 0, res.output
        header = (tmp_path / "src" / "g.h").read_text(encoding="utf-8")
        assert header == "extern int g_new;\n"

    def test_rename_data_dry_run(self, tmp_path: Path, monkeypatch) -> None:
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        self._project(tmp_path)
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        res = CliRunner().invoke(app, ["g_old", "g_new", "--data", "--dry-run"])
        assert res.exit_code == 0, res.output
        assert get_data_entry(tmp_path, 0x2000, "SERVER").get("name") == "g_old"

    def test_rename_data_read_error_aborts_before_metadata(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Unreadable source must abort before rewriting rebrew-data.toml."""
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        self._project(tmp_path)
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))

        def _boom(_path: Path) -> tuple[str, str]:
            raise OSError(13, "Permission denied")

        monkeypatch.setattr("rebrew.source.rename_ops.read_source_text", _boom)
        res = CliRunner().invoke(app, ["g_old", "g_new", "--data"])
        assert res.exit_code != 0
        assert get_data_entry(tmp_path, 0x2000, "SERVER").get("name") == "g_old"

    def test_rename_data_metadata_only(self, tmp_path: Path, monkeypatch) -> None:
        """A metadata-only entry (no marker) renames via the metadata store."""
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        write_source(
            src / "use.c",
            "/* ADDRESS: SERVER 0x1000 */\nint f(void){return $SG18890;}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n["SERVER.0x313fc"]\nname = "$SG18890"\nsize = 4\n',
            encoding="utf-8",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        res = CliRunner().invoke(app, ["0x313fc", "g_100313fc", "--data"])
        assert res.exit_code == 0, res.output
        assert get_data_entry(tmp_path, 0x313FC, "SERVER").get("name") == "g_100313fc"
        text = (src / "use.c").read_text(encoding="utf-8")
        assert "g_100313fc" in text

    def test_rename_data_metadata_only_dry_run(self, tmp_path: Path, monkeypatch) -> None:
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        write_source(
            src / "use.c",
            "/* ADDRESS: SERVER 0x1000 */\nint f(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n["SERVER.0x313fc"]\nname = "$SG18890"\nsize = 4\n',
            encoding="utf-8",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        res = CliRunner().invoke(app, ["$SG18890", "g_100313fc", "--data", "--dry-run"])
        assert res.exit_code == 0, res.output
        assert get_data_entry(tmp_path, 0x313FC, "SERVER").get("name") == "$SG18890"

    def test_rename_data_metadata_only_unreadable_sibling_aborts(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """One unreadable source must abort the metadata-only rename too.

        The candidate scan skipped it, so the write loop never aborted: the
        TOML entry took the new name, the file kept the old one, and the
        command reported success.
        """
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        src = tmp_path / "src"
        src.mkdir(exist_ok=True)
        write_source(
            src / "use.c",
            "/* ADDRESS: SERVER 0x1000 */\nint f(void){return $SG18890;}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        locked = src / "locked.c"
        locked.write_text("int g(void){ return $SG18890; }\n", encoding="utf-8")
        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n["SERVER.0x313fc"]\nname = "$SG18890"\nsize = 4\n',
            encoding="utf-8",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        real_read = rename_ops.read_source_text

        def _read(path: Path) -> tuple[str, str]:
            if path == locked:
                raise PermissionError(13, "Permission denied")
            return real_read(path)

        monkeypatch.setattr(rename_ops, "read_source_text", _read)
        res = CliRunner().invoke(app, ["$SG18890", "g_100313fc", "--data"])
        assert res.exit_code != 0
        assert redact_log_personal_data(str(locked)) in res.output
        assert get_data_entry(tmp_path, 0x313FC, "SERVER").get("name") == "$SG18890"
        assert "$SG18890" in locked.read_text(encoding="utf-8")

    def test_rename_data_source_file_outside_source_roots_errors(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A data entry filepath escaping the source roots fails before any
        write: it is joined onto reversed_dir and rewritten, so `../` would
        edit a file outside the tree."""
        from types import SimpleNamespace

        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        self._project(tmp_path)
        outside = tmp_path.parent / "outside_data_rename.c"
        outside.write_text("int g_old;\n", encoding="utf-8")
        entries = [
            SimpleNamespace(
                name="g_old",
                symbol="g_old",
                filepath="../../outside_data_rename.c",
                va=0x2000,
                module="SERVER",
                is_data=True,
            )
        ]
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        monkeypatch.setattr("rebrew.source.rename.scan_reversed_dir", lambda *a, **kw: entries)
        res = CliRunner().invoke(app, ["g_old", "g_new", "--data"])
        assert res.exit_code != 0
        assert "escapes the source roots" in res.output
        assert outside.read_text(encoding="utf-8") == "int g_old;\n"
        assert get_data_entry(tmp_path, 0x2000, "SERVER").get("name") == "g_old"

    def test_rename_data_collision_refused(self, tmp_path: Path, monkeypatch) -> None:
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)

        self._project(tmp_path)
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        res = CliRunner().invoke(app, ["g_old", "f", "--data"])
        assert res.exit_code == 2
        assert "would create a duplicate symbol" in res.output
        assert get_data_entry(tmp_path, 0x2000, "SERVER").get("name") == "g_old"

    def test_rename_data_onto_decorated_function_symbol_errors(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A function symbol ``hook@@12`` is the C name ``hook``.

        The data collision check compared the symbol to ``hook`` and
        ``_hook`` only, so a different stored label hid the decoration.
        ``hoo`` is not ``hook``.
        """
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)
        src = tmp_path / "src"
        src.mkdir()
        (src / "g.c").write_text("int g_old;\n", encoding="utf-8")
        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n["SERVER.0x2000"]\nname = "g_old"\nsize = 4\nsection = ".data"\n',
            encoding="utf-8",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))
        data = SimpleNamespace(
            name="g_old", symbol="g_old", filepath="g.c", va=0x2000, module="SERVER", is_data=True
        )

        def scan_for(symbol: str):
            return lambda d, cfg=None, similarity=True, inventory_only=False: [
                data,
                SimpleNamespace(
                    name="ghidra_hook",
                    symbol=symbol,
                    filepath="h.c",
                    va=0x1000,
                    module="SERVER",
                    is_data=False,
                ),
            ]

        for symbol in ("_hook@8", "hook@@12", "@hook@4"):
            monkeypatch.setattr("rebrew.source.rename.scan_reversed_dir", scan_for(symbol))
            res = CliRunner().invoke(app, ["g_old", "hook", "--data"])
            assert res.exit_code == 2
            assert "would create a duplicate symbol" in res.output
            assert get_data_entry(tmp_path, 0x2000, "SERVER").get("name") == "g_old"

        monkeypatch.setattr("rebrew.source.rename.scan_reversed_dir", scan_for("hook@@12"))
        res = CliRunner().invoke(app, ["g_old", "hoo", "--data", "--dry-run"])
        assert res.exit_code == 0
        assert "duplicate symbol" not in res.output

    def test_metadata_only_rename_onto_decorated_symbol_errors(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A global with no marker still shares the linker's namespace.

        The metadata-only collision check compared labels, so a function
        symbol ``_hook``, ``_hook@8``, ``hook@@12``, or ``@hook@4`` did
        not block the rename. ``hoo`` is not ``hook``.
        """
        import typer as _typer
        from typer.testing import CliRunner

        from rebrew.metadata.data import get_data_entry
        from rebrew.source.rename import main as _rename_main

        app = _typer.Typer()
        app.command()(_rename_main)
        src = tmp_path / "src"
        src.mkdir()
        (src / "g.c").write_text("int g_old;\n", encoding="utf-8")
        write_store_fixture(
            tmp_path / "rebrew-data.toml",
            'format = 2\n["SERVER.0x2000"]\nname = "g_old"\nsize = 4\nsection = ".data"\n',
            encoding="utf-8",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: self._cfg(tmp_path))

        def scan_for(symbol: str):
            return lambda d, cfg=None, similarity=True, inventory_only=False: [
                SimpleNamespace(
                    name="ghidra_hook",
                    symbol=symbol,
                    filepath="h.c",
                    va=0x1000,
                    module="SERVER",
                    is_data=False,
                ),
            ]

        for symbol in ("_hook", "_hook@8", "hook@@12", "@hook@4"):
            monkeypatch.setattr("rebrew.source.rename.scan_reversed_dir", scan_for(symbol))
            res = CliRunner().invoke(app, ["g_old", "hook", "--data"])
            assert res.exit_code == 2, symbol
            assert "would create a duplicate symbol" in res.output
            assert get_data_entry(tmp_path, 0x2000, "SERVER").get("name") == "g_old"

        monkeypatch.setattr("rebrew.source.rename.scan_reversed_dir", scan_for("hook@@12"))
        res = CliRunner().invoke(app, ["g_old", "hoo", "--data", "--dry-run"])
        assert res.exit_code == 0
        assert "duplicate symbol" not in res.output


class TestUnderscoreNameDerivation:
    def test_double_underscore_symbol_matches_the_underscored_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A function named `_foo` carries the cdecl symbol `__foo`.
        `lstrip("_")` produced `foo`, so the rename either matched nothing or
        rewrote an unrelated `foo` in the same project."""
        target = _src(
            tmp_path, "a.c", "int _foo(void) { return 1; }\nint foo(void) { return 2; }\n"
        )
        _patch_sources(monkeypatch, [target])
        count = rename_function_everywhere(_cfg(tmp_path), target, "_foo", "__foo", "renamed_fn")
        assert count == 1
        text = target.read_text(encoding="utf-8")
        assert "int renamed_fn(void)" in text
        # The unrelated foo definition stays unchanged.
        assert "int foo(void) { return 2; }" in text


class TestProtectedSpans:
    def test_substitution_skips_literals_and_macro_names(self) -> None:
        """Literals and a macro's own name are not occurrences of the function.

        A raw-text substitution rewrote ``puts("foo")``, changing the data a
        byte-matched function emits.
        """
        from rebrew.source.c_rename import ORDINARY_ROLES, ParsedSource, occurrences, rewrite

        src = ParsedSource.parse(
            "int foo(void) { return 1; }\n"
            'void caller(void) { puts("foo"); foo(); }\n'
            "#define foo(x) ((x) + 1)\n"
        )
        spans = [(o.start, o.end) for o in occurrences(src, "foo") if o.role in ORDINARY_ROLES]
        out = rewrite(src, spans, "bar")
        assert "int bar(void)" in out
        assert "bar();" in out
        assert 'puts("foo")' in out
        assert "#define foo(x)" in out

    def test_a_macro_body_is_parsed_once_for_all_its_occurrences(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An X-macro body holding a name many times was parsed again for each occurrence."""
        from rebrew.source import c_rename
        from rebrew.source.c_rename import ParsedSource, occurrences

        uses = 200
        body = " + ".join(["foo"] * uses) + " + p->foo + q. \t foo + 'foo' /* foo */"
        src = ParsedSource.parse(f"#define TABLE {body}\nint foo;\n")
        parses = [0]
        real_parse = c_rename.parse_c_source

        def counted(text: str) -> Any:
            parses[0] += 1
            return real_parse(text)

        monkeypatch.setattr(c_rename, "parse_c_source", counted)
        roles = [o.role for o in occurrences(src, "foo")]
        assert roles == [
            *["macro"] * uses,
            "macro_member",
            "macro_member",
            "literal",
            "comment",
            "ident",
        ]
        assert parses[0] == 1

    def test_word_boundary_is_unicode(self) -> None:
        """A non-ASCII letter is part of the word: ``éfoo`` is not ``foo``."""
        from rebrew.source.c_rename import ParsedSource, occurrences

        src = ParsedSource.parse("int éfoo; int foo(void);\n")
        assert [o.column for o in occurrences(src, "foo")] == [15]

    def test_macro_name_spans_cover_defines(self) -> None:
        from rebrew.c_syntax.parser import protected_spans

        src = "int foo(void) { return 1; }\n#define foo 2\nchar c = 'f';\n"
        spans = [src.encode("utf-8")[s:e].decode("utf-8") for s, e in protected_spans(src)]
        # Exactly two spans: the macro's NAME (not its body) and the char literal.
        # The function's own name is NOT protected (it must be renamed).
        assert spans == ["foo", "'f'"]

    def test_only_same_name_bindings_hide_function_references(self) -> None:
        from rebrew.source.c_rename import ParsedSource, function_reference_occurrences

        source = """extern int target(void);
int g, h, i;
int one(void) {
    target();
    { int target = 2; h = target; }
    return target();
}
int two(int target) { return target; }
int three(void) {
    for (int target = 0; target < 1; ++target) { h = target; }
    return target();
}
int (*last)(void) = target;
"""
        found = function_reference_occurrences(ParsedSource.parse(source), "target")
        assert [hit.line for hit in found] == [1, 4, 6, 11, 13]

    @pytest.mark.parametrize("shadowed", [False, True])
    def test_references_after_conditional_record_boundaries(self, shadowed: bool) -> None:
        from rebrew.source.c_rename import ParsedSource, function_reference_occurrences

        params = "int x, int (*target)(int, int)" if shadowed else "int x"
        source = (
            "extern int target(int, int);\n"
            f"int caller({params}) {{\n"
            """\
struct {
    int head;
#ifndef ALT
} first;
struct {
#endif
    int tail;
#ifdef ALT
} whole;
#else
} last;
#endif
{
    if (x) {
        x = (int) target(x, 0);
        x = (int) target(x, 1);
    }
    return x;
}
return x;
}
"""
        )
        found = function_reference_occurrences(ParsedSource.parse(source), "target")
        assert [hit.line for hit in found] == ([1] if shadowed else [1, 17, 18])

    @pytest.mark.parametrize("directive", ["#elifdef B", "#elifndef B"])
    def test_a_call_under_elifdef_is_a_reference(self, directive: str) -> None:
        """The binding walk skipped ``#elifdef`` branches, so a rename left this call behind."""
        from rebrew.source.c_rename import ParsedSource, function_reference_occurrences

        source = (
            "int target(void);\n#ifdef A\nint a(void) { return target(); }\n"
            f"{directive}\nint b(void) {{ return target(); }}\n#endif\n"
        )
        found = function_reference_occurrences(ParsedSource.parse(source), "target")
        assert [source.count("\n", 0, o.start) + 1 for o in found] == [1, 3, 5]


class TestReferenceBindingDigest:
    @pytest.mark.parametrize("when", ["after-validation", "at-stage-rename"])
    def test_apply_preserves_a_concurrent_editor_save(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, when: str
    ) -> None:
        import os

        from rebrew.metadata import source_provenance

        self._project(tmp_path, monkeypatch)
        preview = self._invoke("--dry-run")
        assert preview.exit_code == 0, preview.output
        digest = cli_payload(preview)["input_digest"]
        path = tmp_path / "caller.c"
        edited = path.read_bytes() + b"/* concurrent editor save */\n"
        replace = os.replace

        def editor_save() -> None:
            replacement = path.with_suffix(".editor-save")
            replacement.write_bytes(edited)
            replace(replacement, path)

        if when == "after-validation":
            check = source_provenance.rename_source_provenance

            def save_after_preview(*args: Any, **kwargs: Any) -> Any:
                result = check(*args, **kwargs)
                if kwargs.get("dry_run"):
                    editor_save()
                return result

            monkeypatch.setattr(source_provenance, "rename_source_provenance", save_after_preview)
        else:

            def save_at_stage(source: Path, target: Path) -> None:
                if Path(source) == path and Path(target).name.startswith(".rebrew-stage-"):
                    editor_save()
                replace(source, target)

            monkeypatch.setattr(os, "replace", save_at_stage)

        result = self._invoke("--expected-digest", digest)
        assert path.read_bytes() == edited, result.output
        assert result.exit_code == 2, result.output

    def _project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
        from rebrew.metadata.functions import save_metadata

        _src(tmp_path, "api.h", "typedef int Result;\n")
        _src(tmp_path, "builder.c", '#include "api.h"\nResult BuildEvent(void) { return 1; }\n')
        _src(
            tmp_path,
            "caller.c",
            '#include "api.h"\nResult placeholder(void); '
            "Result caller(void) { return placeholder(); }\n",
        )
        save_metadata(
            tmp_path,
            {
                ("CLIENT", 0x1000): {
                    "file": "builder.c",
                    "kind": "FUNCTION",
                    "name": "BuildEvent",
                    "symbol": "_BuildEvent",
                    "size": 6,
                    "status": "EXACT",
                }
            },
        )
        cfg = _cfg(tmp_path)
        cfg.root, cfg.module, cfg.source_ext = tmp_path, "CLIENT", ".c"
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        return cfg

    def _invoke(self, *args: str) -> Any:
        from typer.testing import CliRunner

        from rebrew.source.rename import app

        return CliRunner().invoke(app, ["--json", *args, "placeholder", "CLIENT.0x1000"])

    def test_guarded_apply_preserves_destination_identity_and_verdict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        self._project(tmp_path, monkeypatch)
        before = snapshot(tmp_path)
        preview = self._invoke("--dry-run")
        assert preview.exit_code == 0, preview.output
        payload = cli_payload(preview)
        assert len(payload["input_digest"]) == 64
        assert {Path(p).name for p in payload["input_hashes"]} >= {
            "caller.c",
            "api.h",
            "builder.c",
            "rebrew-functions.toml",
        }
        assert snapshot(tmp_path) == before
        destination = (tmp_path / "builder.c").read_bytes()
        metadata = (tmp_path / "rebrew-functions.toml").read_bytes()
        result = self._invoke("--expected-digest", payload["input_digest"])
        assert result.exit_code == 0, result.output
        assert "placeholder" not in (tmp_path / "caller.c").read_text()
        assert (tmp_path / "builder.c").read_bytes() == destination
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == metadata

    @pytest.mark.parametrize("input_name", ["caller.c", "api.h", "builder.c", "store"])
    @pytest.mark.parametrize("apply_via", ["cli", "api"])
    def test_stale_inputs_refuse_before_writes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, input_name: str, apply_via: str
    ) -> None:
        from rebrew.metadata.functions import update_field

        cfg = self._project(tmp_path, monkeypatch)
        plan = rename_ops.plan_function_reference_binding(
            cfg, "placeholder", rename_ops.Selection("function", "CLIENT", 0x1000)
        )
        if input_name == "store":
            update_field(tmp_path, 0x1000, "size", 7, module="CLIENT")
        else:
            path = tmp_path / input_name
            path.write_text(path.read_text() + "/* changed after review */\n")
        changed = snapshot(tmp_path)
        if apply_via == "api":
            with pytest.raises(rename_ops.RenameError, match="inputs changed"):
                rename_ops.apply_rename_plan(cfg, plan)
        else:
            result = self._invoke("--expected-digest", plan.input_digest)
            assert result.exit_code == 2, result.output
            assert "changed; review a new preview" in result.output
        assert snapshot(tmp_path) == changed


class TestFunctionReferenceBinding:
    @pytest.mark.parametrize("preview", [True, False])
    @pytest.mark.parametrize("conflict", [None, "other-target-definition", "missing", "escape"])
    @pytest.mark.parametrize("return_type", ["int", "z_off_t"])
    def test_binds_compiled_library_outside_reversed_dir(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        preview: bool,
        conflict: str | None,
        return_type: str,
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.metadata.functions import record_function_identity
        from rebrew.source.rename import app

        source_dir = tmp_path / "src"
        source_dir.mkdir()
        vendor_dir = tmp_path / "vendor"
        vendor_dir.mkdir()
        _src(
            vendor_dir,
            "external.h",
            "#define ZEXPORT\ntypedef long z_off_t;\ntypedef void *gzFile;\n",
        )
        provider = _src(
            vendor_dir,
            "writer.c",
            '#include "external.h"\n'
            f"{return_type} ZEXPORT gzseek (file, offset, whence) "
            "gzFile file; z_off_t offset; int whence; { return offset + whence; }\n",
        )
        caller = _src(
            source_dir,
            "caller.c",
            '#include "../vendor/external.h"\n'
            f"{return_type} placeholder(gzFile, z_off_t, int); "
            "int caller(void) { return placeholder(0, 2, 3); }\n",
        )
        record_function_identity(
            tmp_path,
            module="CLIENT",
            va=0x1000,
            file="vendor/writer.c",
            kind="LIBRARY",
            name="gzseek",
            symbol="_gzseek",
        )
        if conflict == "other-target-definition":
            _src(vendor_dir, "twin.c", "int gzseek(int x) { return x + 1; }\n")
            record_function_identity(
                tmp_path,
                module="OTHER",
                va=0x2000,
                file="vendor/twin.c",
                kind="LIBRARY",
                name="gzseek",
                symbol="_gzseek",
            )
        elif conflict == "missing":
            provider.unlink()
        elif conflict == "escape":
            provider.unlink()
            provider.symlink_to(tmp_path.parent / "outside-writer.c")
        cfg = _cfg(tmp_path)
        cfg.root, cfg.reversed_dir, cfg.module, cfg.source_ext = (
            tmp_path,
            source_dir,
            "CLIENT",
            ".c",
        )
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        before = snapshot(tmp_path)
        result = CliRunner().invoke(
            app, ["--json", *(["--dry-run"] if preview else []), "placeholder", "CLIENT.0x1000"]
        )
        if conflict is None:
            assert result.exit_code == 0, result.output
            assert cli_payload(result)["rows"] == []
        else:
            assert result.exit_code == 2, result.output
            reason = {
                "other-target-definition": "one external function definition",
                "missing": "these sources do not exist",
                "escape": "escapes the project",
            }[conflict]
            assert reason in result.output
        for path, content in before.items():
            expected = (
                content.replace(b"placeholder", b"gzseek")
                if path == caller and conflict is None and not preview
                else content
            )
            assert path.read_bytes() == expected

    @pytest.mark.parametrize(
        "header_text",
        [
            SourceFixture(
                "\n// _free\n",
                {"CLIENT.0x1000": {"kind": "LIBRARY", "name": "free", "symbol": "_free"}},
            ),
            "void free(void*);\n",
        ],
    )
    @pytest.mark.parametrize("preview", [True, False])
    def test_binds_linked_library_without_creating_source_or_changing_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, preview: bool, header_text: str
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.metadata.functions import record_function_identity
        from rebrew.source.rename import app

        header = _src(tmp_path, "library_crt.h", header_text)
        caller = _src(
            tmp_path,
            "caller.c",
            "void placeholder(void*); void caller(void* p) { placeholder(p); }\n",
        )
        _src(tmp_path, "other.c", "void free(void*); void other(int free) { free++; }\n")
        record_function_identity(
            tmp_path,
            module="CLIENT",
            va=0x1000,
            file="library_crt.h",
            kind="LIBRARY",
            name="free",
            symbol="_free",
        )
        cfg = _cfg(tmp_path)
        cfg.root, cfg.module, cfg.source_ext = tmp_path, "CLIENT", ".c"
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        original = caller.read_bytes()
        metadata = (tmp_path / "rebrew-functions.toml").read_bytes()
        result = CliRunner().invoke(
            app, ["--json", *(["--dry-run"] if preview else []), "placeholder", "CLIENT.0x1000"]
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["rows"] == []
        assert caller.read_bytes() == (
            original if preview else original.replace(b"placeholder", b"free")
        )
        assert header.read_text() == header_text
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == metadata
        assert not any("free(void* p) {" in p.read_text() for p in tmp_path.glob("*.c"))

    @pytest.mark.parametrize("conflict", ["missing-header", "project-definition", "variable"])
    def test_refuses_unbacked_or_shadowed_library_binding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, conflict: str
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.metadata.functions import record_function_identity
        from rebrew.source.rename import app

        if conflict != "missing-header":
            _src(
                tmp_path,
                "library_crt.h",
                SourceFixture(
                    "\n// _free\n",
                    {"CLIENT.0x1000": {"kind": "LIBRARY", "name": "free", "symbol": "_free"}},
                ),
            )
        caller = _src(tmp_path, "caller.c", "void placeholder(void*);\n")
        if conflict == "project-definition":
            _src(tmp_path, "shadow.c", "void free(void* p) {}\n")
        elif conflict == "variable":
            caller.write_text("void placeholder(void*); extern int free;\n")
        record_function_identity(
            tmp_path,
            module="CLIENT",
            va=0x1000,
            file="library_crt.h",
            kind="LIBRARY",
            name="free",
            symbol="_free",
        )
        cfg = _cfg(tmp_path)
        cfg.root, cfg.module, cfg.source_ext = tmp_path, "CLIENT", ".c"
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        metadata = (tmp_path / "rebrew-functions.toml").read_bytes()
        result = CliRunner().invoke(app, ["--json", "placeholder", "CLIENT.0x1000"])
        assert result.exit_code == 2, result.output
        expected = "void placeholder(void*);" + (
            " extern int free;" if conflict == "variable" else ""
        )
        assert caller.read_text() == expected + "\n"
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == metadata

    def _invoke(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *args: str) -> Any:
        from typer.testing import CliRunner

        from rebrew.metadata.functions import record_function_identity
        from rebrew.source.rename import app

        record_function_identity(
            tmp_path,
            module="CLIENT",
            va=0x1000,
            file="builder.c",
            kind="FUNCTION",
            name="BuildEvent",
            symbol="_BuildEvent",
        )
        cfg = _cfg(tmp_path)
        cfg.root = tmp_path
        cfg.module = "CLIENT"
        cfg.source_ext = ".c"
        monkeypatch.setattr("rebrew.source.rename.require_config", lambda **kw: cfg)
        return CliRunner().invoke(app, ["--json", *args, "placeholder", "CLIENT.0x1000"])

    def test_preview_and_apply_preserve_destination_and_metadata(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        builder = _src(tmp_path, "builder.c", "int BuildEvent(void) { return 1; }\n")
        caller = _src(
            tmp_path,
            "caller.c",
            "int placeholder(void); int caller(void) { return placeholder(); }\n"
            'char *label = "placeholder"; /* placeholder */\n',
        )
        original = caller.read_bytes()
        preview = self._invoke(tmp_path, monkeypatch, "--dry-run")
        assert preview.exit_code == 0, preview.output
        plan = cli_payload(preview)
        assert plan["new_name"] == "BuildEvent"
        assert plan["rows"] == []
        assert plan["files_updated"] == 1
        assert caller.read_bytes() == original
        metadata = (tmp_path / "rebrew-functions.toml").read_bytes()
        result = self._invoke(tmp_path, monkeypatch)
        assert result.exit_code == 0, result.output
        assert caller.read_text() == (
            "int BuildEvent(void); int caller(void) { return BuildEvent(); }\n"
            'char *label = "placeholder"; /* placeholder */\n'
        )
        assert builder.read_text() == "int BuildEvent(void) { return 1; }\n"
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == metadata

    @pytest.mark.parametrize("retained", [False, True])
    def test_reference_binding_leaves_retired_sources_unchanged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, retained: bool
    ) -> None:
        from rebrew.metadata.binding_history import change_source_binding
        from rebrew.metadata.functions import record_function_identity

        _src(tmp_path, "builder.c", "int BuildEvent(void) { return 1; }\n")
        retired = _src(
            tmp_path,
            "retired.c",
            "int placeholder(void) { return 0; }\nint retained(void) { return 2; }\n",
        )
        caller = _src(tmp_path, "caller.c", "int placeholder(void);\n")
        record_function_identity(
            tmp_path,
            module="CLIENT",
            va=0x2000,
            file="retired.c",
            kind="FUNCTION",
            name="placeholder",
            symbol="_placeholder",
        )
        change_source_binding(
            tmp_path,
            "CLIENT",
            0x2000,
            reason="Reviewed obsolete provider",
            project_root=tmp_path,
        )
        if retained:
            record_function_identity(
                tmp_path,
                module="OTHER",
                va=0x3000,
                file="retired.c",
                kind="FUNCTION",
                name="retained",
                symbol="_retained",
            )
        original = retired.read_bytes()
        preview = self._invoke(tmp_path, monkeypatch, "--dry-run")
        if retained:
            assert preview.exit_code != 0, preview.output
            assert caller.read_text() == "int placeholder(void);\n"
        else:
            assert preview.exit_code == 0, preview.output
            assert [f["file"] for f in cli_payload(preview)["files"]] == ["caller.c"]
            result = self._invoke(tmp_path, monkeypatch)
            assert result.exit_code == 0, result.output
            assert caller.read_text() == "int BuildEvent(void);\n"
        assert retired.read_bytes() == original

    @pytest.mark.parametrize(
        "conflict",
        [
            "int placeholder(void) { return 0; }",
            "extern int placeholder;",
            "int caller(int placeholder) { return placeholder; }",
            "int placeholder(void); int caller(int placeholder) { return placeholder; }",
            "int (*placeholder)(void);",
            "typedef int placeholder(void);",
            "static int placeholder(void);",
            "#define placeholder() 0",
            SourceFixture(
                "\n// _placeholder\nint placeholder(void);",
                {
                    "CLIENT.0x2000": {
                        "kind": "LIBRARY",
                        "name": "placeholder",
                        "symbol": "_placeholder",
                    }
                },
            ),
            "extern int BuildEvent; int placeholder(void);",
            "#define BuildEvent() 1\nint placeholder(void);",
        ],
    )
    def test_rejects_non_placeholder_names_without_writes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, conflict: str
    ) -> None:
        builder = _src(tmp_path, "builder.c", "int BuildEvent(void) { return 1; }\n")
        caller = _src(tmp_path, "caller.c", conflict + "\n")
        result = self._invoke(tmp_path, monkeypatch)
        assert result.exit_code != 0, result.output
        assert builder.read_text() == "int BuildEvent(void) { return 1; }\n"
        assert caller.read_text() == conflict + "\n"

    @pytest.mark.parametrize(
        "destination",
        [
            "static int BuildEvent(void) { return 1; }",
            "int Other(void) { return 1; }",
            "int BuildEvent;",
            "int BuildEvent(void);",
        ],
    )
    def test_requires_external_destination_definition(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, destination: str
    ) -> None:
        builder = _src(tmp_path, "builder.c", destination + "\n")
        caller = _src(tmp_path, "caller.c", "int placeholder(void);\n")
        result = self._invoke(tmp_path, monkeypatch)
        assert result.exit_code != 0, result.output
        assert builder.read_text() == destination + "\n"
        assert caller.read_text() == "int placeholder(void);\n"

    def test_rejects_independent_destination_twin(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _src(tmp_path, "builder.c", "int BuildEvent(void) { return 1; }\n")
        _src(tmp_path, "twin.c", "int BuildEvent(void) { return 2; }\n")
        caller = _src(tmp_path, "caller.c", "int placeholder(void);\n")
        result = self._invoke(tmp_path, monkeypatch)
        assert result.exit_code != 0, result.output
        assert caller.read_text() == "int placeholder(void);\n"

    def test_rejects_managed_library_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import record_function_identity

        _src(tmp_path, "builder.c", "int BuildEvent(void) { return 1; }\n")
        caller = _src(tmp_path, "caller.c", "int placeholder(void);\n")
        record_function_identity(
            tmp_path,
            module="CLIENT",
            va=0x2000,
            file="caller.c",
            kind="LIBRARY",
            name="placeholder",
            symbol="_placeholder",
        )
        result = self._invoke(tmp_path, monkeypatch)
        assert result.exit_code != 0, result.output
        assert caller.read_text() == "int placeholder(void);\n"

    @pytest.mark.parametrize(
        "declaration,kind",
        [
            ("int (*name)(void);", "variable"),
            ("int *name(void) { return 0; }", "function"),
            ("int (*name(void))(void) { return 0; }", "function"),
            ("int (*name[2])(void);", "variable"),
        ],
    )
    def test_declarator_classification(self, declaration: str, kind: str) -> None:
        from rebrew.source.c_rename import ParsedSource, definitions

        assert [d.kind for d in definitions(ParsedSource.parse(declaration), "name")] == [kind]

    @pytest.mark.parametrize("options", [("--file", "other.c"), ("--all-modules",), ("--data",)])
    def test_rejects_identity_and_non_function_modes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, options: tuple[str, ...]
    ) -> None:
        _src(tmp_path, "builder.c", "int BuildEvent(void) { return 1; }\n")
        caller = _src(tmp_path, "caller.c", "int placeholder(void);\n")
        result = self._invoke(tmp_path, monkeypatch, *options)
        assert result.exit_code != 0, result.output
        assert caller.read_text() == "int placeholder(void);\n"


class TestRenameDoesNotTouchLiterals:
    def test_rename_keeps_string_literal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        a = _src(
            tmp_path,
            "func_a.c",
            'int func_a(void) { puts("func_a"); return 1; }\n',
        )
        _patch_sources(monkeypatch, [a])
        count = rename_function_everywhere(_cfg(tmp_path), a, "func_a", "_func_a", "renamed_fn")
        assert count == 1
        text = (tmp_path / "renamed_fn.c").read_text(encoding="utf-8")
        assert "int renamed_fn(void)" in text
        assert 'puts("func_a")' in text  # literal untouched


def _ownership_project(tmp_path: Path) -> tuple[SimpleNamespace, Path, Path, Path, Path]:
    a = _src(
        tmp_path,
        "a.c",
        SourceFixture(
            "/* ADDRESS: TL 0x1000 */\nint old_fn(void) { return 1; }\n",
            {"TL.0x1000": {"kind": "FUNCTION", "name": "old_fn", "symbol": "_old_fn"}},
        ),
    )
    b = _src(
        tmp_path,
        "b.c",
        SourceFixture(
            "/* ADDRESS: TL 0x2000 */\nint old_fn(void) { return 2; }\n",
            {"TL.0x2000": {"kind": "FUNCTION", "name": "old_fn", "symbol": "_old_fn"}},
        ),
    )
    caller = _src(
        tmp_path,
        "caller.c",
        SourceFixture(
            "extern int old_fn(void);\n/* ADDRESS: TL 0x3000 */\nint caller(void) { return old_fn(); }\n",
            {"TL.0x3000": {"kind": "FUNCTION", "name": "caller", "symbol": "_caller"}},
        ),
    )
    header = _src(tmp_path, "api.h", "extern int old_fn(void);\n")
    cfg = _cfg(tmp_path)
    cfg.target_binary = tmp_path / "native.bin"
    cfg.target_binary.write_bytes(b"native")
    return cfg, a, b, caller, header


class TestReviewedReferenceOwners:
    def test_preserve_unresolved_reference_without_owner_and_guard_its_content(
        self, tmp_path: Path
    ) -> None:
        cfg, a, b, caller, header = _ownership_project(tmp_path)
        owner = rename_ops.Selection("function", "TL", 0x1000)
        kwargs = {
            "store": "function",
            "selected": owner,
            "definition_file": a,
            "reference_owners": {header: owner},
            "preserved_references": {caller},
        }
        plan = rename_ops.plan_symbol_rename(cfg, "old_fn", "new_fn", **kwargs)
        assert plan.as_dict(tmp_path)["preserved_references"] == ["caller.c"]
        assert caller not in {change.path for change in plan.files}
        before = caller.read_text()
        caller.write_text(before + "/* changed */\n")
        with pytest.raises(rename_ops.RenameError, match="inputs changed"):
            rename_ops.apply_rename_plan(cfg, plan)
        caller.write_text(before)
        plan = rename_ops.plan_symbol_rename(cfg, "old_fn", "new_fn", **kwargs)
        rename_ops.apply_rename_plan(cfg, plan)
        assert caller.read_text() == before
        assert "new_fn" in header.read_text()
        assert "old_fn" in b.read_text()

    @pytest.mark.parametrize("preserve_definition", [False, True])
    def test_preserved_reference_rejects_conflicting_owner_or_definition(
        self, tmp_path: Path, preserve_definition: bool
    ) -> None:
        cfg, a, _, caller, header = _ownership_project(tmp_path)
        owner = rename_ops.Selection("function", "TL", 0x1000)
        preserved = a if preserve_definition else caller
        with pytest.raises(rename_ops.RenameError):
            rename_ops.plan_symbol_rename(
                cfg,
                "old_fn",
                "new_fn",
                store="function",
                selected=owner,
                definition_file=a,
                reference_owners={caller: owner, header: owner},
                preserved_references={preserved},
            )

    @pytest.mark.parametrize(
        "issue", ["missing-owner", "wrong-name", "definition", "unused-file", "unassigned-header"]
    )
    def test_invalid_or_incomplete_ownership_refuses_without_writes(
        self, tmp_path: Path, issue: str
    ) -> None:
        cfg, a, b, caller, header = _ownership_project(tmp_path)
        owner = rename_ops.Selection("function", "TL", 0x2000)
        owners = {caller: owner, header: owner}
        if issue in {"missing-owner", "wrong-name"}:
            owners[caller] = rename_ops.Selection(
                "function", "TL", 0x9999 if issue == "missing-owner" else 0x3000
            )
        elif issue == "definition":
            owners[a] = owner
        elif issue == "unused-file":
            owners[_src(tmp_path, "unused.c", "int other;\n")] = owner
        else:
            del owners[header]
        before = top_level_snapshot(tmp_path)
        with pytest.raises(rename_ops.RenameError):
            rename_ops.plan_symbol_rename(
                cfg,
                "old_fn",
                "new_fn",
                store="function",
                selected=rename_ops.Selection("function", "TL", 0x1000),
                definition_file=a,
                reference_owners=owners,
            )
        assert before == top_level_snapshot(tmp_path)

    @pytest.mark.parametrize("keep", [False, True])
    def test_same_target_definition_uses_explicit_reference_owner(
        self, tmp_path: Path, keep: bool
    ) -> None:
        from rebrew.metadata.functions import get_entry

        cfg, a, b, caller, header = _ownership_project(tmp_path)
        owner = rename_ops.Selection("function", "TL", 0x2000 if keep else 0x1000)
        plan = rename_ops.plan_symbol_rename(
            cfg,
            "old_fn",
            "new_fn",
            store="function",
            selected=rename_ops.Selection("function", "TL", 0x1000),
            definition_file=a,
            reference_owners={caller: owner, header: owner},
        )
        assert plan.input_digest and plan.as_dict(tmp_path)["reference_owners"]
        rename_ops.apply_rename_plan(cfg, plan)
        assert "new_fn" in a.read_text()
        assert "old_fn" in b.read_text()
        for path in (caller, header):
            assert ("old_fn" if keep else "new_fn") in path.read_text()
        assert get_entry(tmp_path, 0x1000, "TL")["name"] == "new_fn"
        assert get_entry(tmp_path, 0x2000, "TL")["name"] == "old_fn"

    @pytest.mark.parametrize(
        "changed",
        ["caller", "header", "definition", "metadata", "binary", "new-source", "new-linker"],
    )
    def test_changed_review_inputs_refuse_before_writing(
        self, tmp_path: Path, changed: str
    ) -> None:
        from rebrew.metadata.functions import update_field

        cfg, a, b, caller, header = _ownership_project(tmp_path)
        cfg.root = tmp_path
        owner = rename_ops.Selection("function", "TL", 0x2000)
        plan = rename_ops.plan_symbol_rename(
            cfg,
            "old_fn",
            "new_fn",
            store="function",
            selected=rename_ops.Selection("function", "TL", 0x1000),
            definition_file=a,
            reference_owners={caller: owner, header: owner},
        )
        if changed == "metadata":
            update_field(tmp_path, 0x2000, "note", "concurrent edit", module="TL")
        elif changed == "new-linker":
            path = tmp_path / "layout/client/game.rsp"
            path.parent.mkdir(parents=True)
            path.write_bytes(b"/INCLUDE:_old_fn\n")
        else:
            path = {
                "caller": caller,
                "header": header,
                "definition": a,
                "binary": cfg.target_binary,
                "new-source": tmp_path / "new.c",
            }[changed]
            path.write_bytes((path.read_bytes() if path.exists() else b"") + b"\n/* changed */\n")
        before = snapshot(tmp_path)
        with pytest.raises(rename_ops.RenameError, match="inputs changed"):
            rename_ops.apply_rename_plan(cfg, plan)
        assert before == snapshot(tmp_path)


class TestRenamePathIndex:
    def test_lookups_do_not_rescan_sources_or_confuse_sibling_basenames(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from unittest.mock import Mock

        from rebrew.metadata.functions import identity_file

        files = []
        for directory in ("left", "right"):
            (tmp_path / directory).mkdir()
            files.append(_src(tmp_path, f"{directory}/same.c", "int value;\n"))
        _patch_sources(monkeypatch, files)
        project = rename_ops._Project(_cfg(tmp_path))
        identify = Mock(wraps=identity_file)
        monkeypatch.setattr("rebrew.metadata.functions.identity_file", identify)
        for _ in range(50):
            assert project.path_for_stored("left/same.c") == files[0]
            assert project.path_for_stored("right\\same.c") == files[1]
            assert project.path_for_stored("same.c") is None
            assert project.path_for_stored("") is None
        assert identify.call_count == len(files)
        added = _src(tmp_path, "new.c", "int another;\n")
        _patch_sources(monkeypatch, [*files, added])
        assert rename_ops._Project(_cfg(tmp_path)).path_for_stored("new.c") == added

    def test_annotations_reuse_stores_without_exposing_shared_mappings(
        self, tmp_path: Path
    ) -> None:
        from concurrent.futures import ThreadPoolExecutor

        from rebrew.metadata.data import save_data_metadata
        from rebrew.metadata.functions import save_metadata

        files = [_src(tmp_path, f"f{i}.c", f"int f{i}(void) {{ return {i}; }}\n") for i in range(8)]
        save_metadata(
            tmp_path,
            {
                ("TL", 4096 + i): {"file": path.name, "name": f"f{i}", "kind": "FUNCTION"}
                for i, path in enumerate(files)
            },
        )
        save_data_metadata(
            tmp_path, {("TL", 8192): {"file": files[0].name, "name": "g"}}, expected_hash=None
        )
        cfg: Any = _cfg(tmp_path)
        project = rename_ops._Project(cfg)

        def bound(path: Path) -> set[str]:
            project.function_rows().clear()
            project.data_rows().clear()
            return {row.name for row in project.annotations(path)}

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(bound, files))
        assert results == [{"g", "f0"}, *[{f"f{i}"} for i in range(1, 8)]]
        assert len(project.function_rows()) == len(files)
        assert len(project.data_rows()) == 1

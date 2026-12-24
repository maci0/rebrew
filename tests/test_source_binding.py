"""Reviewed source claims retain native identities and historical comparisons."""

from typing import Any
from unittest.mock import patch
lazy import json
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.config import ProjectConfig
from rebrew.metadata.binding_history import change_source_binding
from rebrew.metadata.bindings import read_source_bindings
from rebrew.metadata.functions import (
    get_entry,
    record_function_identity,
    update_field,
    update_source_status,
)


def _project(tmp_path: Path) -> ProjectConfig:
    src = tmp_path / "src"
    src.mkdir()
    binary = tmp_path / "reference.exe"
    binary.write_bytes(b"native input")
    cfg = ProjectConfig(root=tmp_path, reversed_dir=src, module="GAME", target_binary=binary)
    for name, va in [("f", 0x401000), ("g", 0x402000)]:
        path = src / f"{name}.c"
        path.write_text(f"/* ADDRESS: GAME 0x{va:x} */\nint {name}(void) {{ return 1; }}\n")
        record_function_identity(
            tmp_path,
            module="GAME",
            va=va,
            file=f"src/{name}.c",
            name=name,
            symbol=f"_{name}",
            kind="FUNCTION",
            size=4,
        )
        update_source_status(
            tmp_path,
            "EXACT",
            module="GAME",
            va=va,
            updated_by="verify",
            verification={"status": "EXACT", "writer": "verify", "input_hash": "a" * 64},
        )
    return cfg


def _host_cc_compile(
    selected: ProjectConfig, path: Path, flags: list[str], workdir: Path, **kwargs: Any
) -> tuple[str, str]:
    """Stand in for ``compile_to_obj`` with the host ``cc`` under a GCC profile."""
    import shutil
    import subprocess

    from rebrew.compiler.compile import effective_compile_flags
    from rebrew.compiler.toolchain import TOOLCHAINS

    cc = shutil.which("cc")
    assert cc is not None
    spec = TOOLCHAINS[kwargs["toolchain"] or selected.compiler_profile]
    output = workdir / kwargs["obj_name"]
    includes = kwargs.get("cache_source_dir") or path.parent
    subprocess.run(
        [
            cc,
            *effective_compile_flags(selected, spec, flags, includes),
            f"-I{includes}",
            path.name,
            "-o",
            str(output),
        ],
        cwd=path.parent,
        check=True,
        capture_output=True,
    )
    return str(output), ""


class TestNamedByBuild:
    def test_nfd_name_matches_nfc_include_spelling(self, tmp_path: Path) -> None:
        """An NFD on-disk name is named by an NFC #include spelling (and vice versa)."""
        from rebrew.source.binding import _named_by_build

        cfg = _project(tmp_path)
        target = cfg.reversed_dir / "cafe\u0301.c"
        target.write_text("int cafe(void) { return 1; }\n", encoding="utf-8")
        includer = cfg.reversed_dir / "main.c"
        includer.write_text(
            '#include "caf\u00e9.c"\nint main(void) { return 0; }\n', encoding="utf-8"
        )
        assert _named_by_build(cfg, target)


class TestSourceBindingHistory:
    def test_batch_rebind_checks_review_then_uses_normal_writers(self, tmp_path: Path) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        rows = []
        for name, va in (("h", 0x401000), ("i", 0x402000)):
            source = cfg.reversed_dir / f"{name}.c"
            source.write_text(f"int {name}(void) {{ return 1; }}\n")
            rows.append({"va": f"{va:#x}", "file": f"src/{name}.c", "name": name})
        plan = tmp_path / "pairs.json"
        plan.write_text(json.dumps(rows))
        args = ["rebind-batch", str(plan), "--reason", "reviewed pairs", "--json"]
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            reviewed = CliRunner().invoke(app, [*args, "--dry-run"])
            assert reviewed.exit_code == 0, reviewed.output
            digest = cli_payload(reviewed)["input_digest"]
            stale = CliRunner().invoke(app, [*args, "--expected-digest", "wrong"])
            assert stale.exit_code == 2, stale.output
            assert get_entry(cfg.metadata_dir, 0x401000, "GAME")["name"] == "f"
            applied = CliRunner().invoke(app, [*args, "--expected-digest", digest])
            assert applied.exit_code == 0, applied.output
        assert get_entry(cfg.metadata_dir, 0x401000, "GAME")["name"] == "h"
        assert get_entry(cfg.metadata_dir, 0x402000, "GAME")["name"] == "i"
        assert not get_entry(cfg.metadata_dir, 0x401000, "GAME").get("status")

    def test_preview_preserves_every_file_and_mode(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        before = {
            path: (path.read_bytes(), path.stat()) for path in tmp_path.rglob("*") if path.is_file()
        }
        report = change_source_binding(
            cfg.metadata_dir, "GAME", 0x401000, reason="native proof", dry_run=True
        )
        assert report["previous"]["status"] == "EXACT"
        assert before == {
            path: (path.read_bytes(), path.stat()) for path in tmp_path.rglob("*") if path.is_file()
        }

    def test_retirement_keeps_stored_instruction_counts(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        counts = {"aligned_pairs": 31, "target_instructions": 31, "candidate_instructions": 31}
        update_source_status(
            cfg.metadata_dir,
            "EXACT",
            module="GAME",
            va=0x401000,
            updated_by="verify",
            verification={
                "status": "EXACT",
                "writer": "verify",
                "input_hash": "b" * 64,
                "similarity": 100.0,
                "hunks": 0,
                **counts,
            },
        )
        change_source_binding(cfg.metadata_dir, "GAME", 0x401000, reason="interior of a CRT body")
        previous = get_entry(cfg.metadata_dir, 0x401000, "GAME")["binding_history"][-1]["previous"]
        assert {k: previous["verification"][k] for k in counts} == counts

    def test_retirement_preserves_native_measurement_and_counterpart(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        other = get_entry(cfg.metadata_dir, 0x402000, "GAME")
        before = get_entry(cfg.metadata_dir, 0x401000, "GAME")
        source = cfg.reversed_dir / "f.c"
        source_bytes = source.read_bytes()
        change_source_binding(
            cfg.metadata_dir,
            "GAME",
            0x401000,
            reason="wrong native routine",
            counterpart_va=0x402000,
        )
        row = get_entry(cfg.metadata_dir, 0x401000, "GAME")
        assert row["size"] == before["size"]
        assert row["verification"] == before["verification"]
        assert "file" not in row and "status" not in row
        assert row["binding_history"][-1]["previous"]["status"] == "EXACT"
        assert get_entry(cfg.metadata_dir, 0x402000, "GAME") == other
        assert source.read_bytes() == source_bytes
        assert (
            read_source_bindings(source, metadata_dir=cfg.metadata_dir, project_root=cfg.root) == []
        )
        with pytest.raises(ValueError, match="retired"):
            update_source_status(cfg.metadata_dir, "EXACT", module="GAME", va=0x401000, force=True)
        with pytest.raises(ValueError, match="reviewed rebind"):
            record_function_identity(
                cfg.metadata_dir,
                module="GAME",
                va=0x401000,
                file="src/f.c",
                name="f",
                symbol="_f",
                kind="FUNCTION",
            )

    def test_orphan_anchor_of_a_retired_row_is_skipped_not_fatal(self, tmp_path: Path) -> None:
        """A stale file for a retired row must not fail the whole source scan.

        The historical-anchor guard only excuses the file recorded in the
        retirement history. A different file left over from a skeleton wave (the
        real-world case: a regenerated name) used to raise from
        ``read_source_bindings`` and took every compile down with it.
        """
        cfg = _project(tmp_path)
        change_source_binding(cfg.metadata_dir, "GAME", 0x401000, reason="wrong identity")
        stale = cfg.reversed_dir / "stale.c"
        stale.write_text("/* ADDRESS: GAME 0x401000 */\nvoid stale(void) {}\n")
        assert (
            read_source_bindings(stale, metadata_dir=cfg.metadata_dir, project_root=cfg.root) == []
        )

    def test_retired_tu_is_inactive_and_history_is_not_pruned(self, tmp_path: Path) -> None:
        from rebrew.config import inventory_path_for
        from rebrew.lint import lint_file
        from rebrew.orphans import split_prunable
        from rebrew.source.selection import collect_target_sources

        cfg = _project(tmp_path)
        inventory_path_for(cfg.reversed_dir, cfg).write_text("[]")
        change_source_binding(cfg.metadata_dir, "GAME", 0x401000, reason="wrong identity")
        own, foreign = collect_target_sources(cfg, "GAME")
        assert cfg.reversed_dir / "f.c" in foreign
        assert cfg.reversed_dir / "g.c" in own
        assert not lint_file(cfg.reversed_dir / "f.c", cfg=cfg).errors
        assert (
            split_prunable(
                cfg, [("GAME", 0x401000, "rebrew-functions.toml")], [], include_matched=True
            )
            == []
        )

    def test_rebind_drops_current_verdict_and_keeps_old_anchor_historical(
        self, tmp_path: Path
    ) -> None:
        cfg = _project(tmp_path)
        replacement = cfg.reversed_dir / "replacement.c"
        replacement.write_text("int replacement(void) { return 2; }\n")
        identity = {
            "file": "src/replacement.c",
            "name": "replacement",
            "symbol": "_replacement",
            "kind": "FUNCTION",
        }
        change_source_binding(
            cfg.metadata_dir, "GAME", 0x401000, reason="complete native proof", identity=identity
        )
        row = get_entry(cfg.metadata_dir, 0x401000, "GAME")
        assert row["file"] == identity["file"]
        assert "status" not in row
        assert row["verification"]["status"] == "EXACT"
        assert (
            read_source_bindings(
                cfg.reversed_dir / "f.c", metadata_dir=cfg.metadata_dir, project_root=cfg.root
            )
            == []
        )
        assert (
            read_source_bindings(replacement, metadata_dir=cfg.metadata_dir, project_root=cfg.root)[
                0
            ].symbol
            == "_replacement"
        )

    def test_rebind_replay_is_idempotent(self, tmp_path: Path) -> None:
        from rebrew.metadata.binding_history import change_source_bindings_batch

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "replacement.c").write_text("int replacement(void) { return 2; }\n")
        identity = {
            "file": "src/replacement.c",
            "name": "replacement",
            "symbol": "_replacement",
            "kind": "FUNCTION",
        }
        first = change_source_binding(
            cfg.metadata_dir, "GAME", 0x401000, reason="proof", identity=identity
        )
        assert not first.get("already_applied")
        before = (cfg.metadata_dir / "rebrew-functions.toml").read_bytes()
        second = change_source_binding(
            cfg.metadata_dir, "GAME", 0x401000, reason="proof", identity=identity
        )
        assert second["already_applied"] is True
        assert second["action"] == "rebind"
        assert (cfg.metadata_dir / "rebrew-functions.toml").read_bytes() == before
        assert len(get_entry(cfg.metadata_dir, 0x401000, "GAME")["binding_history"]) == 1
        batch = change_source_bindings_batch(
            cfg.metadata_dir,
            [{"module": "GAME", "va": 0x401000, "reason": "proof", "identity": identity}],
        )
        assert batch["already_applied"] is True
        assert (cfg.metadata_dir / "rebrew-functions.toml").read_bytes() == before

    @pytest.mark.parametrize("field", ["binding_history", "status_history"])
    def test_generic_writer_cannot_forge_history(self, tmp_path: Path, field: str) -> None:
        cfg = _project(tmp_path)
        path = cfg.metadata_dir / "rebrew-functions.toml"
        before = path.read_bytes()
        with pytest.raises(ValueError, match="history"):
            update_field(cfg.metadata_dir, 0x401000, field, [], module="GAME")
        assert path.read_bytes() == before

    def test_stale_store_and_external_inputs_rejected(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        preview = change_source_binding(
            cfg.metadata_dir, "GAME", 0x401000, reason="proof", dry_run=True
        )
        update_field(cfg.metadata_dir, 0x401000, "note", "other edit", module="GAME")
        path = cfg.metadata_dir / "rebrew-functions.toml"
        before = path.read_bytes()
        with pytest.raises(ValueError, match="changed since preview"):
            change_source_binding(
                cfg.metadata_dir,
                "GAME",
                0x401000,
                reason="proof",
                expected_digest=preview["input_digest"],
            )
        with pytest.raises(ValueError, match="review input changed"):
            change_source_binding(
                cfg.metadata_dir,
                "GAME",
                0x401000,
                reason="proof",
                expected_inputs={cfg.target_binary: "0" * 64},
            )
        assert path.read_bytes() == before

    def test_invalid_later_claim_is_never_published(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        path = cfg.metadata_dir / "rebrew-functions.toml"
        before = path.read_bytes(), path.stat()
        with pytest.raises(ValueError):
            change_source_binding(
                cfg.metadata_dir,
                "GAME",
                0x401000,
                reason="proof",
                identity={
                    "file": "../escape.c",
                    "name": "f",
                    "symbol": "_f",
                    "kind": "FUNCTION",
                },
            )
        assert (path.read_bytes(), path.stat()) == before


class TestBindingCommands:
    def test_preview_then_guarded_apply_and_counterpart_preservation(self, tmp_path: Path) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        original = get_entry(cfg.metadata_dir, 0x402000, "GAME")
        args = [
            "retire",
            "0x401000",
            "--reason",
            "wrong routine",
            "--counterpart",
            "0x402000",
            "--json",
        ]
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            preview = CliRunner().invoke(app, [*args, "--dry-run"])
            assert preview.exit_code == 0, preview.output
            digest = cli_payload(preview)["input_digest"]
            cfg.target_binary.write_bytes(b"changed binary")
            rejected = CliRunner().invoke(app, [*args, "--expected-digest", digest])
            assert rejected.exit_code == 2
            assert get_entry(cfg.metadata_dir, 0x401000, "GAME")["status"] == "EXACT"
            preview = CliRunner().invoke(app, [*args, "--dry-run"])
            applied = CliRunner().invoke(
                app, [*args, "--expected-digest", cli_payload(preview)["input_digest"]]
            )
            assert applied.exit_code == 0, applied.output
        assert get_entry(cfg.metadata_dir, 0x402000, "GAME") == original

    def test_retire_skips_the_target_source_scan_that_only_rebind_reads(
        self, tmp_path: Path
    ) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        replacement = cfg.reversed_dir / "h.c"
        replacement.write_text("int h(void) { return 1; }\n")
        scans: list[str] = []

        def scan(*args: Any, **kwargs: Any) -> tuple[list[Path], list[Path]]:
            scans.append("scan")
            return [], []

        with (
            patch("rebrew.source.binding.require_config", return_value=cfg),
            patch("rebrew.source.binding.collect_target_sources", side_effect=scan),
        ):
            retired = CliRunner().invoke(
                app, ["retire", "0x401000", "--reason", "wrong", "--dry-run", "--json"]
            )
            assert retired.exit_code == 0, retired.output
            assert scans == []
            rebound = CliRunner().invoke(
                app,
                ["rebind", "0x401000", str(replacement), "--name", "h", "--reason", "proof"]
                + ["--dry-run", "--json"],
            )
            assert rebound.exit_code == 0, rebound.output
            assert scans == ["scan"]
        assert cli_payload(rebound)["replacement"]["name"] == "h"

    def test_ambiguous_replacement_rejected_without_changes(self, tmp_path: Path) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        source = cfg.reversed_dir / "bad.c"
        source.write_text("int f(void){return 1;}\nint f(void){return 2;}\n")
        before = (cfg.metadata_dir / "rebrew-functions.toml").read_bytes()
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                ["rebind", "0x401000", str(source), "--name", "f", "--reason", "proof", "--json"],
            )
        assert result.exit_code == 2
        assert (cfg.metadata_dir / "rebrew-functions.toml").read_bytes() == before


class TestRebindRejectingControls:
    def test_existing_same_target_definition_cannot_own_second_va(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        before = (cfg.metadata_dir / "rebrew-functions.toml").read_bytes()
        with pytest.raises(ValueError, match="already belongs"):
            change_source_binding(
                cfg.metadata_dir,
                "GAME",
                0x401000,
                reason="proof",
                identity={
                    "file": "src/g.c",
                    "name": "g",
                    "symbol": "_g",
                    "kind": "FUNCTION",
                },
            )
        assert (cfg.metadata_dir / "rebrew-functions.toml").read_bytes() == before

    def test_generated_name_of_another_function_is_rejected(self, tmp_path: Path) -> None:
        """``fcn_00403000`` names the target's own function at 0x403000: a twin
        from another binary must not take that name for 0x401000."""
        import json

        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 4}, {"va": 0x403000, "size": 8}])
        )
        source = cfg.reversed_dir / "twin.c"
        source.write_text("int fcn_00403000(void) { return 1; }\n")
        before = (cfg.metadata_dir / "rebrew-functions.toml").read_bytes()
        args = ["rebind", "0x401000", str(source), "--name", "fcn_00403000"]
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(app, [*args, "--reason", "twin", "--dry-run", "--json"])
        assert result.exit_code == 2
        message = cli_payload(result)["error"]
        assert "0x00403000" in message
        assert "`rebrew source rename fcn_00403000 <new name>" in message
        assert "`--name <new name>`" in message
        assert (cfg.metadata_dir / "rebrew-functions.toml").read_bytes() == before

    def test_name_declared_with_other_types_is_rejected(self, tmp_path: Path) -> None:
        """A caller already declares the name with other parameters: binding the
        twin's definition to it would break that file (MSVC C2198)."""
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "caller.c").write_text(
            "int __cdecl fcn_00405000(void);\nint h(void) { return fcn_00405000(); }\n"
        )
        source = cfg.reversed_dir / "twin.c"
        source.write_text("int __cdecl fcn_00405000(int a, float b) { return a; }\n")
        args = ["rebind", "0x401000", str(source), "--name", "fcn_00405000", "--reason", "twin"]
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(app, [*args, "--dry-run", "--json"])
        assert result.exit_code == 2
        message = cli_payload(result)["error"]
        assert "src/caller.c" in message
        assert "`rebrew source rename fcn_00405000 <new name>" in message
        assert "`--name <new name>`" in message

    def test_unprototyped_declaration_is_compatible(self, tmp_path: Path) -> None:
        """An unspecified list permits int parameters with the same return type and ABI."""
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "caller.c").write_text(
            "extern void fcn_00405000();\nvoid h(void) { fcn_00405000(1); }\n"
        )
        source = cfg.reversed_dir / "twin.c"
        source.write_text("void __cdecl fcn_00405000(int a) { }\n")
        args = ["rebind", "0x401000", str(source), "--name", "fcn_00405000", "--reason", "twin"]
        before = (cfg.metadata_dir / "rebrew-functions.toml").read_bytes()
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(app, [*args, "--dry-run", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["dry_run"] is True
        assert payload["action"] == "rebind"
        assert payload["replacement"]["name"] == "fcn_00405000"
        assert payload["replacement"]["file"] == "src/twin.c"
        assert (cfg.metadata_dir / "rebrew-functions.toml").read_bytes() == before

    def test_direct_call_target_is_a_function(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace

        from rebrew.source.binding import _is_call_target

        # call 0x403000 from 0x401000: rel32 = 0x403000 - 0x401005
        code = b"\x90" + bytes.fromhex("e8fb1f0000") + b"\xc3"
        text = SimpleNamespace(
            name=".text",
            va=0x400FFF,
            size=len(code),
            file_offset=0,
            raw_size=len(code),
            is_code_section=True,
        )
        info = SimpleNamespace(arch="x86_32", sections={".text": text}, data=code)
        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda path: info)
        assert _is_call_target(Path("x.exe"), 0x403000)
        assert not _is_call_target(Path("x.exe"), 0x403004)

    def test_call_prefilter_matches_scalar_disassembly_at_edges(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """NumPy ``0xE8`` prefilter + disasm verify equals scalar scan, lane for lane.

        Covers multiple real calls, an ``0xE8`` byte embedded in
        ``mov eax, imm32`` data (prefilter nominates its target, the
        instruction-boundary disassembly must reject it), a truncated
        call in the final 4 bytes (never nominated), and a call ending
        exactly at the buffer end. A prefilter lane drift (off-by-one in
        ``+5``/rel32) drops a real call or admits the embedded one.
        """
        import struct
        from types import SimpleNamespace

        from rebrew.source.binding import _is_call_target

        va = 0x401000

        def call(at: int, target: int) -> bytes:
            return b"\xe8" + struct.pack("<i", target - (at + 5))

        code = (
            b"\x90" * 3
            + call(va + 3, 0x403000)
            + b"\xc3"
            + b"\xe8\xff\xff\xff\xff"  # call last byte: target va+13
            + b"\xb8\xe8\x00\x00\x00"  # mov eax, 0xe8: embedded opcode byte
            + call(va + 19, 0x403000)  # call ending exactly at buffer end
        )
        assert len(code) == 24
        text = SimpleNamespace(
            name=".text",
            va=va,
            size=len(code),
            file_offset=0,
            raw_size=len(code),
            is_code_section=True,
        )
        info = SimpleNamespace(arch="x86_32", sections={".text": text}, data=code)
        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda path: info)
        assert _is_call_target(Path("x.exe"), 0x403000)
        assert _is_call_target(Path("x.exe"), va + 13)
        # Embedded 0xE8 at offset 15 would target va+20; not a real call.
        assert not _is_call_target(Path("x.exe"), va + 20)
        assert not _is_call_target(Path("x.exe"), 0x403004)

        # Truncated rel32: opcode in the last 4 bytes is never a full call.
        code = b"\x90" * 4 + b"\xe8\xfb\x1f\x00"
        text = SimpleNamespace(
            name=".text",
            va=va,
            size=len(code),
            file_offset=0,
            raw_size=len(code),
            is_code_section=True,
        )
        info = SimpleNamespace(arch="x86_32", sections={".text": text}, data=code)
        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda path: info)
        assert not _is_call_target(Path("x.exe"), 0x403000)

    def test_call_prefilter_forced_lanes_match_scalar_disassembly(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy prefilter and no-numpy disasm agree on every call target.

        ``_is_call_target`` skips the prefilter when the shared probe is
        empty and otherwise rejects a section whose ``0xE8`` lanes miss
        the VA before disasm runs. The edge case above runs whichever
        lane the process already selected, so a rel32 off-by-one in the
        unused lane stays silent. Seeding the probe forces each form;
        an embedded ``0xE8`` and a real call must agree. Dropping the
        real call target is a planted fault the compare must reject.
        """
        import struct
        from types import SimpleNamespace

        import rebrew.utils as utils
        from rebrew.source.binding import _is_call_target

        va = 0x401000

        def call(at: int, target: int) -> bytes:
            return b"\xe8" + struct.pack("<i", target - (at + 5))

        code = (
            b"\x90" * 3
            + call(va + 3, 0x403000)
            + b"\xc3"
            + b"\xb8\xe8\x00\x00\x00"  # mov eax, 0xe8: embedded opcode byte
            + call(va + 14, 0x404000)
        )
        text = SimpleNamespace(
            name=".text",
            va=va,
            size=len(code),
            file_offset=0,
            raw_size=len(code),
            is_code_section=True,
        )
        info = SimpleNamespace(arch="x86_32", sections={".text": text}, data=code)
        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda path: info)

        # Embedded 0xE8 at offset 10 nominates 0xe840100f; not a real call.
        embedded_tgt = 0xE840100F

        def _scan() -> dict[int, bool]:
            return {
                0x403000: _is_call_target(Path("x.exe"), 0x403000),
                0x404000: _is_call_target(Path("x.exe"), 0x404000),
                embedded_tgt: _is_call_target(Path("x.exe"), embedded_tgt),
                0x405000: _is_call_target(Path("x.exe"), 0x405000),
            }

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        scalar = _scan()
        assert scalar[0x403000] and scalar[0x404000]
        assert not scalar[embedded_tgt] and not scalar[0x405000]

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        vector = _scan()
        assert vector == scalar
        # Planted fault: dropping the real call must fail the lane compare.
        assert {**vector, 0x403000: False} != scalar

    def test_call_prefilter_64bit_and_shortest_section_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """64-bit VAs and a 5-byte section agree across the forced lanes.

        Every prefilter test above is x86_32: the 64-bit mask/cast branch,
        a backward (negative rel32) call, and high VAs above uint32 take a
        different lane than any of them. A targets-only 32-bit mask drift,
        a ``+5`` off-by-one, or a ``sec_len`` short-batch skip (<5 must
        still admit the minimal 5-byte call) makes the NumPy prefilter
        reject a real call the scalar disassembly finds. Both forced
        lanes must agree exactly, call target by call target.
        """
        import struct
        from types import SimpleNamespace

        import rebrew.utils as utils
        from rebrew.source.binding import _is_call_target

        def _info(arch: str, va: int, code: bytes) -> SimpleNamespace:
            text = SimpleNamespace(
                name=".text",
                va=va,
                size=len(code),
                file_offset=0,
                raw_size=len(code),
                is_code_section=True,
            )
            return SimpleNamespace(arch=arch, sections={".text": text}, data=code)

        def _scan(info: SimpleNamespace, targets: list[int]) -> dict[int, bool]:
            monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda path: info)
            return {t: _is_call_target(Path("x.exe"), t) for t in targets}

        va64 = 0x7F0000100000
        fwd = va64 + 1 + 5 + 0x1234
        back = va64 + 11 - 0x100  # second call at +6: negative rel32, backward call
        code64 = (
            b"\x90\xe8" + struct.pack("<i", 0x1234) + b"\xe8" + struct.pack("<i", -0x100) + b"\xc3"
        )
        info64 = _info("x86_64", va64, code64)
        targets64 = [fwd, back, va64, fwd + 1, fwd & 0xFFFFFFFF]

        va32 = 0x401000
        code32 = b"\xe8" + struct.pack("<i", 0x403000 - (va32 + 5))
        assert len(code32) == 5
        info32 = _info("x86_32", va32, code32)
        targets32 = [0x403000, 0x403004]

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        scalar64, scalar32 = (
            _scan(info64, targets64),
            _scan(info32, targets32),
        )
        assert scalar64[fwd] and scalar64[back]
        assert not scalar64[va64] and not scalar64[fwd + 1] and not scalar64[fwd & 0xFFFFFFFF]
        assert scalar32[0x403000] and not scalar32[0x403004]

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        assert _scan(info64, targets64) == scalar64
        assert _scan(info32, targets32) == scalar32
        # Planted fault: a lane dropping the high-VA call must fail the compare.
        assert {**scalar64, fwd: False} != scalar64

    def test_call_scan_stops_at_an_undecodable_byte(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Past an undecodable byte no instruction boundary is known.

        A ``call`` that would decode one 64 KiB chunk past that byte is not
        proof: that offset need not be an instruction start.
        """
        import struct
        from types import SimpleNamespace

        from rebrew.source.binding import _is_call_target

        va = 0x401000
        resume = 100 + 65536
        code = b"\x90" * 100 + b"\xff\xff" + b"\x90" * (resume - 102)
        code += b"\xe8" + struct.pack("<i", 0x403000 - (va + resume + 5)) + b"\xc3"
        text = SimpleNamespace(
            name=".text",
            va=va,
            size=len(code),
            file_offset=0,
            raw_size=len(code),
            is_code_section=True,
        )
        info = SimpleNamespace(arch="x86_32", sections={".text": text}, data=code)
        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda path: info)
        assert not _is_call_target(Path("x.exe"), 0x403000)

    def test_non_ascii_digit_call_target_is_not_a_call(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Arabic-Indic digits parse under ``int()`` to a phantom target.

        Same guard as ``binary.analysis`` reachable code: ``"٥".isdigit()``
        is true and ``int("٥", 0) == 5``, but Capstone never prints
        non-ASCII digits, so VA 5 must not read as call-proven.
        """
        from types import SimpleNamespace

        import rebrew.utils as utils
        from rebrew.source.binding import _is_call_target

        va = 0x401000
        code = b"\xe8\x00\x00\x00\x00\xc3"
        text = SimpleNamespace(
            name=".text",
            va=va,
            size=len(code),
            file_offset=0,
            raw_size=len(code),
            is_code_section=True,
        )
        info = SimpleNamespace(arch="x86_32", sections={".text": text}, data=code)
        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", lambda path: info)
        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)

        class _StubMd:
            def disasm_lite(self, _data: Any, _addr: int) -> Any:
                yield (va, 5, "call", "\u0665")

        monkeypatch.setattr("rebrew.binary.analysis.capstone_handle", lambda *a, **k: _StubMd())
        assert not _is_call_target(Path("x.exe"), 5)

    def test_undiscoverable_destination_is_rejected(self, tmp_path: Path) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        source = cfg.root / "outside.c"
        source.write_text("int f(void) { return 1; }\n")
        before = (cfg.metadata_dir / "rebrew-functions.toml").read_bytes()
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app, ["rebind", "0x401000", str(source), "--reason", "proof", "--json"]
            )
        assert result.exit_code == 2
        assert "discovery roots" in cli_payload(result)["error"]
        assert (cfg.metadata_dir / "rebrew-functions.toml").read_bytes() == before

    def test_rebind_after_retire_keeps_library_ancestry(self, tmp_path: Path) -> None:
        from rebrew.source.binding import app
        from rebrew.source.selection import collect_target_sources

        cfg = _project(tmp_path)
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x401000,
            file="src/f.c",
            name="f",
            symbol="_f",
            kind="LIBRARY",
        )
        change_source_binding(cfg.metadata_dir, "GAME", 0x401000, reason="wrong library source")
        source = cfg.root / "vendor/native.c"
        source.parent.mkdir()
        source.write_text("int f(void) { return 2; }\n")
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "rebind",
                    "0x401000",
                    str(source),
                    "--name",
                    "f",
                    "--reason",
                    "native proof",
                    "--json",
                ],
            )
        assert result.exit_code == 0, result.output
        row = get_entry(cfg.metadata_dir, 0x401000, "GAME")
        assert row["kind"] == "LIBRARY"
        assert source in collect_target_sources(cfg, "GAME")[0]
        assert "status" not in row

    def test_rebind_of_a_retired_library_claim_to_game_source_is_a_function(
        self, tmp_path: Path
    ) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        record_function_identity(
            cfg.metadata_dir,
            module="GAME",
            va=0x401000,
            file="src/library_x.h",
            name="lib_f",
            symbol="_lib_f",
            kind="LIBRARY",
        )
        change_source_binding(cfg.metadata_dir, "GAME", 0x401000, reason="not that library body")
        (cfg.reversed_dir / "game.c").write_text("int game_f(void) { return 2; }\n")
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "rebind",
                    "0x401000",
                    str(cfg.reversed_dir / "game.c"),
                    "--name",
                    "game_f",
                    "--reason",
                    "game code",
                    "--json",
                ],
            )
        assert result.exit_code == 0, result.output
        row = get_entry(cfg.metadata_dir, 0x401000, "GAME")
        assert (row["kind"], row["file"]) == ("FUNCTION", "src/game.c")

    def test_another_targets_declaration_of_the_name_does_not_block(self, tmp_path: Path) -> None:
        """OTHER's file declares its own function under the same placeholder name."""
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        change_source_binding(cfg.metadata_dir, "GAME", 0x401000, reason="wrong claim")
        other = cfg.reversed_dir / "other.c"
        other.write_text(
            "void __cdecl fcn_00401000(int value);\n"
            "/* ADDRESS: OTHER 0x500000 */\nvoid h(void) { fcn_00401000(1); }\n"
        )
        record_function_identity(
            cfg.metadata_dir,
            module="OTHER",
            va=0x500000,
            file="src/other.c",
            name="h",
            symbol="_h",
            kind="FUNCTION",
        )
        (cfg.reversed_dir / "game.c").write_text("float fcn_00401000(float x) { return x; }\n")
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "rebind",
                    "0x401000",
                    str(cfg.reversed_dir / "game.c"),
                    "--name",
                    "fcn_00401000",
                    "--reason",
                    "game code",
                    "--json",
                ],
            )
        assert result.exit_code == 0, result.output
        assert get_entry(cfg.metadata_dir, 0x401000, "GAME")["file"] == "src/game.c"

    def test_change_between_parse_and_hash_is_rejected(self, tmp_path: Path) -> None:
        import rebrew.source.binding as command

        cfg = _project(tmp_path)
        source = cfg.reversed_dir / "replacement.c"
        source.write_text("int f(void) { return 2; }\n")
        before = (cfg.metadata_dir / "rebrew-functions.toml").read_bytes()
        original = command.function_definition_hashes

        def changing_definitions(text: str) -> dict[str, str]:
            result = original(text)
            source.write_text("int unrelated(void) { return 2; }\n")
            return result

        with (
            patch("rebrew.source.binding.require_config", return_value=cfg),
            patch("rebrew.source.binding.function_definition_hashes", changing_definitions),
        ):
            result = CliRunner().invoke(
                command.app,
                ["rebind", "0x401000", str(source), "--name", "f", "--reason", "proof", "--json"],
            )
        assert result.exit_code == 2
        assert "changed while parsing" in cli_payload(result)["error"]
        assert (cfg.metadata_dir / "rebrew-functions.toml").read_bytes() == before


class TestConditionalRebind:
    @pytest.mark.parametrize("compiled_count", [0, 1, 2])
    def test_conditional_brace_body_uses_the_target_preprocessor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, compiled_count: int
    ) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        change_source_binding(tmp_path, "GAME", 0x401000, reason="wrong claim")
        source = cfg.reversed_dir / "replacement.c"
        original = (
            "int replacement(int x) {\n"
            "#ifdef VERSION_A\n"
            " if (x) {\n"
            "#else\n"
            " if (x > 1) {\n"
            "#endif\n"
            "  return x;\n }\n return 0;\n}\n"
        )
        source.write_text(original)
        expanded = "int replacement(int x) { return x; }\n" * compiled_count
        seen = []

        def preprocess(selected, path, flags, *, toolchain, source_lines):
            assert selected is cfg and path == source
            seen.append(path)
            source_lines.extend([1] * compiled_count)
            return expanded

        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.source.binding.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.compiler.compile.preprocess_source", preprocess)
        args = [
            "rebind",
            "0x401000",
            str(source),
            "--name",
            "replacement",
            "--reason",
            "proof",
            "--json",
        ]
        runner = CliRunner()
        preview = runner.invoke(app, [*args, "--dry-run"])
        assert source.read_text() == original
        assert "file" not in get_entry(tmp_path, 0x401000, "GAME")
        if compiled_count != 1:
            assert preview.exit_code == 2, preview.output
            assert "unambiguous definition" in cli_payload(preview)["error"]
        else:
            assert preview.exit_code == 0, preview.output
            report = cli_payload(preview)
            result = runner.invoke(app, [*args, "--expected-digest", report["input_digest"]])
            assert result.exit_code == 0, result.output
            assert get_entry(tmp_path, 0x401000, "GAME")["name"] == "replacement"
        assert seen

    def test_line_directive_of_the_source_does_not_move_the_definition(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two bodies with one spelling, after a #line that renumbers the file."""
        import shutil

        from rebrew.source.binding import app

        if shutil.which("cc") is None:
            pytest.skip("requires a C preprocessor")
        cfg = _project(tmp_path)
        source = cfg.reversed_dir / "shared.c"
        (tmp_path / "rebrew-project.toml").write_text(
            """
[project]
default_target = "server"
shared_dir = ""
[compiler]
profile = "gcc-14.2.0"
[targets.server]
binary = "reference.exe"
reversed_dir = "src"
module = "GAME"
defines = ["SERVER"]
"""
        )
        source.with_name("near.h").write_text("#define RESULT 1\n")
        source.write_text(
            '#include "near.h"\n'
            "/*\n#line 7 */\n"
            "#line 2\n"
            "#if defined(SERVER)\n"
            "int replacement(int slot)\n{\n    return RESULT;\n}\n"
            "#else\n"
            "int replacement(int slot)\n{\n    return 2;\n}\n"
            "#endif\n"
        )
        before = source.read_bytes()
        change_source_binding(tmp_path, "GAME", 0x401000, reason="wrong claim")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _host_cc_compile)
        args = ["rebind", "0x401000", str(source), "--name", "replacement", "--reason", "proof"]
        runner = CliRunner()
        preview = runner.invoke(app, [*args, "--dry-run", "--json"])
        assert preview.exit_code == 0, preview.output
        assert source.read_bytes() == before
        digest = cli_payload(preview)["input_digest"]
        applied = runner.invoke(app, [*args, "--expected-digest", digest, "--json"])
        assert applied.exit_code == 0, applied.output
        lines = source.read_text().split("\n")
        anchor = next(
            n for n, line in enumerate(lines) if "0x00401000" in line or "0x401000" in line
        )
        assert anchor < lines.index("#else")

    def test_targets_anchor_their_own_definitions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import shutil

        from rebrew.metadata.anchors import parse_address_anchors
        from rebrew.source.binding import app

        if shutil.which("cc") is None:
            pytest.skip("requires a C preprocessor")
        cfg = _project(tmp_path)
        source = cfg.reversed_dir / "shared.c"
        original = (
            '#include "unrelated.h"\n'
            "#if BUILD && defined(SERVER)\n"
            "int replacement(int x) { return x; }\n"
            "#endif\n"
            "#if BUILD && defined(CLIENT)\n"
            "int replacement(char *x) { return *x; }\n"
            "#endif\n"
        )
        source.write_text(original)
        source.with_name("unrelated.h").write_text("int replacement(void) { return 0; }\n")
        (tmp_path / "rebrew-project.toml").write_text(
            """
[project]
default_target = "server"
shared_dir = ""
[compiler]
profile = "gcc-14.2.0"
base_cflags = "-DBUILD=1"
cflags = ""
[targets.server]
binary = "reference.exe"
reversed_dir = "src"
module = "GAME"
defines = ["SERVER"]
[targets.client]
binary = "reference.exe"
reversed_dir = "src"
module = "CLIENT"
defines = ["CLIENT"]
[targets.both]
binary = "reference.exe"
reversed_dir = "src"
module = "GAME"
defines = ["SERVER", "CLIENT"]
[targets.neither]
binary = "reference.exe"
reversed_dir = "src"
module = "GAME"
"""
        )
        record_function_identity(
            tmp_path,
            module="CLIENT",
            va=0x401000,
            file="src/f.c",
            name="f",
            symbol="_f",
            kind="FUNCTION",
            size=4,
        )
        for module in ("GAME", "CLIENT"):
            change_source_binding(tmp_path, module, 0x401000, reason="wrong claim")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _host_cc_compile)
        runner = CliRunner()
        args = [
            "rebind",
            "0x401000",
            str(source),
            "--name",
            "replacement",
            "--reason",
            "proof",
            "--json",
        ]
        for target in ("both", "neither"):
            result = runner.invoke(app, [*args, "--target", target])
            assert result.exit_code == 2, result.output
            assert "unambiguous definition" in cli_payload(result)["error"]
            assert source.read_text() == original
            assert "file" not in get_entry(tmp_path, 0x401000, "GAME")
        for target, module, prototype in (
            ("server", "GAME", "int replacement(int x)"),
            ("client", "CLIENT", "int replacement(char *x)"),
        ):
            before = source.read_bytes()
            preview = runner.invoke(app, [*args, "--target", target, "--dry-run"])
            assert preview.exit_code == 0, preview.output
            report = cli_payload(preview)
            assert report["file_changes"] == [{"file": "src/shared.c", "action": "rewrite"}]
            assert source.read_bytes() == before
            result = runner.invoke(
                app, [*args, "--target", target, "--expected-digest", report["input_digest"]]
            )
            assert result.exit_code == 0, result.output
            assert get_entry(tmp_path, 0x401000, module)["file"] == "src/shared.c"
            assert source.read_bytes() != before
            assert {a.module: a.prototype for a in parse_address_anchors(source.read_text())}[
                module
            ] == prototype
            (binding,) = read_source_bindings(
                source, target_name=module, metadata_dir=tmp_path, project_root=tmp_path
            )
            assert binding.prototype == prototype
            replay = runner.invoke(app, [*args, "--target", target])
            assert replay.exit_code == 0, replay.output
            assert cli_payload(replay)["already_applied"]
            assert cli_payload(replay)["file_changes"] == []
        assert [a.module for a in parse_address_anchors(source.read_text())] == ["GAME", "CLIENT"]


class TestStaticDefinitionScope:
    def test_distinct_static_symbols_in_separate_tus_can_rebind(self, tmp_path: Path) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        existing = cfg.reversed_dir / "g.c"
        existing.write_text("static int g(void) { return 1; }\n")
        replacement = cfg.reversed_dir / "replacement.c"
        replacement.write_text("static int g(void) { return 2; }\n")
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "rebind",
                    "0x401000",
                    str(replacement),
                    "--name",
                    "g",
                    "--reason",
                    "native proof",
                    "--json",
                ],
            )
        assert result.exit_code == 0, result.output
        assert get_entry(cfg.metadata_dir, 0x401000, "GAME")["file"] == "src/replacement.c"
        assert get_entry(cfg.metadata_dir, 0x402000, "GAME")["file"] == "src/g.c"

    def test_duplicate_external_symbol_in_separate_tus_rejected(self, tmp_path: Path) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        replacement = cfg.reversed_dir / "replacement.c"
        replacement.write_text("int g(void) { return 2; }\n")
        before = (cfg.metadata_dir / "rebrew-functions.toml").read_bytes()
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "rebind",
                    "0x401000",
                    str(replacement),
                    "--name",
                    "g",
                    "--reason",
                    "proof",
                    "--json",
                ],
            )
        assert result.exit_code == 2
        assert "external symbol" in cli_payload(result)["error"]
        assert (cfg.metadata_dir / "rebrew-functions.toml").read_bytes() == before


class TestCanonicalDefinitionCollision:
    @pytest.mark.parametrize("stored", ["src/./g.c", "src//g.c", "src/alias.c"])
    def test_alias_paths_cannot_give_one_definition_two_native_owners(
        self, tmp_path: Path, stored: str
    ) -> None:
        from source_util import write_store_fixture

        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "alias.c").symlink_to("g.c")
        metadata = cfg.metadata_dir / "rebrew-functions.toml"
        text = metadata.read_text().replace('file = "src/g.c"', f'file = "{stored}"')
        write_store_fixture(metadata, text)
        before = metadata.read_bytes()
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            result = CliRunner().invoke(
                app,
                [
                    "rebind",
                    "0x401000",
                    str(cfg.reversed_dir / "g.c"),
                    "--name",
                    "g",
                    "--reason",
                    "proof",
                    "--json",
                ],
            )
        assert result.exit_code == 2
        assert "already belongs" in cli_payload(result)["error"]
        assert metadata.read_bytes() == before
        with pytest.raises(ValueError, match="already belongs"):
            change_source_binding(
                cfg.metadata_dir,
                "GAME",
                0x401000,
                reason="proof",
                identity={
                    "file": "src/g.c",
                    "name": "g",
                    "symbol": "_g",
                    "kind": "FUNCTION",
                },
                project_root=cfg.root,
            )
        assert metadata.read_bytes() == before


def test_guarded_binding_accepts_variadic_pointer_payload(tmp_path: Path) -> None:
    from rebrew.source.binding import app

    cfg = _project(tmp_path)
    source = cfg.reversed_dir / "replacement.c"
    source.write_text(
        "#include <stdarg.h>\nchar* replacement(int id, ...) { va_list ap; char* p; va_start(ap,id); p=va_arg(ap,char*); va_end(ap); return p; }\n"
    )
    with patch("rebrew.source.binding.require_config", return_value=cfg):
        args = [
            "rebind",
            "0x401000",
            str(source),
            "--name",
            "replacement",
            "--reason",
            "native proof",
            "--json",
        ]
        preview = CliRunner().invoke(app, [*args, "--dry-run"])
        assert preview.exit_code == 0, preview.output
        digest = cli_payload(preview)["input_digest"]
        result = CliRunner().invoke(app, [*args, "--expected-digest", digest])
    assert result.exit_code == 0, result.output
    row = get_entry(cfg.metadata_dir, 0x401000, "GAME")
    assert row["name"] == "replacement" and "status" not in row
    assert row["binding_history"][-1]["previous"]["status"] == "EXACT"


def test_kr_export_rebind_preview_accepts_the_named_definition(tmp_path: Path) -> None:
    from rebrew.source.binding import app

    cfg = _project(tmp_path)
    source = cfg.reversed_dir / "unzip.c"
    source.write_text(
        "#ifndef local\n#  define local static\n#endif\n"
        "local int unzlocal_getByte(fin,pi)\n\tFILE *fin;\n\tint *pi;\n{ return 0; }\n"
        "extern int ZEXPORT unzStringFileNameCompare (fileName1,fileName2,iCaseSensitivity)\n"
        "\tconst char* fileName1;\n\tconst char* fileName2;\n\tint iCaseSensitivity;\n"
        "{ return strcmp(fileName1,fileName2); }\n"
        "extern int ZEXPORT unzeof (file)\n\tunzFile file;\n{ return 0; }\n"
    )
    before = get_entry(cfg.metadata_dir, 0x401000, "GAME")
    with patch("rebrew.source.binding.require_config", return_value=cfg):
        preview = CliRunner().invoke(
            app,
            [
                "rebind",
                "0x401000",
                str(source),
                "--name",
                "unzStringFileNameCompare",
                "--symbol",
                "_unzStringFileNameCompare",
                "--reason",
                "minizip K&R definition",
                "--dry-run",
                "--json",
            ],
        )
    assert preview.exit_code == 0, preview.output
    payload = cli_payload(preview)
    assert payload["replacement"]["name"] == "unzStringFileNameCompare"
    assert payload["replacement"]["symbol"] == "_unzStringFileNameCompare"
    assert payload["replacement"]["kind"] == "FUNCTION"
    assert payload["dry_run"] is True
    assert get_entry(cfg.metadata_dir, 0x401000, "GAME") == before


@pytest.mark.parametrize(
    ("text", "name", "symbol"),
    [
        (
            "extern int ZEXPORT unzStringFileNameCompare (const char *a, const char *b, int c);\n",
            "unzStringFileNameCompare",
            "_unzStringFileNameCompare",
        ),
        (
            "extern int ZEXPORT unzStringFileNameCompare (fileName1,fileName2,iCaseSensitivity)\n"
            "\tconst char* fileName1;\n\tconst char* fileName2;\n\tint iCaseSensitivity;\n"
            "{ return 0; }\n"
            "extern int ZEXPORT unzStringFileNameCompare (fileName1,fileName2,iCaseSensitivity)\n"
            "\tconst char* fileName1;\n\tconst char* fileName2;\n\tint iCaseSensitivity;\n"
            "{ return 1; }\n",
            "unzStringFileNameCompare",
            "_unzStringFileNameCompare",
        ),
        (
            "extern int ZEXPORT unzStringFileNameCompare (fileName1)\n"
            "\tconst char* fileName1;\n{ return +; }\n",
            "unzStringFileNameCompare",
            "_unzStringFileNameCompare",
        ),
        (
            "extern int ZEXPORT unzStringFileNameCompare (fileName1,fileName2,iCaseSensitivity)\n"
            "\tconst char* fileName1;\n\tconst char* fileName2;\n\tint iCaseSensitivity;\n"
            "{ return 0; }\n",
            "unzlocal_getByte",
            "_unzlocal_getByte",
        ),
        (
            "int unzStringFileNameCompare;\n",
            "unzStringFileNameCompare",
            "_unzStringFileNameCompare",
        ),
    ],
)
def test_kr_rebind_refuses_unbounded_or_mismatched_names(
    tmp_path: Path, text: str, name: str, symbol: str
) -> None:
    from rebrew.source.binding import app

    cfg = _project(tmp_path)
    source = cfg.reversed_dir / "unzip.c"
    source.write_text(text)
    before = get_entry(cfg.metadata_dir, 0x401000, "GAME")
    with patch("rebrew.source.binding.require_config", return_value=cfg):
        result = CliRunner().invoke(
            app,
            [
                "rebind",
                "0x401000",
                str(source),
                "--name",
                name,
                "--symbol",
                symbol,
                "--reason",
                "minizip K&R definition",
                "--dry-run",
                "--json",
            ],
        )
    assert result.exit_code == 2
    assert "unambiguous definition" in cli_payload(result)["error"]
    assert get_entry(cfg.metadata_dir, 0x401000, "GAME") == before


def test_malformed_va_arg_binding_preserves_previous_identity(tmp_path: Path) -> None:
    from rebrew.source.binding import app

    cfg = _project(tmp_path)
    source = cfg.reversed_dir / "replacement.c"
    source.write_text("void replacement(int id, ...) { va_arg(ap,char* +); }\n")
    before = get_entry(cfg.metadata_dir, 0x401000, "GAME")
    with patch("rebrew.source.binding.require_config", return_value=cfg):
        result = CliRunner().invoke(
            app,
            [
                "rebind",
                "0x401000",
                str(source),
                "--name",
                "replacement",
                "--reason",
                "proof",
                "--json",
            ],
        )
    assert result.exit_code == 2
    assert get_entry(cfg.metadata_dir, 0x401000, "GAME") == before


class TestBatchBindingChanges:
    def _counting_store(self, calls: list[int]):
        from rebrew.metadata import binding_history as module

        real = module.metadata_store

        class CountingStore:
            def __init__(self, path) -> None:
                self._store = real(path)

            def __getattr__(self, name: str) -> Any:
                return getattr(self._store, name)

            def write(self, *args, **kwargs):
                calls.append(1)
                return self._store.write(*args, **kwargs)

        return patch.object(module, "metadata_store", CountingStore)

    def test_batch_rebinds_two_rows_in_one_write(self, tmp_path: Path) -> None:
        from rebrew.metadata.binding_history import change_source_bindings_batch

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "library_game.h").write_text("/* identities live in metadata */\n")
        identities = [
            {"file": "src/library_game.h", "symbol": "_lib", "name": "lib", "kind": "LIBRARY"},
            {"file": "src/library_game.h", "symbol": "_lib2", "name": "lib2", "kind": "LIBRARY"},
        ]
        calls: list[int] = []
        with self._counting_store(calls):
            report = change_source_bindings_batch(
                cfg.metadata_dir,
                [
                    {
                        "module": "GAME",
                        "va": 0x401000,
                        "reason": "stock body",
                        "identity": identities[0],
                    },
                    {
                        "module": "GAME",
                        "va": 0x402000,
                        "reason": "stock body",
                        "identity": identities[1],
                    },
                ],
            )
        assert len(calls) == 1
        assert [change["va"] for change in report["changes"]] == ["0x401000", "0x402000"]
        for va in (0x401000, 0x402000):
            row = get_entry(cfg.metadata_dir, va, "GAME")
            assert row["kind"] == "LIBRARY"
            assert row["file"] == "src/library_game.h"
            assert "status" not in row
            assert row["binding_history"][-1]["action"] == "rebind"

    def test_batch_conflict_publishes_nothing(self, tmp_path: Path) -> None:
        from rebrew.metadata.binding_history import change_source_bindings_batch

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "library_game.h").write_text("/* identities live in metadata */\n")
        identity = {
            "file": "src/library_game.h",
            "symbol": "_lib",
            "name": "lib",
            "kind": "LIBRARY",
        }
        before_f = get_entry(cfg.metadata_dir, 0x401000, "GAME")
        before_g = get_entry(cfg.metadata_dir, 0x402000, "GAME")
        calls: list[int] = []
        with (
            self._counting_store(calls),
            pytest.raises(ValueError, match="already belongs to"),
        ):
            change_source_bindings_batch(
                cfg.metadata_dir,
                [
                    {
                        "module": "GAME",
                        "va": 0x401000,
                        "reason": "stock body",
                        "identity": identity,
                    },
                    {
                        "module": "GAME",
                        "va": 0x402000,
                        "reason": "stock body",
                        "identity": identity,
                    },
                ],
            )
        assert calls == []
        assert get_entry(cfg.metadata_dir, 0x401000, "GAME") == before_f
        assert get_entry(cfg.metadata_dir, 0x402000, "GAME") == before_g

    def test_preview_digest_guards_apply_and_writes_nothing(self, tmp_path: Path) -> None:
        from rebrew.metadata.binding_history import change_source_bindings_batch

        cfg = _project(tmp_path)
        before = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
        changes = [{"module": "GAME", "va": 0x401000, "reason": "wrong native routine"}]
        preview = change_source_bindings_batch(cfg.metadata_dir, changes, dry_run=True)
        assert preview["changes"][0]["action"] == "retire"
        assert before == {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
        with pytest.raises(ValueError, match="inputs changed|changed since preview"):
            change_source_bindings_batch(
                cfg.metadata_dir,
                changes,
                expected_digest="0" * 64,
            )
        applied = change_source_bindings_batch(
            cfg.metadata_dir, changes, expected_digest=preview["input_digest"]
        )
        assert applied["changes"][0]["va"] == "0x401000"
        assert not get_entry(cfg.metadata_dir, 0x401000, "GAME").get("file")

    def test_batch_retires_and_rebinds_together(self, tmp_path: Path) -> None:
        from rebrew.metadata.binding_history import change_source_bindings_batch

        cfg = _project(tmp_path)
        (cfg.reversed_dir / "replacement.c").write_text("int replacement(void) { return 2; }\n")
        identity = {
            "file": "src/replacement.c",
            "symbol": "_replacement",
            "name": "replacement",
            "kind": "FUNCTION",
        }
        report = change_source_bindings_batch(
            cfg.metadata_dir,
            [
                {"module": "GAME", "va": 0x401000, "reason": "wrong routine"},
                {"module": "GAME", "va": 0x402000, "reason": "renamed", "identity": identity},
            ],
        )
        assert [change["action"] for change in report["changes"]] == ["retire", "rebind"]
        assert not get_entry(cfg.metadata_dir, 0x401000, "GAME").get("file")
        assert get_entry(cfg.metadata_dir, 0x402000, "GAME")["file"] == "src/replacement.c"

    def test_batch_refreshes_retirement_after_owner_scan(self, tmp_path: Path) -> None:
        from rebrew.metadata.binding_history import change_source_bindings_batch

        cfg = _project(tmp_path)
        replacement = {"file": "src/new.c", "symbol": "_new", "name": "new", "kind": "FUNCTION"}
        old_owner = {"file": "src/g.c", "symbol": "_g", "name": "g", "kind": "FUNCTION"}
        report = change_source_bindings_batch(
            cfg.metadata_dir,
            [
                {"module": "GAME", "va": 0x401000, "reason": "move", "identity": replacement},
                {"module": "GAME", "va": 0x402000, "reason": "retire"},
                {"module": "GAME", "va": 0x401000, "reason": "claim", "identity": old_owner},
            ],
        )
        assert [event["action"] for event in report["changes"]] == ["rebind", "retire", "rebind"]
        assert get_entry(cfg.metadata_dir, 0x401000, "GAME")["name"] == "g"
        assert not get_entry(cfg.metadata_dir, 0x402000, "GAME").get("file")


@pytest.mark.parametrize(
    ("source_text", "accepted"),
    [
        (
            "#ifndef local\n#define local static\n#endif\nlocal int f(a) int a; { return a; }\n",
            True,
        ),
        ("#define local static\nlocal int f(a) int a; { return +; }\n", False),
        ("#define local static +\nlocal int f(a) int a; { return a; }\n", False),
    ],
)
def test_binding_storage_macro_definition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source_text: str, accepted: bool
) -> None:
    import shutil

    from rebrew.source.binding import app

    if shutil.which("cc") is None:
        pytest.skip("requires a C preprocessor")
    cfg = _project(tmp_path)
    # The host preprocessor, not a toolchain image the host may not have built.
    cfg.compiler_profile = "gcc-14.2.0"
    monkeypatch.setattr("rebrew.compiler.compile.compile_to_obj", _host_cc_compile)
    source = cfg.reversed_dir / "replacement.c"
    source.write_text(source_text)
    with patch("rebrew.source.binding.require_config", return_value=cfg):
        result = CliRunner().invoke(
            app,
            [
                "rebind",
                "0x401000",
                str(source),
                "--name",
                "f",
                "--reason",
                "proof",
                "--dry-run",
                "--json",
            ],
        )
    if accepted:
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["dry_run"] is True
        assert payload["action"] == "rebind"
    else:
        # A crash also exits nonzero; only the clean refusal proves the
        # malformed definition was rejected for the stated reason.
        assert result.exit_code == 2, result.output
        assert "must compile one unambiguous definition of 'f'" in cli_payload(result)["error"]


def test_binding_conditional_storage_macro_does_not_bypass_external_collision(
    tmp_path: Path,
) -> None:
    from rebrew.source.binding import app

    cfg = _project(tmp_path)
    source = cfg.reversed_dir / "replacement.c"
    source.write_text(
        "#ifndef local\n#define local static\n#endif\nlocal int g(a) int a; { return a; }\n"
    )
    with patch("rebrew.source.binding.require_config", return_value=cfg):
        result = CliRunner().invoke(
            app,
            [
                "rebind",
                "0x401000",
                str(source),
                "--name",
                "g",
                "--reason",
                "proof",
                "--dry-run",
                "--json",
            ],
        )
    assert result.exit_code == 2
    assert "external symbol" in cli_payload(result)["error"]


@pytest.mark.parametrize("batch", [False, True])
def test_apply_parses_metadata_only_under_lock(tmp_path: Path, batch: bool) -> None:
    from rebrew.metadata import binding_history

    cfg = _project(tmp_path)
    with patch.object(
        binding_history, "load_metadata_for_write", wraps=binding_history.load_metadata_for_write
    ) as load:
        if batch:
            binding_history.change_source_bindings_batch(
                cfg.metadata_dir, [{"module": "GAME", "va": 0x401000, "reason": "proof"}]
            )
        else:
            binding_history.change_source_binding(
                cfg.metadata_dir, "GAME", 0x401000, reason="proof"
            )
    assert load.call_count == 1
    # Check persisted history, not call count: a load-without-write
    # regression keeps count==1 with the retired binding unchanged.
    entry = get_entry(cfg.metadata_dir, module="GAME", va=0x401000)
    assert entry is not None and "file" not in entry
    assert entry["binding_history"][0]["action"] == "retire"
    assert entry["binding_history"][0]["reason"] == "proof"


def test_target_selection_loads_the_function_store_once(tmp_path: Path) -> None:
    """The whole-tree scan preloads the store instead of probing it per source."""
    from rebrew.source import selection as source_selection

    cfg = _project(tmp_path)
    for index in range(4):
        (cfg.reversed_dir / f"extra{index}.c").write_text(
            f"int extra{index}(void) {{ return {index}; }}\n"
        )
    real = source_selection.load_metadata
    with (
        patch.object(source_selection, "load_metadata", wraps=real) as outer,
        patch("rebrew.metadata.functions.load_metadata", wraps=real) as inner,
    ):
        own, _foreign = source_selection.collect_target_sources(cfg, "GAME")
    assert cfg.reversed_dir / "f.c" in own
    assert outer.call_count + inner.call_count == 1


def test_apply_rechecks_review_input_after_acquiring_lock(tmp_path: Path) -> None:
    from contextlib import contextmanager

    from rebrew.metadata import binding_history
    from rebrew.metadata.storage import input_digest

    cfg = _project(tmp_path)
    source = cfg.reversed_dir / "f.c"
    expected = input_digest(source)
    lock = binding_history.metadata_write_lock

    @contextmanager
    def changed_before_lock(*args, **kwargs):
        with lock(*args, **kwargs):
            source.write_text("int f(void) { return 2; }\n")
            yield

    with (
        patch.object(binding_history, "metadata_write_lock", changed_before_lock),
        pytest.raises(ValueError, match="binding review input changed"),
    ):
        binding_history.change_source_binding(
            cfg.metadata_dir,
            "GAME",
            0x401000,
            reason="proof",
            expected_inputs={source: expected},
        )
    assert get_entry(cfg.metadata_dir, 0x401000, "GAME")["file"] == "src/f.c"


class TestRetargetReferences:
    def test_same_c_name_retargets_the_decorated_linker_symbol(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.source.binding import app

        cfg = _project(tmp_path)
        monkeypatch.setattr("rebrew.source.binding.require_config", lambda **kwargs: cfg)
        replacement = cfg.reversed_dir / "replacement.c"
        replacement.write_text("int __stdcall f(void) { return 2; }\n", encoding="utf-8")
        response = tmp_path / "layout" / (cfg.target_name or cfg.target_binary.name) / "link.rsp"
        response.parent.mkdir(parents=True)
        response.write_text("/INCLUDE:_f\n", encoding="utf-8")
        args = [
            "rebind",
            "0x401000",
            str(replacement),
            "--reason",
            "proof",
            "--retarget-references",
            "--json",
        ]
        preview = CliRunner().invoke(app, [*args, "--dry-run"])
        assert preview.exit_code == 0, preview.output
        assert response.read_text(encoding="utf-8") == "/INCLUDE:_f\n"
        result = CliRunner().invoke(
            app, [*args, "--expected-digest", cli_payload(preview)["input_digest"]]
        )
        assert result.exit_code == 0, result.output
        assert get_entry(cfg.metadata_dir, 0x401000, "GAME")["symbol"] == "_f@0"
        assert response.read_text(encoding="utf-8") == "/INCLUDE:_f@0\n"

    def setup_twin(self, tmp_path):
        cfg = _project(tmp_path)
        twin = cfg.reversed_dir / "twin.c"
        twin.write_text("int twin(void) { return 2; }\n")
        record_function_identity(
            tmp_path,
            module="TWIN",
            va=0x501000,
            file="src/twin.c",
            name="twin",
            symbol="_twin",
            kind="FUNCTION",
        )
        caller = cfg.reversed_dir / "g.c"
        caller.write_text("extern int f(void);\nint g(void) { return f(); }\n")
        return cfg, twin, caller

    def invoke(self, cfg, twin, *extra):
        from rebrew.source.binding import app

        with patch("rebrew.source.binding.require_config", return_value=cfg):
            return CliRunner().invoke(
                app,
                [
                    "rebind",
                    "0x401000",
                    str(twin),
                    "--name",
                    "twin",
                    "--reason",
                    "twin proof",
                    "--retarget-references",
                    "--json",
                    *extra,
                ],
            )

    def invoke_rebind(self, cfg, twin):
        from rebrew.source.binding import app

        args = ["rebind", "0x401000", str(twin), "--name", "twin", "--reason", "twin proof"]
        with patch("rebrew.source.binding.require_config", return_value=cfg):
            return CliRunner().invoke(app, [*args, "--json"])

    def test_retargets_callers_and_removes_old_body(self, tmp_path):
        cfg, twin, caller = self.setup_twin(tmp_path)
        before = caller.read_bytes()
        preview = self.invoke(cfg, twin, "--dry-run")
        assert preview.exit_code == 0, preview.output
        report = cli_payload(preview)
        assert {item["file"]: item["action"] for item in report["file_changes"]} == {
            "src/g.c": "rewrite",
            "src/f.c": "remove",
        }
        assert caller.read_bytes() == before
        assert (cfg.reversed_dir / "f.c").exists()
        applied = self.invoke(cfg, twin, "--expected-digest", report["input_digest"])
        assert applied.exit_code == 0, applied.output
        assert caller.read_text() == "extern int twin(void);\nint g(void) { return twin(); }\n"
        assert not (cfg.reversed_dir / "f.c").exists()
        assert get_entry(tmp_path, 0x401000, "GAME")["name"] == "twin"
        assert get_entry(tmp_path, 0x501000, "TWIN")["name"] == "twin"

    @pytest.mark.parametrize("owner", ["function", "data"])
    def test_other_row_keeps_old_file(self, tmp_path, owner):
        cfg, twin, caller = self.setup_twin(tmp_path)
        if owner == "function":
            record_function_identity(
                tmp_path,
                module="OTHER",
                va=0x601000,
                file="src/f.c",
                name="f",
                symbol="_f",
                kind="FUNCTION",
            )
        else:
            from rebrew.metadata.data import record_data_rows

            record_data_rows(
                tmp_path,
                [
                    {
                        "module": "GAME",
                        "va": 0x600000,
                        "identity": {"file": "src/f.c", "name": "table", "kind": "GLOBAL"},
                    }
                ],
            )
        result = self.invoke(cfg, twin)
        assert result.exit_code == 0, result.output
        assert (cfg.reversed_dir / "f.c").exists()
        assert "return twin();" in caller.read_text()

    @pytest.mark.parametrize("build", ["cmake", "include"])
    def test_a_file_the_build_names_is_kept(self, tmp_path: Path, build: str) -> None:
        cfg, twin, caller = self.setup_twin(tmp_path)
        if build == "cmake":
            (tmp_path / "CMakeLists.txt").write_text(
                "add_library(game SHARED src/f.c src/g.c src/twin.c)\n"
            )
        else:
            (cfg.reversed_dir / "unity.c").write_text('#include "f.c"\n')
        preview = self.invoke(cfg, twin, "--dry-run")
        assert preview.exit_code == 0, preview.output
        changes = cli_payload(preview)["file_changes"]
        assert {"file": "src/f.c", "action": "remove"} not in changes
        applied = self.invoke(cfg, twin, "--expected-digest", cli_payload(preview)["input_digest"])
        assert applied.exit_code == 0, applied.output
        assert (cfg.reversed_dir / "f.c").exists()
        assert "return twin();" in caller.read_text()

    def test_retarget_keeps_name_collision_guard(self, tmp_path):
        cfg, twin, caller = self.setup_twin(tmp_path)
        caller.write_text("extern void twin(int);\nint g(void) { return f(); }\n")
        result = self.invoke(cfg, twin)
        assert result.exit_code == 2
        assert "already declared" in cli_payload(result)["error"]
        assert (cfg.reversed_dir / "f.c").exists()
        assert get_entry(tmp_path, 0x401000, "GAME")["name"] == "f"

    @pytest.mark.parametrize("changed", ["caller", "old"])
    def test_digest_covers_caller_and_old_file(self, tmp_path, changed):
        cfg, twin, caller = self.setup_twin(tmp_path)
        preview = self.invoke(cfg, twin, "--dry-run")
        assert preview.exit_code == 0, preview.output
        digest = cli_payload(preview)["input_digest"]
        path = caller if changed == "caller" else cfg.reversed_dir / "f.c"
        path.write_text(path.read_text() + "/* changed */\n")
        result = self.invoke(cfg, twin, "--expected-digest", digest)
        assert result.exit_code == 2
        assert (cfg.reversed_dir / "f.c").exists()
        assert get_entry(tmp_path, 0x401000, "GAME")["name"] == "f"

    def test_failure_rolls_back_sources_and_metadata(self, tmp_path):
        cfg, twin, caller = self.setup_twin(tmp_path)
        old = cfg.reversed_dir / "f.c"
        before = {p: p.read_bytes() for p in (caller, old, tmp_path / "rebrew-functions.toml")}
        with patch(
            "rebrew.metadata.source_provenance.rename_source_provenance",
            side_effect=ValueError("injected failure"),
        ):
            result = self.invoke(cfg, twin)
        assert result.exit_code == 2
        assert "injected failure" in cli_payload(result)["error"]
        assert {p: p.read_bytes() for p in before} == before

    @pytest.mark.parametrize(
        ("prototype", "accepted"),
        [
            ("int twin(short, int)", True),
            ("void twin(unsigned int, struct item*)", True),
            ("char* twin(int, void (*)(int, int))", True),
            ("int twin(int)", False),
            ("int twin(int, int, int)", False),
            ("int twin(int, float)", False),
            ("int twin(int, __int64)", False),
            ("float twin(int, char*)", False),
            ("int __stdcall twin(int, char*)", False),
            ("int twin(int, struct item)", False),
        ],
    )
    def test_caller_types_conflict_only_when_the_call_layout_differs(
        self, tmp_path, prototype, accepted
    ):
        cfg, twin, _caller = self.setup_twin(tmp_path)
        twin.write_text("int twin(int a, char* b) { return a; }\n")
        (cfg.reversed_dir / "h.c").write_text(f"extern {prototype};\n")
        result = self.invoke_rebind(cfg, twin)
        assert (result.exit_code == 0) is accepted, result.output
        if not accepted:
            assert "already declared" in cli_payload(result)["error"]
        name = get_entry(tmp_path, 0x401000, "GAME")["name"]
        assert name == ("twin" if accepted else "f")

    def test_foreign_callers_keep_their_name(self, tmp_path):
        cfg, twin, caller = self.setup_twin(tmp_path)
        record_function_identity(
            tmp_path,
            module="OTHER",
            va=0x601000,
            file="src/f.c",
            name="f",
            symbol="_f",
            kind="FUNCTION",
        )
        foreign = cfg.reversed_dir / "foreign.c"
        foreign.write_text("extern int f(void);\nint foreign(void) { return f(); }\n")
        record_function_identity(
            tmp_path,
            module="OTHER",
            va=0x602000,
            file="src/foreign.c",
            name="foreign",
            symbol="_foreign",
            kind="FUNCTION",
        )
        before = foreign.read_bytes()
        result = self.invoke(cfg, twin)
        assert result.exit_code == 0, result.output
        assert foreign.read_bytes() == before
        assert "return twin();" in caller.read_text()

    def test_ambiguous_header_is_refused(self, tmp_path):
        cfg, twin, caller = self.setup_twin(tmp_path)
        record_function_identity(
            tmp_path,
            module="OTHER",
            va=0x601000,
            file="src/f.c",
            name="f",
            symbol="_f",
            kind="FUNCTION",
        )
        (cfg.reversed_dir / "common.h").write_text("extern int f(void);\n")
        result = self.invoke(cfg, twin)
        assert result.exit_code == 2
        assert "ambiguous" in cli_payload(result)["error"]
        assert "return f();" in caller.read_text()

    @pytest.mark.parametrize("extra", ["int storage;\n", "int other(void) { return 3; }\n"])
    def test_unmarked_storage_or_body_keeps_old_file(self, tmp_path, extra):
        cfg, twin, caller = self.setup_twin(tmp_path)
        old = cfg.reversed_dir / "f.c"
        old.write_text(old.read_text() + extra)
        result = self.invoke(cfg, twin)
        assert result.exit_code == 0, result.output
        assert old.exists()
        assert "return twin();" in caller.read_text()

    def test_old_prototype_must_match_replacement(self, tmp_path):
        cfg, twin, caller = self.setup_twin(tmp_path)
        caller.write_text("extern void f(int);\nint g(void) { f(1); return 0; }\n")
        result = self.invoke(cfg, twin)
        assert result.exit_code == 2
        assert "already declared" in cli_payload(result)["error"]
        assert "f(1)" in caller.read_text()

    def test_kept_file_retargets_other_function_references(self, tmp_path):
        cfg, twin, caller = self.setup_twin(tmp_path)
        old = cfg.reversed_dir / "f.c"
        old.write_text(old.read_text() + "int sibling(void) { return f(); }\n")
        result = self.invoke(cfg, twin)
        assert result.exit_code == 0, result.output
        assert "int f(void)" in old.read_text()
        assert "return twin();" in old.read_text()

    def test_same_target_owner_still_refuses(self, tmp_path):
        cfg, twin, caller = self.setup_twin(tmp_path)
        record_function_identity(
            tmp_path,
            module="GAME",
            va=0x403000,
            file="src/twin.c",
            name="twin",
            symbol="_twin",
            kind="FUNCTION",
        )
        result = self.invoke(cfg, twin)
        assert result.exit_code == 2
        assert "already belongs" in cli_payload(result)["error"]
        assert "return f();" in caller.read_text()

    def test_generated_name_guard_still_refuses(self, tmp_path):
        import json

        cfg, twin, caller = self.setup_twin(tmp_path)
        twin.write_text("int fcn_00403000(void) { return 2; }\n")
        (cfg.reversed_dir / "function_structure.json").write_text(
            json.dumps([{"va": 0x403000, "size": 4}])
        )
        result = self.invoke(cfg, twin, "--name", "fcn_00403000")
        assert result.exit_code == 2
        assert "generated name" in cli_payload(result)["error"]
        assert "return f();" in caller.read_text()


def test_line_signatures_match_both_parenthesis_spellings() -> None:
    """A definition line is found with or without a space before ``(``; an absent name is not."""
    from rebrew.metadata.bindings import _DefinitionPrototypes

    text = "int spaced (int a)\n{\n    return a;\n}\nint tight(void) {\n    return 0;\n}\n"
    prototypes = _DefinitionPrototypes(Path("x.c"), text)
    assert prototypes._line_signature("spaced") == "int spaced (int a)"
    assert prototypes._line_signature("tight") == "int tight(void)"
    assert prototypes._line_signature("absent") == ""


def test_unreadable_binary_call_target_warns_not_silent(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An unreadable binary must warn that no call targets were found.

    Silence would read as "no call targets", letting a generated-name
    refusal pass on a binary that was never scanned.
    """
    import logging

    from rebrew.source.binding import _is_call_target

    with caplog.at_level(logging.WARNING, logger="rebrew.source.binding"):
        assert not _is_call_target(Path("/nonexistent/rebrew-absent.exe"), 0x403000)
    assert "call-target scan failed" in caplog.text

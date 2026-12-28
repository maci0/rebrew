"""Tests for rebrew library identify: the combined library-identification pass."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from bin_util import DOS_LIB_FUNC, DOS_LIB_FUNC_OFFSET, make_linked_dos_program
from cli_json import cli_payload
from hypothesis import given, settings
from hypothesis import strategies as st
from source_util import write_source
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.library.identify import (
    LibCandidate,
    collect_candidates,
    infer_module,
    write_candidates,
)
from rebrew.metadata.functions import get_entry
from rebrew.utils import library_header_name, pe_name_token

_LIBRARY_BANNER = "/* Library function identities live in rebrew-functions.toml. */\n"

FIXTURES = Path(__file__).parent / "fixtures"


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        root=tmp_path,
        target_binary=FIXTURES / "mini_pe.exe",
        reversed_dir=tmp_path / "src",
        metadata_dir=tmp_path,
        library_modules=["ZLIB", "MSVCRT"],
        target_name="SERVER",
        module="SERVER",
    )


class TestInferModule:
    def test_crt_prefix(self) -> None:
        assert infer_module("_malloc", "ZLIB") == "MSVCRT"
        assert infer_module("memcpy", "ZLIB") == "MSVCRT"

    def test_unclassified_uses_default(self) -> None:
        assert infer_module("DeflateInit", "ZLIB") == "ZLIB"


class TestLibCandidateAsDict:
    def test_nonfinite_confidence_reads_zero_and_serializes(self) -> None:
        # ``round(nan/inf, 2)`` is still nan/inf, and the ``--json`` printer
        # (``allow_nan=False``) raised on it instead of reporting the row.
        for bad in (float("nan"), float("inf"), float("-inf")):
            row = LibCandidate(
                va=0x1000, name="_malloc", module="MSVCRT", kind="crt", confidence=bad
            ).as_dict()
            assert row["confidence"] == 0.0
            json.dumps(row, allow_nan=False)

    def test_confidence_floors_below_auto_write_gate(self) -> None:
        row = LibCandidate(
            va=0x1000, name="_malloc", module="MSVCRT", kind="crt", confidence=0.8499
        ).as_dict()
        assert row["confidence"] == 0.84
        assert row["confidence"] < 0.85


class TestCollectCandidates:
    def test_merge_precedence_crt_wins(self, tmp_path: Path, monkeypatch) -> None:
        """Same VA from all three backends: CRT outranks FLIRT outranks import."""
        crt = [
            LibCandidate(
                va=0x1000,
                name="_malloc",
                module="MSVCRT",
                kind="crt",
                confidence=0.9,
                source_ref="crt/malloc.c",
            )
        ]
        flirt = [
            LibCandidate(va=0x1000, name="_malloc", module="MSVCRT", kind="flirt", confidence=0.5)
        ]
        imp = [
            LibCandidate(
                va=0x1000, name="GetTickCount", module="MSVCRT", kind="import", confidence=0.3
            )
        ]
        monkeypatch.setattr("rebrew.library.identify._crt_candidates", lambda cfg: crt)
        monkeypatch.setattr(
            "rebrew.library.identify._flirt_candidates",
            lambda cfg, m, *_out, **_kw: flirt,
        )
        monkeypatch.setattr("rebrew.library.identify._import_candidates", lambda cfg, m: imp)
        out = collect_candidates(_cfg(tmp_path))
        assert len(out) == 1
        assert out[0].kind == "crt"

    def test_distinct_vas_all_kept_sorted(self, tmp_path: Path, monkeypatch) -> None:
        imp = [
            LibCandidate(va=0x2000, name="b", module="MSVCRT", kind="import", confidence=0.3),
            LibCandidate(va=0x1000, name="a", module="MSVCRT", kind="import", confidence=0.3),
        ]
        monkeypatch.setattr("rebrew.library.identify._crt_candidates", lambda cfg: [])
        monkeypatch.setattr(
            "rebrew.library.identify._flirt_candidates", lambda cfg, m, *_out, **_kw: []
        )
        monkeypatch.setattr("rebrew.library.identify._import_candidates", lambda cfg, m: imp)
        out = collect_candidates(_cfg(tmp_path))
        assert [c.va for c in out] == [0x1000, 0x2000]

    def test_import_fills_gap_next_to_flirt(self, tmp_path: Path, monkeypatch) -> None:
        flirt = [
            LibCandidate(va=0x3000, name="_free", module="MSVCRT", kind="flirt", confidence=0.5)
        ]
        imp = [
            LibCandidate(
                va=0x4000, name="GetTickCount", module="MSVCRT", kind="import", confidence=0.3
            )
        ]
        monkeypatch.setattr("rebrew.library.identify._crt_candidates", lambda cfg: [])
        monkeypatch.setattr(
            "rebrew.library.identify._flirt_candidates",
            lambda cfg, m, *_out, **_kw: flirt,
        )
        monkeypatch.setattr("rebrew.library.identify._import_candidates", lambda cfg, m: imp)
        out = collect_candidates(_cfg(tmp_path))
        assert {(c.va, c.kind) for c in out} == {(0x3000, "flirt"), (0x4000, "import")}


class TestWriteCandidates:
    def test_writes_new_entries_skips_existing(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        (cfg.reversed_dir).mkdir()
        cands = [
            LibCandidate(va=0x1000, name="_malloc", module="MSVCRT", kind="crt", confidence=0.9),
            LibCandidate(
                va=0x2000, name="DeflateInit", module="ZLIB", kind="flirt", confidence=0.5
            ),
        ]
        written = write_candidates(cfg, cands, existing={0x1000})
        assert written == 1  # only the ZLIB entry is new

        header = cfg.reversed_dir / "library_zlib.h"
        assert header.read_text(encoding="utf-8") == _LIBRARY_BANNER
        entry = get_entry(cfg.metadata_dir, 0x2000, "ZLIB")
        assert entry["kind"] == "LIBRARY"
        assert entry["symbol"] == "DeflateInit"
        assert entry["name"] == "DeflateInit"
        assert entry["file"] == "src/library_zlib.h"
        assert not (cfg.reversed_dir / "library_msvcrt.h").exists()

    def test_candidates_share_one_store_write(self, tmp_path: Path, monkeypatch) -> None:
        """A whole pass rewrites the metadata store once, not once per row."""
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        cands = [
            LibCandidate(
                va=0x1000 + i * 0x10,
                name=f"fn_{i}",
                module="MSVCRT",
                kind="import",
                confidence=0.3,
            )
            for i in range(64)
        ]
        from rebrew.metadata import functions

        calls: list[int] = []
        real = functions.record_function_rows

        def counted(directory: Any, rows: list[dict[str, Any]], **kwargs: Any) -> None:
            calls.append(len(rows))
            real(directory, rows, **kwargs)

        monkeypatch.setattr(functions, "record_function_rows", counted)
        assert write_candidates(cfg, cands, existing=set()) == 64
        assert calls == [64]
        assert get_entry(cfg.metadata_dir, 0x1000, "MSVCRT")["symbol"] == "fn_0"
        assert get_entry(cfg.metadata_dir, 0x1000 + 63 * 0x10, "MSVCRT")["symbol"] == "fn_63"

    def test_decorated_candidate_name_is_the_c_name(self, tmp_path: Path) -> None:
        """A decorated library candidate is named as C, and the symbol stays.

        ``lstrip("_")`` stored ``hook@@12`` and ``@keeps@4`` as the row
        name, and it stored ``__foo`` as ``foo``. ``_foo`` is still
        ``foo``.
        """
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        cands = [
            LibCandidate(
                va=0x1000, name="hook@@12", module="SERVER", kind="import", confidence=0.5
            ),
            LibCandidate(
                va=0x1010, name="@keeps@4", module="SERVER", kind="import", confidence=0.5
            ),
            LibCandidate(
                va=0x1020, name="_sleepish@4", module="SERVER", kind="import", confidence=0.5
            ),
            LibCandidate(va=0x1030, name="__foo", module="SERVER", kind="import", confidence=0.5),
            LibCandidate(va=0x1040, name="_foo", module="SERVER", kind="import", confidence=0.5),
        ]
        assert write_candidates(cfg, cands, existing=set()) == 5
        expect = {
            0x1000: ("hook@@12", "hook"),
            0x1010: ("@keeps@4", "keeps"),
            0x1020: ("_sleepish@4", "sleepish"),
            0x1030: ("__foo", "_foo"),
            0x1040: ("_foo", "foo"),
        }
        for va, (symbol, name) in expect.items():
            entry = get_entry(cfg.metadata_dir, va, "SERVER")
            assert entry is not None
            assert entry["symbol"] == symbol
            assert entry["name"] == name, symbol

    def test_idempotent_second_run_writes_nothing(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        (cfg.reversed_dir).mkdir()
        cands = [
            LibCandidate(va=0x1000, name="_malloc", module="MSVCRT", kind="flirt", confidence=0.5)
        ]
        assert write_candidates(cfg, cands, existing=set()) == 1
        # Everything is now annotated → second run writes 0.
        existing = {c.va for c in cands}
        assert write_candidates(cfg, cands, existing=existing) == 0

    def test_a_name_several_libraries_declare_is_written_as_no_library(
        self, tmp_path: Path
    ) -> None:
        from rebrew.metadata.functions import get_entry

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir).mkdir()
        cands = [
            LibCandidate(
                va=0x1000,
                name="__allmul",
                module="",
                kind="flirt",
                confidence=0.5,
                modules=("BORLAND", "WXWIDGETS"),
            )
        ]
        assert write_candidates(cfg, cands, existing=set()) == 0
        assert not get_entry(cfg.metadata_dir, 0x1000, "SERVER")
        assert list(cfg.reversed_dir.iterdir()) == []

    def test_high_confidence_crt_writes_source(self, tmp_path: Path, monkeypatch) -> None:
        cfg = _cfg(tmp_path)
        (cfg.reversed_dir).mkdir()
        calls: list[object] = []
        monkeypatch.setattr(
            "rebrew.metadata.bindings.set_binding_field",
            lambda *a, **k: calls.append((a, k)),
        )
        cands = [
            LibCandidate(
                va=0x1000,
                name="_malloc",
                module="MSVCRT",
                kind="crt",
                confidence=0.9,
                source_ref="crt/malloc.c",
                source_line=42,
            ),
            LibCandidate(
                va=0x2000,
                name="_free",
                module="MSVCRT",
                kind="crt",
                confidence=0.5,
                source_ref="crt/free.c",
                source_line=7,
            ),
        ]
        write_candidates(cfg, cands, existing=set())
        assert calls == []
        malloc = get_entry(cfg.metadata_dir, 0x1000, "MSVCRT")
        assert malloc["source"] == "crt/malloc.c"
        assert malloc["kind"] == "LIBRARY"
        assert malloc["symbol"] == "_malloc"
        assert malloc["name"] == "malloc"
        free = get_entry(cfg.metadata_dir, 0x2000, "MSVCRT")
        assert "source" not in free

    def test_filename_only_never_auto_writes_source(self, tmp_path: Path, monkeypatch) -> None:
        """A filename-only CRT candidate (line 0) at the 0.85 threshold gets no
        SOURCE metadata; only a parsed definition qualifies."""
        cfg = _cfg(tmp_path)
        (cfg.reversed_dir).mkdir()
        monkeypatch.setattr(
            "rebrew.metadata.bindings.set_binding_field",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not write")),
        )
        cands = [
            LibCandidate(
                va=0x1000,
                name="qsort",
                module="MSVCRT",
                kind="crt",
                confidence=0.85,
                source_ref="QSORT.C",
                source_line=0,
            ),
        ]
        assert write_candidates(cfg, cands, existing=set()) == 1
        assert (cfg.reversed_dir / "library_msvcrt.h").is_file()
        entry = get_entry(cfg.metadata_dir, 0x1000, "MSVCRT")
        assert entry["kind"] == "LIBRARY"
        assert "source" not in entry

    def test_parsed_definition_still_writes_source(self, tmp_path: Path, monkeypatch) -> None:
        cfg = _cfg(tmp_path)
        (cfg.reversed_dir).mkdir()
        calls: list[object] = []
        monkeypatch.setattr(
            "rebrew.metadata.bindings.set_binding_field",
            lambda *a, **k: calls.append((a, k)),
        )
        cands = [
            LibCandidate(
                va=0x1000,
                name="_malloc",
                module="MSVCRT",
                kind="crt",
                confidence=0.9,
                source_ref="crt/malloc.c",
                source_line=42,
            ),
        ]
        write_candidates(cfg, cands, existing=set())
        assert calls == []
        entry = get_entry(cfg.metadata_dir, 0x1000, "MSVCRT")
        assert entry["source"] == "crt/malloc.c"
        assert entry["symbol"] == "_malloc"
        assert entry["name"] == "malloc"


class TestRowsOfAnOlderVersion:
    """Rows written up to 6.193.0 call libc.so.6 ``LIBC.SO``."""

    def test_an_identified_address_gets_no_second_row(self, tmp_path: Path) -> None:
        import rebrew.library.identify as il

        cfg = _cfg(tmp_path)
        cfg.source_ext = ".c"
        cfg.reversed_dir.mkdir(parents=True)
        write_source(
            cfg.reversed_dir / "library_libc.so.h",
            "/* Library function identities live in rebrew-functions.toml. */\n",
            encoding="utf-8",
            metadata_fields={
                "LIBC.SO.0x401030": {"kind": "LIBRARY", "name": "puts", "symbol": "puts"}
            },
        )
        found = [
            LibCandidate(va=va, name=name, module="libc.so.6", kind="import", confidence=0.3)
            for va, name in ((0x401030, "puts"), (0x401040, "exit"))
        ]
        assert write_candidates(cfg, found, il._existing_vas(cfg)) == 1
        assert get_entry(cfg.metadata_dir, 0x401030, "libc.so.6") == {}
        assert get_entry(cfg.metadata_dir, 0x401030, "LIBC.SO")["name"] == "puts"
        assert get_entry(cfg.metadata_dir, 0x401040, "libc.so.6")["name"] == "exit"

    def test_a_row_keeps_the_whole_name_of_the_library(self, tmp_path: Path) -> None:
        """``status`` and ``lint`` print the name of a library as the file has it."""
        from rebrew.metadata.functions import load_metadata
        from rebrew.utils import library_module_keys

        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir(parents=True)
        names = ["libstdc++.so.6", "ld-linux-x86-64.so.2", "libodd\n~.so.1", "LIBSTDC++-6"]
        found = [
            LibCandidate(va=0x1000 + index, name="f", module=name, kind="import", confidence=0.3)
            for index, name in enumerate(names)
        ]
        assert write_candidates(cfg, found, set()) == 4
        stored = {va: module for module, va in load_metadata(cfg.metadata_dir)}
        assert [stored[va] for va in sorted(stored)] == [
            "libstdc++.so.6",
            "ld-linux-x86-64.so.2",
            "libodd_.so.1",
            "LIBSTDC++-6",
        ]
        # The rows of 6.193.0 have no plus sign.
        assert "LIBSTDC_.SO" in library_module_keys("libstdc++.so.6")
        assert "LIBSTDC_6" in library_module_keys("LIBSTDC++-6")

    def test_an_elf_library_is_the_default_module_by_its_own_name(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import rebrew.library.identify as il

        cfg = _cfg(tmp_path)
        cfg.library_modules = ["libc.so.6"]
        seen: list[str] = []
        monkeypatch.setattr(il, "_crt_candidates", lambda cfg: [])
        monkeypatch.setattr(il, "_flirt_candidates", lambda cfg, module, *_a, **_k: [])
        monkeypatch.setattr(il, "_import_candidates", lambda cfg, module: seen.append(module) or [])
        collect_candidates(cfg)
        assert seen == ["libc.so.6"]


class TestExistingVas:
    def test_target_function_markers_are_respected(self, tmp_path: Path) -> None:
        """A decompiled FUNCTION marker counts as existing, so no LIBRARY marker is
        appended over it (the old collect_library_annotations dropped FUNCTION
        markers outside library_modules)."""
        import rebrew.library.identify as il

        cfg = _cfg(tmp_path)
        cfg.source_ext = ".c"
        cfg.reversed_dir.mkdir(parents=True)
        write_source(
            cfg.reversed_dir / "foo.c",
            "/* ADDRESS: SERVER 0x401000 */\n\nint f(void){return 0;}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x401000": {"kind": "FUNCTION", "size": 8}},
        )
        assert 0x401000 in il._existing_vas(cfg)

    @pytest.mark.parametrize(("module", "gold_recorded"), [("GOLDTL", False), ("GOLD", True)])
    def test_other_target_rows_do_not_block_this_target(
        self, tmp_path: Path, module: str, gold_recorded: bool
    ) -> None:
        """A library-header row keyed by another target's module is that
        target's binary; only shared library modules count for every target."""
        import rebrew.library.identify as il

        cfg = _cfg(tmp_path)
        cfg.source_ext = ".c"
        cfg.module = cfg.target_name = module
        cfg.target_modules = {"GOLD", "GOLDTL"}
        cfg.reversed_dir.mkdir(parents=True)
        header = cfg.reversed_dir / "library_libc.h"
        write_source(
            header,
            "\n// _copy_environ\n// GetDC\n\n",
            encoding="utf-8",
            metadata_fields={
                "GOLD.0x5ea9c0": {
                    "kind": "LIBRARY",
                    "size": 103,
                    "name": "copy_environ",
                    "symbol": "_copy_environ",
                },
                "USER32.0x5eb000": {
                    "kind": "LIBRARY",
                    "size": 6,
                    "name": "GetDC",
                    "symbol": "GetDC",
                },
            },
        )
        existing = il._existing_vas(cfg)
        assert (0x5EA9C0 in existing) is gold_recorded
        assert 0x5EB000 in existing

    def test_other_target_library_rows_do_not_cover_this_target(self, tmp_path: Path) -> None:
        """Another target's LIBRARY row names a function of another binary.

        A shared tree held GOLD.0x5ea9c0 (`_copy_environ` in library_libc.h)
        while the GOLDTL image has an import thunk at that VA; identify counted
        the GOLD row as GOLDTL coverage and never wrote the thunk.
        """
        import rebrew.library.identify as il

        cfg = _cfg(tmp_path)
        cfg.source_ext = ".c"
        cfg.module = cfg.target_name = "GOLDTL"
        cfg.target_modules = ["GOLD", "GOLDTL"]
        cfg.reversed_dir.mkdir(parents=True)
        write_source(
            cfg.reversed_dir / "library_libc.h",
            _LIBRARY_BANNER,
            metadata_fields={
                "GOLD.0x401000": {
                    "kind": "LIBRARY",
                    "symbol": "_copy_environ",
                    "name": "copy_environ",
                },
                "GOLDTL.0x402000": {"kind": "LIBRARY", "symbol": "_strlen", "name": "strlen"},
                "MSVCRT.0x403000": {"kind": "LIBRARY", "symbol": "_malloc", "name": "malloc"},
            },
        )
        existing = il._existing_vas(cfg)
        assert 0x401000 not in existing
        assert {0x402000, 0x403000} <= existing

    def test_scan_failure_propagates(self, tmp_path: Path, monkeypatch) -> None:
        """A failed existing-VA scan must not degrade to an empty set.

        Returning ``set()`` made every candidate look uncovered and caused
        LIBRARY markers to be written over already-decompiled functions.
        """
        import rebrew.library.identify as il

        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir(parents=True)

        def _boom(*_args: object, **_kwargs: object) -> dict[int, str]:
            raise OSError("scan failed")

        monkeypatch.setattr("rebrew.naming.load_existing_vas", _boom)
        with pytest.raises(OSError, match="scan failed"):
            il._existing_vas(cfg)


class TestDefaultModuleDeterminism:
    def test_default_module_is_sorted_first(self, tmp_path: Path, monkeypatch) -> None:
        """The default module must not depend on set iteration order (hash
        randomization): it is the alphabetically-first configured module."""
        import rebrew.library.identify as il

        cfg = _cfg(tmp_path)
        # A list makes the pre-fix behaviour deterministic (first element) so
        # the assertion is reproducible; ProjectConfig stores a set in practice.
        cfg.library_modules = ["ZLIB", "MSVCRT"]
        monkeypatch.setattr(il, "_crt_candidates", lambda cfg: [])
        monkeypatch.setattr(il, "_import_candidates", lambda cfg, m: [])
        seen: dict[str, str] = {}

        def _flirt(cfg: Any, default_module: str, *_out: Any, **_kw: Any) -> list[Any]:
            seen["module"] = default_module
            return []

        monkeypatch.setattr(il, "_flirt_candidates", _flirt)
        collect_candidates(cfg)
        assert seen["module"] == "MSVCRT"


class TestCrtSourceRef:
    def test_source_ref_includes_line(self, tmp_path: Path, monkeypatch) -> None:
        """SOURCE is written as ``file:line`` (the crt-match --fix-source
        spelling), not the bare filename the docstring promises parity with."""
        import rebrew.library.identify as il
        from rebrew.library.crt_match import CrtMatch, CrtSourceEntry

        cfg = _cfg(tmp_path)
        entry = CrtSourceEntry(
            name="_malloc", file="crt/malloc.c", line=42, is_asm=False, module="MSVCRT"
        )
        monkeypatch.setattr(
            "rebrew.library.crt_match.match_all",
            lambda cfg: [
                CrtMatch(
                    va=0x1000,
                    binary_name="_malloc",
                    binary_size=8,
                    source=entry,
                    confidence=0.9,
                    reason="name_match",
                    is_asm_only=False,
                )
            ],
        )
        cands = il._crt_candidates(cfg)
        assert [c.source_ref for c in cands] == ["crt/malloc.c:42"]


class TestDosProgram:
    def test_flirt_names_the_function_and_not_its_copy_in_data(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        cfg.target_binary = make_linked_dos_program(tmp_path / "flirt_sigs")
        found = [(c.va, c.name, c.kind) for c in collect_candidates(cfg)]
        assert found == [(DOS_LIB_FUNC_OFFSET, "_libfunc", "flirt")]

    def test_a_sibling_file_s_pattern_inside_the_lead_is_not_a_second_function(
        self, tmp_path: Path
    ) -> None:
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        cfg = _cfg(tmp_path)
        cfg.target_binary = make_linked_dos_program(tmp_path / "flirt_sigs")
        sibling = bytes_to_pat_line("_libfunc", DOS_LIB_FUNC[4:], set())
        (tmp_path / "flirt_sigs" / "sibling.pat").write_text(f"{sibling}\n---\n", encoding="utf-8")
        same_name: list[int] = []
        found = [(c.va, c.name) for c in collect_candidates(cfg, same_name=same_name)]
        assert found == [(DOS_LIB_FUNC_OFFSET, "_libfunc")]
        assert same_name == [DOS_LIB_FUNC_OFFSET + 4]

    @pytest.mark.parametrize("others", [2, 3])
    def test_batches_of_signature_files_answer_as_one_matcher(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, others: int
    ) -> None:
        """Names that several files give one start merge before they are filtered: three are
        reported together, four are ambiguous, whether one batch or one per file holds them."""
        from rebrew.library import identify as il
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        cfg = _cfg(tmp_path)
        cfg.target_binary = make_linked_dos_program(tmp_path / "flirt_sigs")
        for index in range(others):
            line = bytes_to_pat_line(f"_other{index}", DOS_LIB_FUNC, set())
            (tmp_path / "flirt_sigs" / f"other{index}.pat").write_text(f"{line}\n---\n")
        answers = []
        for batch_bytes in (1, 1 << 30):
            monkeypatch.setattr(il, "IDENTIFY_BATCH_BYTES", batch_bytes)
            answers.append([(c.va, c.name, c.names) for c in collect_candidates(cfg)])
        one_per_file, one_batch = answers
        assert one_per_file == one_batch
        if others == 2:
            [(va, name, names)] = one_batch
            # The hits in a fixed order, whatever order python-flirt returned them in.
            assert (va, name, names) == (
                DOS_LIB_FUNC_OFFSET,
                "",
                ("_libfunc", "_other0", "_other1"),
            )
        else:
            assert one_batch == []

    @pytest.mark.parametrize("batch_bytes", [1, 1 << 30])
    def test_a_placeholder_name_comes_after_every_real_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, batch_bytes: int
    ) -> None:
        """`?` is no name: at 0x414520 of tcmd1100x32.exe a Delphi file's `?` and a wxWidgets
        file's `__allmul` matched one start, and the answer led with either in turn."""
        from rebrew.library import identify as il
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        monkeypatch.setattr(il, "IDENTIFY_BATCH_BYTES", batch_bytes)
        cfg = _cfg(tmp_path)
        sigs = tmp_path / "flirt_sigs"
        cfg.target_binary = make_linked_dos_program(sigs)
        (sigs / "lib.pat").unlink()
        # The placeholder's file sorts first, as the Delphi file did.
        (sigs / "aaa_delphi.pat").write_text(
            f"{bytes_to_pat_line('?', DOS_LIB_FUNC, set())}\n---\n", encoding="utf-8"
        )
        (sigs / "wx.pat").write_text(
            f"{bytes_to_pat_line('__allmul', DOS_LIB_FUNC, set())}\n---\n", encoding="utf-8"
        )
        [candidate] = collect_candidates(cfg)
        assert (candidate.va, candidate.names, candidate.module) == (
            DOS_LIB_FUNC_OFFSET,
            ("__allmul", "?"),
            "WX",
        )

    def test_a_fresh_project_identifies_what_the_scan_finds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        from cli_json import cli_payload
        from typer.testing import CliRunner

        from rebrew.library.flirt import app as scan_app

        checkout = tmp_path / "recondb" / "sigs"
        checkout.mkdir(parents=True)
        binary = make_linked_dos_program(checkout)  # PROG.EXE beside sigs/, lib.pat inside
        index = {"schema_version": 3, "files": {"lib.pat": {"arch": "x86"}}}
        (checkout / "index.json").write_text(json.dumps(index), encoding="utf-8")
        monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", str(tmp_path / "recondb"))
        cfg = _cfg(tmp_path)
        cfg.target_binary = binary
        assert not (tmp_path / "flirt_sigs").exists()

        monkeypatch.setattr("rebrew.library.flirt.require_config", lambda **kw: cfg)
        scanned = cli_payload(CliRunner().invoke(scan_app, ["--json"]))
        found = collect_candidates(cfg)
        assert [int(m["va"], 16) for m in scanned["matches"]] == [DOS_LIB_FUNC_OFFSET]
        assert [(c.va, c.name, c.kind) for c in found] == [
            (DOS_LIB_FUNC_OFFSET, "_libfunc", "flirt")
        ]

    def test_a_copy_whose_architecture_the_index_does_not_state_loads_only_on_request(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        cfg = _cfg(tmp_path)
        cfg.target_binary = make_linked_dos_program(tmp_path / "flirt_sigs")
        wrong = bytes_to_pat_line("_wrong", DOS_LIB_FUNC, set())
        (tmp_path / "flirt_sigs" / "other.pat").write_text(f"{wrong}\n---\n", encoding="utf-8")
        checkout = tmp_path / "recondb" / "sigs"
        checkout.mkdir(parents=True)
        index = {"schema_version": 3, "files": {"lib.pat": {"arch": "x86"}, "other.pat": {}}}
        (checkout / "index.json").write_text(json.dumps(index), encoding="utf-8")
        monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", str(tmp_path / "recondb"))

        left_out: list[str] = []
        found = collect_candidates(cfg, unknown_architecture=left_out)
        assert [(c.va, c.name, c.writable) for c in found] == [
            (DOS_LIB_FUNC_OFFSET, "_libfunc", True)
        ]
        assert left_out == ["other.pat"]

        [included] = collect_candidates(cfg, include_unknown_architecture=True)
        row = included.as_dict()
        assert (row["name"], row["names"]) == ("", ["_libfunc", "_wrong"])
        assert (row["signature_file"], row["architecture_not_stated"]) == ("other.pat", True)
        assert not included.writable


class TestIdentifyLibraryCli:
    def test_aliases_are_printed_and_left_unnamed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _cfg(tmp_path)
        monkeypatch.setattr("rebrew.library.identify.require_config", lambda **kwargs: cfg)
        monkeypatch.setattr("rebrew.library.identify._existing_vas", lambda cfg: set())
        monkeypatch.setattr(
            "rebrew.library.identify.collect_candidates",
            lambda cfg, module, **_kw: [
                LibCandidate(0x1000, "", "MSVCRT", "flirt", 0.5, names=("_zeta", "_alpha"))
            ],
        )
        result = CliRunner().invoke(app, ["library", "identify"])
        assert result.exit_code == 0, result.output
        assert "candidates: _zeta, _alpha" in result.output
        assert not (cfg.reversed_dir / "library_msvcrt.h").exists()
        assert not (cfg.metadata_dir / "rebrew-functions.toml").exists()

    def test_json_purity_on_fixture(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """With no CRT indexes / flirt_sigs, the report is still pure JSON."""
        root = tmp_path / "proj"
        (root / "original").mkdir(parents=True)
        (root / "src" / "S").mkdir(parents=True)
        (root / "bin" / "S").mkdir(parents=True)
        (root / "original" / "mini_pe.exe").write_bytes((FIXTURES / "mini_pe.exe").read_bytes())
        (root / "rebrew-project.toml").write_text(
            """\
[project]
name = "p"
default_target = "S"
jobs = 1

[targets."S"]
binary = "original/mini_pe.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/S"
bin_dir = "bin/S"
module = "S"

[compiler]
profile = "mingw-16.2.0"
command = "i686-w64-mingw32-gcc"
includes = ""
libs = ""
cflags = "-O2"
base_cflags = ""
timeout = 60
""",
            encoding="utf-8",
        )
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["library", "identify", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)  # pure JSON
        assert payload["identified"] == 0
        assert payload["to_write"] == 0

    def test_json_still_writes(self, tmp_path: Path, monkeypatch) -> None:
        """--json changes only the output encoding: it must still write the
        library headers it reports to_write."""
        cfg = _cfg(tmp_path)
        (tmp_path / "src").mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(
            "rebrew.library.identify.require_config", lambda target=None, json_mode=False: cfg
        )
        monkeypatch.setattr(
            "rebrew.library.identify.collect_candidates",
            lambda cfg, module, **_kw: [
                LibCandidate(
                    va=0x1000, name="_malloc", module="MSVCRT", kind="flirt", confidence=0.5
                )
            ],
        )
        monkeypatch.setattr("rebrew.library.identify._existing_vas", lambda cfg: set())
        result = CliRunner().invoke(app, ["library", "identify", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)  # pure JSON, even after a write
        assert payload["to_write"] == 1
        assert payload["written"] == 1
        header = tmp_path / "src" / "library_msvcrt.h"
        assert header.exists()
        assert header.read_text(encoding="utf-8") == _LIBRARY_BANNER
        entry = get_entry(tmp_path, 0x1000, "MSVCRT")
        assert entry["kind"] == "LIBRARY"
        assert entry["symbol"] == "_malloc"
        assert entry["name"] == "malloc"

    def test_dry_run_lists_candidates(self, tmp_path: Path, monkeypatch) -> None:
        cfg = _cfg(tmp_path)
        monkeypatch.setattr(
            "rebrew.library.identify.require_config", lambda target=None, json_mode=False: cfg
        )
        monkeypatch.setattr(
            "rebrew.library.identify.collect_candidates",
            lambda cfg, module, **_kw: [
                LibCandidate(
                    va=0x1000, name="_malloc", module="MSVCRT", kind="flirt", confidence=0.5
                )
            ],
        )
        monkeypatch.setattr("rebrew.library.identify._existing_vas", lambda cfg: set())
        result = CliRunner().invoke(app, ["library", "identify", "--dry-run"])
        assert result.exit_code == 0
        assert "_malloc" in result.output
        assert "to write" in result.output


class TestImportModuleFromDll:
    """Corpus regression: DirectDrawCreate is DirectX, not MSVCRT."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:

        return SimpleNamespace(
            root=tmp_path,
            target_binary=tmp_path / "x.exe",
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path,
            library_modules=["MSVCRT"],
        )

    def test_import_stub_uses_dll_module(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.library.identify import _import_candidates

        monkeypatch.setattr(
            "rebrew.formats.import_table.find_import_stub_slots",
            lambda path: {0x40DCE0: 1, 0x40DC00: 2},
        )
        monkeypatch.setattr(
            "rebrew.formats.import_table.parse_imports",
            lambda path: [
                {"dll": "DDRAW.dll", "name": "DirectDrawCreate", "iat_va": 1},
                {"dll": "msvcrt.dll", "name": "_malloc", "iat_va": 2},
            ],
        )
        out = _import_candidates(self._cfg(tmp_path), "MSVCRT")
        by_name = {c.name: c.module for c in out}
        assert by_name["DirectDrawCreate"] == "DDRAW"  # not MSVCRT
        assert by_name["_malloc"] == "MSVCRT"

    def test_elf_import_takes_the_library_name_of_the_file(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """``libc.so.6`` has no stem to cut, and its case is part of its name."""
        from rebrew.library.identify import _import_candidates

        monkeypatch.setattr(
            "rebrew.formats.import_table.find_import_stub_slots",
            lambda path: {0x401030: 1, 0x401040: 2, 0x401050: 3},
        )
        monkeypatch.setattr(
            "rebrew.formats.import_table.parse_imports",
            lambda path: [
                {"dll": "libc.so.6", "name": "puts", "iat_va": 1},
                {"dll": "libGL.so.1", "name": "glEnd", "iat_va": 2},
                {"dll": "plugin", "name": "run", "iat_va": 3},
            ],
        )
        cfg = self._cfg(tmp_path)
        cfg.target_binary.write_bytes(b"\x7fELF")
        out = {c.name: c.module for c in _import_candidates(cfg, "MSVCRT")}
        assert out == {"puts": "libc.so.6", "glEnd": "libGL.so.1", "run": "plugin"}
        cfg.target_binary.write_bytes(b"MZ\0\0")
        assert _import_candidates(cfg, "MSVCRT")[2].module == "PLUGIN"

    def test_ordinal_import_takes_its_import_library_name(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import struct

        from bin_util import make_lib_archive

        from rebrew.library.identify import _import_candidates

        names = b"_bind@12\0WS2_32.dll\0"
        # IMPORT_OBJECT_HEADER: Sig1 0, Sig2 0xFFFF, version, i386, time, size, ordinal, flags
        # (code import, name type ORDINAL).
        member = struct.pack("<HHHHIIHH", 0, 0xFFFF, 0, 0x14C, 0, len(names), 2, 0) + names
        lib = tmp_path / "ws2_32.lib"
        lib.write_bytes(make_lib_archive([("WS2_32.dll", member)]))
        cfg = self._cfg(tmp_path)
        cfg.external_libs = {"WS2_32": str(lib)}
        monkeypatch.setattr(
            "rebrew.formats.import_table.find_import_stub_slots",
            lambda path: {0x1000: 1, 0x1006: 2},
        )
        monkeypatch.setattr(
            "rebrew.formats.import_table.parse_imports",
            lambda path: [
                {"dll": "WS2_32.dll", "name": "ordinal_2", "iat_va": 1},
                {"dll": "WS2_32.dll", "name": "ordinal_9", "iat_va": 2},
            ],
        )
        out = {c.va: (c.name, c.module) for c in _import_candidates(cfg, "MSVCRT")}
        assert out[0x1000] == ("_bind@12", "WS2_32")
        assert out[0x1006] == ("ordinal_9", "WS2_32")  # no import-library entry: stays visible

    def test_one_ordinal_of_two_dlls_takes_each_dlls_name(self, tmp_path: Path) -> None:
        """Ordinal 2 of WS2_32 and of OLEAUT32: each stub keeps its own DLL and symbol."""
        import struct

        import lief
        from bin_util import make_lib_archive, make_pe

        from rebrew.library.identify import _import_candidates

        image_base, text_va = 0x400000, 0x1000
        imports = [("WS2_32.dll", ["a"]), ("OLEAUT32.dll", ["b"])]

        def build(code: bytes) -> bytes:
            return make_pe(code, image_base=image_base, text_va=text_va, imports=imports)

        # Two `jmp [slot]` stubs, then padding; the layout is fixed by the code length.
        placeholder = b"\xcc" * 16
        path = tmp_path / "x.exe"
        path.write_bytes(build(placeholder))
        parsed = lief.PE.parse(str(path))
        assert parsed is not None
        slots = [int(next(iter(imp.entries)).iat_address) for imp in parsed.imports]
        luts = [int(imp.import_lookup_table_rva) for imp in parsed.imports]
        code = b"".join(b"\xff\x25" + struct.pack("<I", image_base + s) for s in slots)
        pe = bytearray(build(code + placeholder[len(code) :]))
        for rva in (*luts, *slots):  # first INT and IAT entry of each DLL: ordinal 2
            struct.pack_into("<I", pe, rva - text_va + 0x200, (1 << 31) | 2)
        path.write_bytes(bytes(pe))

        def import_lib(dll: str, symbol: str) -> Path:
            names = symbol.encode() + b"\0" + dll.encode() + b"\0"
            member = struct.pack("<HHHHIIHH", 0, 0xFFFF, 0, 0x14C, 0, len(names), 2, 0) + names
            lib = tmp_path / f"{dll}.lib"
            lib.write_bytes(make_lib_archive([(dll, member)]))
            return lib

        cfg = self._cfg(tmp_path)
        cfg.target_binary = path
        cfg.external_libs = {
            "WS2_32": str(import_lib("WS2_32.dll", "_bind@12")),
            "OLEAUT32": str(import_lib("OLEAUT32.dll", "_SysAllocString@4")),
        }
        out = {c.va: (c.name, c.module) for c in _import_candidates(cfg, "MSVCRT")}
        stub = image_base + text_va
        assert out == {
            stub: ("_bind@12", "WS2_32"),
            stub + 6: ("_SysAllocString@4", "OLEAUT32"),
        }

    def test_import_without_dll_falls_back_to_heuristic(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.library.identify import _import_candidates

        monkeypatch.setattr(
            "rebrew.formats.import_table.find_import_stub_slots", lambda path: {0x1000: 1}
        )
        monkeypatch.setattr(
            "rebrew.formats.import_table.parse_imports",
            lambda path: [{"dll": "", "name": "WeirdAPI", "iat_va": 1}],
        )
        out = _import_candidates(self._cfg(tmp_path), "MSVCRT")
        assert out[0].module == "MSVCRT"  # heuristic default


class TestBuildSigs:
    """`rebrew library identify --build-sigs` generates .pat files from toolchain libs."""

    def _project_with_lib(self, tmp_path: Path) -> SimpleNamespace:
        from bin_util import make_coff_obj, make_lib_archive

        root = tmp_path / "proj"
        lib_dir = root / "tools" / "msvc-6.0-win32" / "VC98" / "Lib"
        lib_dir.mkdir(parents=True)
        obj = make_coff_obj(
            bytes.fromhex("55 8b ec 83 ec 10 57 56 c7 45 fc 00 00 00 00 8b 45 fc 5f 5e 5d c3"),
            func_symbol="_myfunc",
        )
        (lib_dir / "LIBCMT.lib").write_bytes(make_lib_archive([("myfunc.obj", obj)]))
        (root / "src").mkdir()
        return SimpleNamespace(
            root=root,
            target_binary=tmp_path / "x.exe",
            reversed_dir=root / "src",
            metadata_dir=tmp_path,
            library_modules=["MSVCRT"],
        )

    def test_build_flirt_sigs_writes_pat(self, tmp_path: Path) -> None:
        from rebrew.library.identify import build_flirt_sigs

        cfg = self._project_with_lib(tmp_path)
        n = build_flirt_sigs(cfg)
        assert n == 1
        pat = cfg.root / "flirt_sigs" / "libcmt_vc6.pat"
        assert pat.is_file()
        text = pat.read_text(encoding="utf-8")
        assert text.endswith("---\n")  # sigmake terminator
        assert "_myfunc" in text

    def test_no_lib_dir_returns_zero(self, tmp_path: Path) -> None:
        from rebrew.library.identify import build_flirt_sigs

        cfg = SimpleNamespace(
            root=tmp_path,
            target_binary=tmp_path / "x.exe",
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path,
        )
        assert build_flirt_sigs(cfg) == 0

    def test_cli_build_sigs_dry_run(self, tmp_path: Path, monkeypatch) -> None:
        from typer.testing import CliRunner

        from rebrew.library.identify import app

        cfg = self._project_with_lib(tmp_path)
        monkeypatch.setattr(
            "rebrew.library.identify.require_config", lambda target=None, json_mode=False: cfg
        )
        monkeypatch.setattr(
            "rebrew.library.identify.collect_candidates", lambda cfg, module, **_kw: []
        )
        monkeypatch.setattr("rebrew.library.identify._existing_vas", lambda cfg: set())
        result = CliRunner().invoke(app, ["--build-sigs", "--dry-run", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["sigs_written"] == 1
        assert payload["identified"] == 0


class TestSigFileModuleAttribution:
    """Attribute modules from signature filenames and zlib prefixes."""

    def test_known_stems(self) -> None:
        from rebrew.library.identify import _module_from_sig_file

        assert _module_from_sig_file("msvcrt_vc6.pat", "X") == "MSVCRT"
        assert _module_from_sig_file("libcmt_vc6.pat", "X") == "MSVCRT"
        assert _module_from_sig_file("zlib_vc6.pat", "X") == "ZLIB"

    def test_unknown_stem_uppercased(self) -> None:
        from rebrew.library.identify import _module_from_sig_file

        assert _module_from_sig_file("mylib_vc6.pat", "X") == "MYLIB"
        assert _module_from_sig_file("weird.pat", "X") == "WEIRD"

    def test_zlib_prefixes(self) -> None:
        from rebrew.library.identify import infer_module

        assert infer_module("deflateInit", "X") == "ZLIB"
        assert infer_module("inflate", "X") == "ZLIB"
        assert infer_module("adler32", "X") == "ZLIB"
        assert infer_module("_crc32", "X") == "ZLIB"
        assert infer_module("memcpy", "X") == "MSVCRT"  # CRT still wins

    def test_flirt_uses_file_module(self, tmp_path: Path, monkeypatch) -> None:
        """A zlib_vc6.pat hit gets ZLIB, not the CRT default."""
        from rebrew.library.identify import _flirt_candidates

        root = tmp_path / "proj"
        (root / "flirt_sigs").mkdir(parents=True)
        # A minimal .pat line for a recognizable function.
        (root / "flirt_sigs" / "zlib_vc6.pat").write_text(
            "558BEC8B05........5DC3 00 0000 000B :0000 _deflate\n---\n",
            encoding="utf-8",
        )
        cfg = SimpleNamespace(
            root=root,
            target_binary=tmp_path / "x.exe",
            reversed_dir=root / "src",
            metadata_dir=tmp_path,
            library_modules=["MSVCRT"],
        )
        # The fixture PE's .text matches the pattern lead bytes.
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda path: SimpleNamespace(
                sections={".text": SimpleNamespace(va=0x401000, file_offset=0x200, raw_size=512)},
                data=(b"\x00" * 0x200)
                + bytes.fromhex("55 8b ec 8b 05 00 00 00 00 5d c3")
                + b"\x00" * 300,
            ),
        )
        out = _flirt_candidates(cfg, "MSVCRT")
        assert any(c.name == "_deflate" and c.module == "ZLIB" for c in out)


class TestConsoleSdkAttribution:
    """Console SDK sig-file stems and unambiguous API prefixes."""

    @pytest.mark.parametrize(
        ("filename", "expected"),
        [
            ("libultra.pat", "LIBULTRA"),
            ("libgultra.pat", "LIBULTRA"),
            ("libultra_rom.pat", "LIBULTRA"),
            ("libpsx.pat", "PSYQ"),
            ("libgpu.pat", "PSYQ"),
            ("libgte.pat", "PSYQ"),
            ("libcd.pat", "PSYQ"),
            ("libspu.pat", "PSYQ"),
            ("psyq.pat", "PSYQ"),
            ("psx_libc.pat", "PSX_LIBC"),
            ("dolphin.pat", "DOLPHIN"),
            ("libdolphin.pat", "DOLPHIN"),
        ],
    )
    def test_console_sig_file_stems(self, filename: str, expected: str) -> None:
        from rebrew.library.identify import _module_from_sig_file

        assert _module_from_sig_file(filename, "MSVCRT") == expected

    @pytest.mark.parametrize(
        ("symbol", "expected"),
        [
            ("osCreateThread", "LIBULTRA"),
            ("osSendMesg", "LIBULTRA"),
            ("osRecvMesg", "LIBULTRA"),
            ("guPerspective", "LIBULTRA"),
            ("guLookAt", "LIBULTRA"),
            ("guOrtho", "LIBULTRA"),
            ("alSynAllocVoice", "LIBULTRA"),
            ("ResetGraph", "PSYQ"),
            ("DrawSync", "PSYQ"),
            ("VSync", "PSYQ"),
            ("SpuInit", "PSYQ"),
            ("OSInit", "DOLPHIN"),
            ("GXInit", "DOLPHIN"),
            ("GXBegin", "DOLPHIN"),
            ("PADRead", "DOLPHIN"),
            ("DVDRead", "DOLPHIN"),
            # Existing x86 / generic names stay unaffected:
            ("_malloc", "MSVCRT"),
            ("memcpy", "MSVCRT"),
            ("deflateInit", "ZLIB"),
            ("WeirdAPI", "DEFAULT"),
            ("GetTickCount", "DEFAULT"),
        ],
    )
    def test_console_api_prefixes(self, symbol: str, expected: str) -> None:
        assert infer_module(symbol, "DEFAULT") == expected


class TestBuildSigsRobustness:
    """One corrupt .lib must not abort sig generation for the rest."""

    def test_corrupt_lib_skipped_not_abort(self, tmp_path: Path) -> None:
        from rebrew.library.identify import build_flirt_sigs

        lib_dir = tmp_path / "tools" / "msvc-6.0-win32" / "VC98" / "Lib"
        lib_dir.mkdir(parents=True)
        # A valid lib with a real function + a corrupt one.
        from bin_util import make_coff_obj, make_lib_archive

        obj = make_coff_obj(
            bytes.fromhex("55 8b ec 83 ec 10 57 56 c7 45 fc 00 00 00 00 8b 45 fc 5f 5e 5d c3"),
            func_symbol="_good",
        )
        (lib_dir / "GOOD.LIB").write_bytes(make_lib_archive([("good.obj", obj)]))
        (lib_dir / "MAPI.LIB").write_bytes(b"not an archive at all")
        cfg = SimpleNamespace(
            root=tmp_path,
            target_binary=tmp_path / "x.exe",
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path,
        )
        n = build_flirt_sigs(cfg)
        assert n == 1  # the good lib still produced a .pat
        assert (cfg.root / "flirt_sigs" / "good_vc6.pat").is_file()

    def test_import_lib_keeps_no_pat(self, tmp_path: Path) -> None:
        """An archive with no code must not leave the ``---``-only file doctor flags."""
        from rebrew.library.identify import build_flirt_sigs

        lib_dir = tmp_path / "tools" / "msvc-6.0-win32" / "VC98" / "Lib"
        lib_dir.mkdir(parents=True)
        (lib_dir / "KERNEL32.lib").write_bytes(b"!<arch>\n")
        cfg = SimpleNamespace(
            root=tmp_path,
            target_binary=tmp_path / "x.exe",
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path,
        )
        pat = cfg.root / "flirt_sigs" / "kernel32_vc6.pat"
        pat.parent.mkdir(parents=True)
        pat.write_text("---\n", encoding="utf-8")
        assert build_flirt_sigs(cfg) == 0
        assert not pat.is_file()


@given(st.from_regex(r"[a-z0-9_]+_vc\d+\.(?:pat|sig)", fullmatch=True))
@settings(max_examples=100, deadline=None)
def test_module_from_sig_file_properties(filename: str) -> None:
    """Attribution is deterministic, uppercase, and never empty."""
    from rebrew.library.identify import _module_from_sig_file

    module = _module_from_sig_file(filename, "FALLBACK")
    assert module == module.upper()
    assert module
    # Known stems keep their canonical mapping regardless of the _vcN suffix.
    import re

    stem = re.sub(r"_vc\d+$", "", filename).lower()
    if stem in ("msvcrt", "libcmt", "libc"):
        assert module == "MSVCRT"
    elif stem == "zlib":
        assert module == "ZLIB"


class TestAppendEntryInjection:
    """A crafted import table must not write C into a header the toolchain compiles.

    The module and the function name are raw bytes from the target binary's
    import descriptors, so a newline in either would end the ``//`` comment
    and compile the remainder as top-level C.  ``imports.py`` already
    sanitizes the identical block; this pins the same defense here.
    """

    def test_newline_in_name_cannot_escape_the_comment(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        header = cfg.reversed_dir / "library_evil.h"
        cands = [
            LibCandidate(
                va=0x1000,
                name="CreateFile\nvoid planted(void) { }\n/* rest",
                module="EVIL",
                kind="import",
                confidence=0.3,
            )
        ]
        assert write_candidates(cfg, cands, existing=set()) == 1
        text = header.read_text(encoding="utf-8")
        # The header is the banner only. The token lives in the store, so a
        # newline in the import name cannot become a line of C.
        assert text == _LIBRARY_BANNER
        token = pe_name_token("CreateFile\nvoid planted(void) { }\n/* rest")
        entry = get_entry(cfg.metadata_dir, 0x1000, "EVIL")
        assert entry["kind"] == "LIBRARY"
        assert entry["symbol"] == token
        assert entry["name"] == token.lstrip("_")
        stored = (cfg.metadata_dir / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert "planted(void)" not in text.replace("planted_void", "")
        assert "planted(void)" not in stored.replace("planted_void", "")

    def test_newline_in_module_cannot_escape_the_comment(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        cands = [
            LibCandidate(
                va=0x1000,
                name="_malloc",
                module="KERNEL32\n#include <stdio.h>",
                kind="import",
                confidence=0.3,
            )
        ]
        assert write_candidates(cfg, cands, existing=set()) == 1
        raw_module = "KERNEL32\n#include <stdio.h>"
        header = cfg.reversed_dir / library_header_name(raw_module)
        text = header.read_text(encoding="utf-8")
        assert text == _LIBRARY_BANNER
        assert "#include" not in text
        entry = get_entry(cfg.metadata_dir, 0x1000, pe_name_token(raw_module))
        assert entry["kind"] == "LIBRARY"
        assert entry["symbol"] == "_malloc"
        assert entry["name"] == "malloc"
        stored = (cfg.metadata_dir / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert "#include" not in stored


class TestAppendEntryNewline:
    def test_append_adds_missing_newline(self, tmp_path: Path) -> None:
        """Registering library metadata preserves a markerless header without a trailing newline."""
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        header = cfg.reversed_dir / "library_msvcrt.h"
        header.write_text("// existing tail", encoding="utf-8")  # no trailing newline
        original = header.read_bytes()
        cands = [
            LibCandidate(va=0x1000, name="_malloc", module="MSVCRT", kind="crt", confidence=0.9)
        ]
        assert write_candidates(cfg, cands, existing=set()) == 1
        # A markerless header is not rewritten, so the missing newline stays.
        assert header.read_bytes() == original
        entry = get_entry(cfg.metadata_dir, 0x1000, "MSVCRT")
        assert entry["kind"] == "LIBRARY"
        assert entry["symbol"] == "_malloc"
        assert entry["name"] == "malloc"
        assert entry["file"] == "src/library_msvcrt.h"

    def test_append_no_extra_newline_when_present(self, tmp_path: Path) -> None:
        """Registering library metadata preserves the existing terminal newline."""
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        header = cfg.reversed_dir / "library_msvcrt.h"
        original = b"// existing tail\n"
        header.write_bytes(original)
        cands = [
            LibCandidate(va=0x1000, name="_malloc", module="MSVCRT", kind="crt", confidence=0.9)
        ]
        assert write_candidates(cfg, cands, existing=set()) == 1
        assert header.read_bytes() == original
        entry = get_entry(cfg.metadata_dir, 0x1000, "MSVCRT")
        assert entry["kind"] == "LIBRARY"
        assert entry["symbol"] == "_malloc"
        assert entry["name"] == "malloc"

    def test_append_preserves_legacy_encoded_header(self, tmp_path: Path) -> None:
        """Registering library metadata preserves the existing Shift-JIS header byte for byte.

        Reading the header as UTF-8 previously raised UnicodeDecodeError."""
        cfg = _cfg(tmp_path)
        cfg.reversed_dir.mkdir()
        header = cfg.reversed_dir / "library_msvcrt.h"
        original = "/* 内部 */\n".encode("shift_jis")
        header.write_bytes(original)
        cands = [
            LibCandidate(va=0x1000, name="_malloc", module="MSVCRT", kind="crt", confidence=0.9)
        ]
        assert write_candidates(cfg, cands, existing=set()) == 1
        assert header.read_bytes() == original
        entry = get_entry(cfg.metadata_dir, 0x1000, "MSVCRT")
        assert entry["kind"] == "LIBRARY"
        assert entry["symbol"] == "_malloc"
        assert entry["name"] == "malloc"

    def test_imports_only_skips_flirt_and_crt(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.library.identify import collect_candidates

        cfg = _cfg(tmp_path)
        monkeypatch.setattr(
            "rebrew.library.identify._crt_candidates",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("CRT should be skipped")),
        )
        monkeypatch.setattr(
            "rebrew.library.identify._flirt_candidates",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("FLIRT should be skipped")),
        )
        monkeypatch.setattr(
            "rebrew.library.identify._import_candidates",
            lambda *_a, **_kw: [
                LibCandidate(
                    va=0x2000, name="_closesocket@4", module="WS2_32", kind="import", confidence=0.3
                )
            ],
        )
        cands = collect_candidates(cfg, imports_only=True)
        assert len(cands) == 1
        assert cands[0].name == "_closesocket@4"

"""Tests for rebrew.cross_import: cross-target function import.

Covers the matching core (structural signatures), the two-PE fixture (shared
functions at different VAs, differing and absent ones), import mechanics
(marker removal, identity, file write, verification) and CLI wiring. The
end-to-end test uses the mingw-16.2.0 Docker image when available.
"""

from __future__ import annotations

import errno
import os
import shutil
import threading
from types import SimpleNamespace
from typing import Any, ClassVar, cast
lazy from pathlib import Path

import pytest
from bin_util import make_pe
from cli_json import cli_payload
from source_util import SourceFixture, write_source, write_store_fixture

import rebrew.cross_import as ci
import rebrew.cross_import.matching as ci_matching
from rebrew.compiler.toolchain import TOOLCHAINS, image_present
from rebrew.cross_import.cli import app as import_related_app

# Hand-crafted 32-bit x86 blobs: shared prologue/epilogue, distinct bodies.
F1 = bytes.fromhex("55 8b ec 8b 05 00 00 00 00 5d c3")  # mov eax, [x]
F2 = bytes.fromhex("55 8b ec e8 00 00 00 00 5d c3")  # call
F3 = bytes.fromhex("55 8b ec 83 c0 01 5d c3")  # add eax, 1
G = bytes.fromhex("55 8b ec 83 ec 08 8b 45 08 03 45 0c 5d c3")  # different

# VAs inside the two PEs (image_base 0x400000 + .text at 0x1000).
# PE_A: F1 @ 0x401000, F2 @ 0x401010, F3 @ 0x401020
# PE_B: F1 @ 0x401040, F2 @ 0x401050, G  @ 0x401060  (same code, different VAs)
A_F1, A_F2, A_F3 = 0x401000, 0x401010, 0x401020
B_F1, B_F2, B_G = 0x401040, 0x401050, 0x401060


def _patch_matching(monkeypatch: pytest.MonkeyPatch, name: str, value: Any) -> None:
    """Patch *name* where the CLI and the matching helpers both look it up."""
    monkeypatch.setattr(ci, name, value)
    monkeypatch.setattr(ci_matching, name, value)


def _place(slots: dict[int, bytes], total: int) -> bytes:
    arr = bytearray(total)
    for off, blob in slots.items():
        arr[off : off + len(blob)] = blob
    return bytes(arr)


def _pe_a() -> bytes:
    return make_pe(_place({0x00: F1, 0x10: F2, 0x20: F3}, 0x30))


def _pe_b() -> bytes:
    return make_pe(_place({0x40: F1, 0x50: F2, 0x60: G}, 0x70))


def _sig(blob: bytes, va: int = 0) -> dict[str, Any]:
    sig = ci.disasm_signature(blob, va, "CS_ARCH_X86", "CS_MODE_32")
    assert sig is not None
    return sig


def _dst_cfg(tmp_path: Path, rev: Path) -> Any:
    """Import-destination config over an already-created *rev* directory."""
    return SimpleNamespace(
        root=tmp_path,
        target_name="DST",
        reversed_dir=rev,
        metadata_dir=tmp_path,
        target_binary=tmp_path / "b.exe",
        source_ext=".c",
        module="DST",
        posix_style=False,
    )


def _exact_verify_entry(*_args: Any, **_kwargs: Any) -> Any:
    """A ``verify_entry`` stand-in reporting a byte-exact match."""
    from rebrew.compiler.compile import CompareResult

    return CompareResult(
        matched=True,
        status="EXACT",
        match_percent=100.0,
        delta=0,
        obj_bytes=b"x",
        reloc_offsets=[],
        message="EXACT MATCH",
    )


def _near_verify_entry(*_args: Any, **_kwargs: Any) -> Any:
    """A ``verify_entry`` stand-in reporting a near miss."""
    from rebrew.compiler.compile import CompareResult

    return CompareResult(
        matched=False,
        status="NEAR_MATCHING",
        match_percent=50.0,
        delta=5,
        obj_bytes=b"x",
        reloc_offsets=[],
        message="NEAR",
    )


class TestCrossMatch:
    """The pure matching core: no cfg, hand-crafted signatures."""

    def test_identical_pair_matches(self) -> None:
        dest = {0x1000: _sig(F1)}
        src = {0x2000: _sig(F1), 0x3000: _sig(F2)}
        assert ci.cross_match(dest, src) == {0x1000: (0x2000, 100.0)}

    def test_differing_function_skipped(self) -> None:
        """G shares F1's prologue/epilogue but differs: 92.9, below the 95
        default, so no import."""
        dest = {0x1000: _sig(G)}
        src = {0x2000: _sig(F1), 0x3000: _sig(F2)}
        assert ci.cross_match(dest, src) == {}

    def test_threshold_excludes_low_score(self) -> None:
        # F1 vs F2 score ~44: structural siblings, not the same function.
        dest = {0x1000: _sig(F1)}
        src = {0x2000: _sig(F2)}
        assert ci.cross_match(dest, src, min_score=95.0) == {}
        assert ci.cross_match(dest, src, min_score=40.0) != {}

    def test_ambiguous_runner_up_skipped(self) -> None:
        """Two identical source functions → gap 0 → destination untouched."""
        dest = {0x1000: _sig(F1)}
        src = {0x2000: _sig(F1), 0x3000: _sig(F1)}
        assert ci.cross_match(dest, src, min_gap=5.0) == {}

    def test_empty_sides(self) -> None:
        assert ci.cross_match({0x1000: _sig(F1)}, {}) == {}
        assert ci.cross_match({}, {0x2000: _sig(F1)}) == {}

    def test_candidate_batches_preserve_scores_and_ties(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.binary import similarity
        from rebrew.compare.similar import similarity_score, similarity_scores

        query = _sig(F1)
        choices = [_sig(F2), _sig(G), {**query, "size": 0}, {**query, "calls": -1}]
        candidates = [choices[i % len(choices)] for i in range(257)]
        candidates[0] = candidates[-1] = query
        expected = [similarity_score(query, sig) for sig in candidates]
        matrix = similarity.score_matrix
        widths = []

        def counted(left: Any, right: Any) -> Any:
            widths.append(len(right))
            return matrix(left, right)

        monkeypatch.setattr(similarity, "score_matrix", counted)
        assert list(similarity_scores(query, candidates)) == expected
        src = dict(enumerate(candidates))
        assert ci.cross_match({1: query}, src, min_gap=0) == {1: (256, 100.0)}
        assert ci.cross_match({1: query}, src, min_gap=0.001) == {}
        assert len(widths) <= 6
        assert max(widths) <= 256


class TestTwoPEFixture:
    """The real scenario: shared functions at different VAs across binaries."""

    def _sigs(self, path: Path, blobs: dict[int, bytes]) -> dict[int, dict[str, Any]]:
        from rebrew.formats.binary_loader import extract_raw_bytes

        out: dict[int, dict[str, Any]] = {}
        for va, blob in blobs.items():
            code = extract_raw_bytes(path, va, len(blob))
            out[va] = _sig(code, va)
        return out

    def test_shared_functions_found_across_targets(self, tmp_path: Path) -> None:
        pa = tmp_path / "a.exe"
        pb = tmp_path / "b.exe"
        pa.write_bytes(_pe_a())
        pb.write_bytes(_pe_b())

        dst = self._sigs(pb, {B_F1: F1, B_F2: F2, B_G: G})
        src = self._sigs(pa, {A_F1: F1, A_F2: F2, A_F3: F3})

        out = ci.cross_match(dst, src, min_score=95.0)
        # Exactly the shared pair at the default threshold; G (92.9) is
        # skipped and F3 is absent from the destination.
        assert out == {B_F1: (A_F1, 100.0), B_F2: (A_F2, 100.0)}


class TestAddressRewrite:
    def test_copy_replaces_stacked_targets(self) -> None:
        from rebrew.metadata.anchors import parse_address_anchors

        source = (
            "/* ADDRESS: A 0x401000 */\n/* ADDRESS: B 0x501000 */\nint common(void) { return 1; }\n"
        )
        copied = ci.rewrite_address(source, "DST", 0x601000, name="common")
        assert [(a.module, a.va, a.name) for a in parse_address_anchors(copied)] == [
            ("DST", 0x601000, "common")
        ]
        assert copied.endswith("int common(void) { return 1; }\n")
        assert ci.rewrite_address(copied, "DST", 0x601000, name="common") == copied

    def test_copy_adds_address_to_metadata_only_definition(self) -> None:
        source = "int f(void) { return 1; }\n"
        assert ci.rewrite_address(source, "DST", 0x1234, name="f") == (
            "/* ADDRESS: DST 0x00001234 */\n" + source
        )

    def test_ambiguous_definitions_are_rejected(self) -> None:
        with pytest.raises(ValueError, match="no declaration"):
            ci.rewrite_address("int a(void) {}\nint b(void) {}\n", "D", 1, name="missing")

    def test_copy_preserves_crlf(self) -> None:
        source = "/* ADDRESS: A 0x401000 */\r\nint f(void) {}\r\n"
        copied = ci.rewrite_address(source, "D", 2, name="f")
        assert copied == "/* ADDRESS: D 0x00000002 */\r\nint f(void) {}\r\n"


class TestExtractSingleFunction:
    def test_single_function_source_unchanged(self) -> None:
        src = SourceFixture(
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            {"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        assert ci.extract_function_text(src, "f1") == src

    def test_multi_function_keeps_only_matched_block(self) -> None:
        """Copying a whole multi-function SERVER file into GOLDTL leaked
        co-resident markers (lint E012) and duplicated functions; the match
        imports alone with its preamble."""
        src = SourceFixture(
            '#include "h.h"\n/* ADDRESS: SERVER 0x401000 */\nint f1(void){ return 1; }\n/* ADDRESS: SERVER 0x401010 */\nint f2(void){ return 2; }\n',
            {"SERVER.0x401000": {"kind": "FUNCTION"}, "SERVER.0x401010": {"kind": "FUNCTION"}},
        )
        out = ci.extract_function_text(src, "f1")
        assert out is not None
        assert "f1" in out
        assert "f2" not in out
        assert out.count("ADDRESS:") == 1
        assert out.startswith('#include "h.h"')

    def test_multi_function_second_block(self) -> None:
        src = SourceFixture(
            "/* ADDRESS: SERVER 0x401000 */\nint f1(void){ return 1; }\n/* ADDRESS: SERVER 0x401010 */\nint f2(void){ return 2; }\n",
            {"SERVER.0x401000": {"kind": "FUNCTION"}, "SERVER.0x401010": {"kind": "FUNCTION"}},
        )
        out = ci.extract_function_text(src, "f2")
        assert out is not None
        assert "f2" in out and "f1" not in out
        assert out.count("ADDRESS:") == 1

    def test_unknown_va_returns_none(self) -> None:
        src = SourceFixture(
            "/* ADDRESS: SERVER 0x401000 */\nint f1(void){ return 1; }\n",
            {"SERVER.0x401000": {"kind": "FUNCTION"}},
        )
        assert ci.extract_function_text(src, "absent") is None

    def test_import_emits_only_matched_function(self, tmp_path: Path, monkeypatch) -> None:
        """End-to-end: a SERVER multi-function file imports ONLY f1 into GOLDTL
        as pure C, with no foreign marker or co-resident body. SIZE and
        identity go on the destination row before verify."""
        import rebrew.cross_import as ci_mod

        rev_src = tmp_path / "src_SERVER"
        rev_src.mkdir(parents=True)
        rev_dst = tmp_path / "src_GOLDTL"
        rev_dst.mkdir(parents=True)

        cfg_src = SimpleNamespace(
            root=tmp_path,
            target_name="GOLDTL",
            reversed_dir=rev_src,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "server.dll",
            source_ext=".c",
            module="SERVER",
            posix_style=True,
        )
        cfg_dst = SimpleNamespace(
            root=tmp_path,
            target_name="DST",
            reversed_dir=rev_dst,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "goldtl.exe",
            source_ext=".c",
            module="DST",
            posix_style=False,
        )
        write_source(
            rev_src / "shared.c",
            '#include "shared.h"\n/* ADDRESS: SERVER 0x401000 */\nint f1(void){ return 1; }\n/* ADDRESS: SERVER 0x401010 */\nint f2(void){ return 2; }\n',
            metadata_fields={
                "SERVER.0x401000": {"kind": "FUNCTION"},
                "SERVER.0x401010": {"kind": "FUNCTION"},
            },
            metadata_dir=tmp_path,
        )

        from rebrew.compiler.compile import CompareResult
        from rebrew.metadata.functions import get_entry

        seen: dict[str, Any] = {}

        def fake_verify(entry, cfg, cache=None, **kw):
            seen["row"] = get_entry(tmp_path, 0x601000, "DST")
            return CompareResult(
                matched=True,
                status="RELOC",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"x",
                reloc_offsets=[],
                message="RELOC",
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")

        res = ci_mod.import_function(cfg_dst, cfg_src, 0x601000, 0x401000, "shared.c", 11)
        assert res["action"] == "imported"
        text = (rev_dst / "shared.c").read_text(encoding="utf-8")
        assert text.startswith('#include "shared.h"')
        assert "int f1(void){ return 1; }" in text
        assert "int f2" not in text
        assert "FUNCTION:" not in text
        assert "SIZE:" not in text
        assert seen["row"]["kind"] == "FUNCTION"
        assert seen["row"]["name"] == "f1"
        assert seen["row"]["symbol"] == "_f1"
        assert seen["row"]["size"] == 11
        assert seen["row"]["file"] == "src_GOLDTL/shared.c"


class TestPaddedSignatures:
    def _cfg(self, tmp_path: Path, code: bytes) -> SimpleNamespace:
        binary = tmp_path / "padded.exe"
        binary.write_bytes(make_pe(code))
        return SimpleNamespace(target_binary=binary, arch="x86_32")

    @pytest.mark.parametrize("padding", [b"\x90" * 5, b"\xcc" * 5, b"\x90\xcc\x90"])
    def test_padding_does_not_lower_the_default_match_score(
        self, tmp_path: Path, padding: bytes
    ) -> None:
        code = F1 + padding
        cfg = self._cfg(tmp_path, code)
        body = ci.signature_for(cfg, F1, A_F1)
        padded = ci.signature_for(cfg, code, A_F1)
        assert padded == body
        assert ci.cross_match({B_F1: padded}, {A_F1: body}) == {B_F1: (A_F1, 100.0)}

    @pytest.mark.parametrize(
        "body",
        [
            bytes.fromhex("85 c0 75 03 31 c0 c3 b8 01 00 00 00 c3"),
            bytes.fromhex("85 c0 75 01 c3 90 c3"),
            bytes.fromhex("c2 90 90"),
        ],
    )
    def test_complete_body_keeps_later_blocks_and_return_operands(
        self, tmp_path: Path, body: bytes
    ) -> None:
        code = body + b"\x90" * 5
        sig = ci.signature_for(self._cfg(tmp_path, code), code, A_F1)
        assert sig is not None, sig
        # Pin both: a padding trim to the first ret can keep the size yet
        # truncate the histogram.
        assert sig["size"] == len(body)
        assert sig == ci.disasm_signature(body, A_F1, "CS_ARCH_X86", "CS_MODE_32")

    @pytest.mark.parametrize(
        "code",
        [
            bytes.fromhex("75 20 c3 90 90 90"),
            bytes.fromhex("85 c0 74 04 eb fa 90 90 c3 90 90"),
            bytes.fromhex("e9 20 00 00 00 90 90"),
            bytes.fromhex("cc 90 90"),
            bytes.fromhex("90 90 90"),
            bytes.fromhex("c3 00 90"),
        ],
    )
    def test_ambiguous_or_unterminated_extent_is_not_shortened(
        self, tmp_path: Path, code: bytes
    ) -> None:
        sig = ci.signature_for(self._cfg(tmp_path, code), code, A_F1)
        assert sig is not None, sig
        assert sig["size"] == len(code)
        # Untrimmed bytes must reach the disassembler intact.
        assert sig == ci.disasm_signature(code, A_F1, "CS_ARCH_X86", "CS_MODE_32")

    def test_missing_binary_keeps_the_supplied_span(self, tmp_path: Path) -> None:
        cfg = SimpleNamespace(target_binary=tmp_path / "missing.exe")
        code = F1 + b"\x90" * 5
        sig = ci.signature_for(cfg, code, A_F1)
        assert sig is not None, sig
        assert sig["size"] == len(code)
        assert sig == ci.disasm_signature(code, A_F1, "CS_ARCH_X86", "CS_MODE_32")

    def test_x86_padding_rule_does_not_trim_other_architectures(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary", lambda *a: SimpleNamespace(arch="arm32")
        )
        code = F1 + b"\x90" * 5
        sig = ci.signature_for(self._cfg(tmp_path, code), code, A_F1)
        assert sig is not None, sig
        assert sig["size"] == len(code)
        assert sig == ci.disasm_signature(code, A_F1, "CS_ARCH_X86", "CS_MODE_32")


class TestOnlyVaGuard:
    def test_only_va_does_not_bypass_matched_status(self, monkeypatch) -> None:
        """``--va`` on a matched destination function must not re-add it via
        the disassembler (which skipped the status filter)."""
        cfg = SimpleNamespace()
        _patch_matching(monkeypatch, "annotations_by_va", lambda cfg: {0x401040: ("EXACT", "f1.c")})
        _patch_matching(monkeypatch, "registry", lambda cfg: {0x401040: {"canonical_size": 16}})
        _patch_matching(monkeypatch, "disasm_sizes", lambda cfg, vas: ({0x401040: 16}, []))
        _patch_matching(
            monkeypatch, "target_bytes_by_va", lambda cfg, vas: dict.fromkeys(vas, b"\xc3")
        )
        assert ci.unmatched_dest_bytes(cfg, only_va=0x401040) == {}

    def test_proven_is_importable_destination_not_donor(self, monkeypatch) -> None:
        """PROVEN bytes differ from the target: a PROVEN destination is
        unmatched work, a PROVEN source no byte-exact donor."""
        cfg = SimpleNamespace()
        _patch_matching(
            monkeypatch, "annotations_by_va", lambda cfg: {0x401040: ("PROVEN", "f1.c")}
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {0x401040: {"canonical_size": 16}})
        _patch_matching(
            monkeypatch, "target_bytes_by_va", lambda cfg, vas: dict.fromkeys(vas, b"\xc3")
        )
        assert set(ci.unmatched_dest_bytes(cfg, only_va=0x401040)) == {0x401040}
        assert ci.matched_source_bytes(cfg) == {}

    def test_only_va_sizeless_unmatched_still_matched(self, monkeypatch) -> None:
        """An unmatched sizeless VA still gets the disasm size (the guard
        blocks only the matched case)."""
        cfg = SimpleNamespace()
        _patch_matching(monkeypatch, "annotations_by_va", lambda cfg: {0x401040: ("STUB", "f1.c")})
        _patch_matching(monkeypatch, "registry", lambda cfg: {})
        _patch_matching(monkeypatch, "disasm_sizes", lambda cfg, vas: ({0x401040: 16}, []))
        _patch_matching(
            monkeypatch, "target_bytes_by_va", lambda cfg, vas: dict.fromkeys(vas, b"\xc3")
        )
        assert set(ci.unmatched_dest_bytes(cfg, only_va=0x401040)) == {0x401040}


class TestLibraryRowsAreNotDestinations:
    @pytest.mark.parametrize("provider", ["library", "external-range"])
    def test_sizeless_library_functions_are_neither_matched_nor_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, provider: str
    ) -> None:
        from rebrew.metadata.functions import record_function_identity

        binary = tmp_path / "a.exe"
        binary.write_bytes(_pe_a())
        source = tmp_path / "src"
        source.mkdir()
        cfg = SimpleNamespace(
            root=tmp_path,
            target_name="DST",
            module="DST",
            target_binary=binary,
            reversed_dir=source,
            metadata_dir=tmp_path,
        )
        if provider == "library":
            record_function_identity(
                tmp_path,
                module="DST",
                va=A_F1,
                file="src/library.h",
                name="f",
                symbol="_f",
                kind="LIBRARY",
            )
        else:
            cfg.external_ranges = [(A_F1, A_F1 + len(F1))]
        _patch_matching(monkeypatch, "registry", lambda cfg: {A_F1: {"canonical_size": 0}})
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda _p, _va, with_kind=False: (len(F1), "ret") if with_kind else len(F1),
        )
        assert ci.unmatched_dest_bytes(cfg, only_va=A_F1) == {}
        assert ci.unmatched_dest_bytes(cfg) == {}
        assert ci.sizeless_dest_vas(cfg) == ({}, [])
        assert (
            ci_matching.no_destination_reason(cfg)
            == "no eligible unmatched functions in target 'DST'"
        )
        assert {
            "library": "is library code in target 'DST'",
            "external-range": "is in an external_ranges entry of target 'DST'",
        }[provider] in ci_matching.no_destination_reason(cfg, A_F1)

    def test_an_empty_destination_names_one_cause(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = SimpleNamespace(
            root=tmp_path,
            target_name="DST",
            module="DST",
            target_binary=tmp_path / "a.exe",
            reversed_dir=tmp_path,
            metadata_dir=tmp_path,
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {})
        assert ci_matching.no_destination_reason(cfg) == (
            "target 'DST' has no function list; "
            "run 'rebrew intake' or 'rebrew binary functions' first"
        )
        _patch_matching(monkeypatch, "annotations_by_va", lambda cfg: {A_F1: ("RELOC", "f.c")})
        assert ci_matching.no_destination_reason(cfg, A_F1) == (
            f"0x{A_F1:08x} is already RELOC in target 'DST'"
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {A_F2: {"canonical_size": 0}})
        _patch_matching(monkeypatch, "disasm_sizes", lambda cfg, vas: ({}, list(vas)))
        assert ci_matching.no_destination_reason(cfg) == (
            f"no unmatched function of target 'DST' has a known size, first unsized: 0x{A_F2:08x}"
        )
        assert "its size is not known" in ci_matching.no_destination_reason(cfg, A_F2)

    def test_library_row_bound_outside_reversed_dir(self, tmp_path: Path) -> None:
        """A LIBRARY row bound by ``library bind-source`` to a vendored file
        outside ``reversed_dir`` (``references/zlib/deflate.c``) is linked
        code; a shared import must not rebind it to game source."""
        from rebrew.metadata.functions import record_function_identity

        (tmp_path / "src").mkdir()
        record_function_identity(
            tmp_path,
            module="GOLD",
            va=0x461E60,
            file="references/zlib/deflate.c",
            kind="LIBRARY",
            name="putShortMSB",
            symbol="_putShortMSB",
            size=47,
        )
        record_function_identity(
            tmp_path, module="GOLDTL", va=0x45DE70, file="src/f.c", kind="LIBRARY", name="g"
        )
        cfg = SimpleNamespace(
            reversed_dir=tmp_path / "src",
            metadata_dir=tmp_path,
            root=tmp_path,
            module="GOLD",
            external_libs=[],
        )
        assert ci.library_vas(cfg) == {0x461E60}


class TestTargetBytes:
    def test_missing_binary_raises(self, tmp_path: Path) -> None:
        """A missing binary is an error, not an empty catalog of bytes."""
        cfg = SimpleNamespace(target_binary=tmp_path / "gone.exe")
        with pytest.raises(FileNotFoundError):
            ci.target_bytes_by_va(cfg, {0x401000: 16})

    def test_no_vas_skips_binary_load(self, tmp_path: Path) -> None:
        cfg = SimpleNamespace(target_binary=tmp_path / "gone.exe")
        assert ci.target_bytes_by_va(cfg, {}) == {}

    def test_a_size_over_the_read_cap_skips_only_that_va(self, tmp_path: Path) -> None:
        from rebrew.formats.binary_model import MAX_BINARY_SIZE

        binary = tmp_path / "t.exe"
        binary.write_bytes(make_pe(b"\x55\x8b\xec\x5d\xc3"))
        cfg = SimpleNamespace(target_binary=binary)
        got = ci.target_bytes_by_va(cfg, {0x401000: 5, 0x401001: MAX_BINARY_SIZE + 1})
        assert got == {0x401000: b"\x55\x8b\xec\x5d\xc3"}


class TestImportMechanics:
    def _cfg(
        self, tmp_path: Path, target: str, binary: Path, module: str | None = None
    ) -> SimpleNamespace:
        rev = tmp_path / f"src_{target}"
        rev.mkdir(parents=True, exist_ok=True)
        return SimpleNamespace(
            root=tmp_path,
            target_name=target,
            reversed_dir=rev,
            metadata_dir=tmp_path,
            target_binary=binary,
            source_ext=".c",
            module=module if module is not None else target,
            posix_style=False,
        )

    def test_annotations_by_va_uses_the_marker_not_the_target_name(self, tmp_path: Path) -> None:
        """Filter anchors by the target's module.

        The fixture anchor uses ``FIXT``; filtering by ``fixture.dll`` would
        leave no source bindings.
        """
        cfg = self._cfg(tmp_path, "fixture.dll", tmp_path / "a.exe", module="FIXT")
        write_source(
            cfg.reversed_dir / "f1.c",
            "/* ADDRESS: FIXT 0x00401040 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"FIXT.0x00401040": {"kind": "FUNCTION", "size": 11}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["FIXT.0x00401040"]\nstatus = "EXACT"\nsize = 11\n',
        )
        assert ci.annotations_by_va(cfg) == {0x401040: ("EXACT", "f1.c")}

    def test_walk_caches_are_thread_safe_and_hand_out_copies(self, tmp_path: Path) -> None:
        """Concurrent cold walks must not corrupt the bounded walk caches.

        Regression: ``_cache_put`` did an unlocked check-then-evict
        (``pop(next(iter(cache)))``) shared by ops/verify threads, which
        raced peers into ``KeyError`` and could exceed the bound; the
        cold path also returned the live cached dict/set, so a caller
        mutation poisoned every later lookup.
        """
        cfg = self._cfg(tmp_path, "fixture.dll", tmp_path / "a.exe", module="FIXT")
        write_source(
            cfg.reversed_dir / "f1.c",
            "/* ADDRESS: FIXT 0x00401040 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"FIXT.0x00401040": {"kind": "FUNCTION", "size": 11}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["FIXT.0x00401040"]\nstatus = "EXACT"\nsize = 11\n',
        )
        expected = {0x401040: ("EXACT", "f1.c")}
        errors: list[BaseException] = []
        barrier = threading.Barrier(8)

        def _hammer() -> None:
            try:
                barrier.wait(timeout=10)
                for _ in range(25):
                    got = ci.annotations_by_va(cfg)
                    assert got == expected
                    got[0xDEAD] = ("EXACT", "poison.c")  # must not reach the cache
                    libs = ci.library_vas(cfg)
                    libs.add(0xDEAD)
            except BaseException as exc:
                errors.append(exc)  # surfaced by the assert below

        threads = [threading.Thread(target=_hammer) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert not any(thread.is_alive() for thread in threads)
        assert errors == []
        assert ci.annotations_by_va(cfg) == expected
        assert 0xDEAD not in ci.library_vas(cfg)
        assert len(ci_matching._ANNOTATION_CACHE) <= ci_matching._ANNOTATION_CACHE_MAX
        assert len(ci_matching._LIBRARY_VA_CACHE) <= ci_matching._ANNOTATION_CACHE_MAX

    def test_walk_cache_rewalks_after_store_edit_and_cfg_mutation(self, tmp_path: Path) -> None:
        """A store edit or ``external_libs`` mutation must not serve the old walk.

        Regression: ``_cfg_walk_key`` held only ``id(cfg)`` plus three fields,
        so a status write landing mid-process (or a retargeted
        ``external_libs``) kept serving the pre-edit annotations/library set
        for the process life in long-lived ops hosts.
        """
        cfg = self._cfg(tmp_path, "fixture.dll", tmp_path / "a.exe", module="FIXT")
        write_source(
            cfg.reversed_dir / "f1.c",
            "/* ADDRESS: FIXT 0x00401040 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"FIXT.0x00401040": {"kind": "FUNCTION", "size": 11}},
        )
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["FIXT.0x00401040"]\nstatus = "EXACT"\nsize = 11\n',
        )
        assert ci.annotations_by_va(cfg) == {0x401040: ("EXACT", "f1.c")}
        write_store_fixture(
            tmp_path / "rebrew-functions.toml",
            'format = 3\n["FIXT.0x00401040"]\nstatus = "STUB"\nsize = 11\n',
        )
        assert ci.annotations_by_va(cfg) == {0x401040: ("STUB", "f1.c")}
        # Sibling generations of one config must not accumulate: the publish
        # drops the superseded key before storing the fresh one.
        assert len([k for k in ci_matching._ANNOTATION_CACHE if k[0] == id(cfg)]) == 1
        key_before = ci_matching._cfg_walk_key(cfg)
        cfg.external_libs = ["D3DX8"]
        assert ci_matching._cfg_walk_key(cfg) != key_before

    def test_source_symbol_comes_from_the_definition(self) -> None:
        """A leading prototype or ``extern`` must not name the import.

        The first-line heuristic picked a symbol the object never defines:
        verify failed with ``EXTRACT_ERROR: Symbol '_LogMessageInternal' not
        found in .obj`` and the import had no usable status.
        """
        text = SourceFixture(
            "\nvoid __cdecl LogMessageInternal(char*, unsigned int, char*, int);\nextern int g_counter;\n/* ADDRESS: SRC 0x401000 */\nint __cdecl f1(int value)\n{\n    return value + g_counter;\n}\n",
            {"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        assert ci.symbol_for_va(text, "SRC", 0x401000, "stem") == ("f1", "_f1")

    def test_source_name_falls_back_to_the_stem(self) -> None:
        """No definition under the marker: the fallback names the import."""
        text = SourceFixture("// no code here\n", {"SRC.0x401000": {"kind": "FUNCTION"}})
        assert ci.symbol_for_va(text, "SRC", 0x401000, "f2") == ("f2", "_f2")

    def test_import_mirrors_the_source_path_and_records_flags(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """The copy keeps the source's relative path, and its flags.

        Flattening to the bare name made two imports from one multi-function
        source collide (TARGET_CONFLICT) and broke relative ``#include``s;
        the recorded flags carry the source directory those includes need.
        """
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        sub = cfg_src.reversed_dir / "Units" / "vfs"
        sub.mkdir(parents=True)
        write_source(
            sub / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "cflags": "/O1 /Gd"}},
        )

        from rebrew.compiler.compile import CompareResult

        monkeypatch.setattr(
            "rebrew.verify.cli.verify_entry",
            lambda entry, cfg, cache=None, **kw: CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"x",
                reloc_offsets=[],
                message="EXACT MATCH",
            ),
        )
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda fixes, cfg: None)

        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "Units/vfs/f1.c", 11)
        assert res["action"] == "imported"
        assert res["filepath"] == "Units/vfs/f1.c"
        assert (cfg_dst.reversed_dir / "Units" / "vfs" / "f1.c").exists()

        from rebrew.metadata.functions import load_metadata

        assert load_metadata(cfg_dst.metadata_dir)[("DST", B_F1)]["cflags"] == f"/O1 /Gd /I{sub}"

    def test_import_writes_file_and_verifies(self, tmp_path: Path, monkeypatch) -> None:
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        write_source(
            cfg_src.reversed_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        write_source(
            cfg_dst.reversed_dir / "f1.c",
            "/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 0; }\n",
            encoding="utf-8",
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION", "size": 0}},
        )

        from rebrew.compiler.compile import CompareResult
        from rebrew.metadata.functions import get_entry

        seen: dict[str, Any] = {}

        def fake_verify(entry, cfg, cache=None, **kw):
            seen["entry"] = entry
            seen["row"] = get_entry(tmp_path, B_F1, "DST")
            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"x",
                reloc_offsets=[],
                message="EXACT MATCH",
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify)
        applied: list[Any] = []
        monkeypatch.setattr(
            "rebrew.verify.cli.apply_status_updates",
            lambda fixes, cfg: applied.append((fixes, cfg)),
        )

        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="f1.c")
        assert res["action"] == "imported"
        assert res["status"] == "EXACT"
        text = (cfg_dst.reversed_dir / "f1.c").read_text(encoding="utf-8")
        assert text.splitlines()[-1] == "int f1(void){ return 1; }"
        assert "FUNCTION:" not in text
        assert "SIZE:" not in text
        assert seen["entry"].va == B_F1
        assert seen["entry"].size == 11
        assert seen["row"]["kind"] == "FUNCTION"
        assert seen["row"]["name"] == "f1"
        assert seen["row"]["symbol"] == "_f1"
        assert seen["row"]["size"] == 11
        assert seen["row"]["file"] == "src_DST/f1.c"
        assert applied and applied[0][0][0][1] == "EXACT"

    def test_import_verifies_with_the_symbol_map(self, tmp_path: Path, monkeypatch) -> None:
        """Import verification gets the destination's symbol map like `rebrew
        test`/`verify`; without it smart_reloc_compare cannot mask typed
        relocations and any body touching a global or call reads
        NEAR_MATCHING (guild-rebrew: 518 GOLD twins of GOLDTL bodies)."""
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        write_source(
            cfg_src.reversed_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        from rebrew.compiler.compile import CompareResult

        seen: dict[str, Any] = {}

        def fake_verify(entry, cfg, cache=None, **kw):
            seen.update(kw)
            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"x",
                reloc_offsets=[],
                message="EXACT MATCH",
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda fixes, cfg: None)
        symbols = {"_g": 0x500000}
        ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, name_to_va=symbols)
        assert seen["name_to_va"] is symbols

    def test_legacy_encoded_source_is_read_and_preserved(self, tmp_path: Path, monkeypatch) -> None:
        """A cp1252 source (0xE9 in a comment) imports without crashing and
        keeps its detected encoding, not UTF-8."""
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        body = b"/* ADDRESS: SRC 0x401000 */\n// caf\xe9\nint f1(void){ return 1; }\n"
        (cfg_src.reversed_dir / "f1.c").write_bytes(body)

        from rebrew.compiler.compile import CompareResult

        monkeypatch.setattr(
            "rebrew.verify.cli.verify_entry",
            lambda entry, cfg, cache=None, **kw: CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"x",
                reloc_offsets=[],
                message="EXACT MATCH",
            ),
        )
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda fixes, cfg: None)

        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="f1.c")
        assert res["status"] == "EXACT"
        assert b"caf\xe9" in (cfg_dst.reversed_dir / "f1.c").read_bytes()

    def test_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch) -> None:
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        write_source(
            cfg_src.reversed_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        before = (
            (cfg_dst.reversed_dir / "f1.c").read_text(encoding="utf-8")
            if (cfg_dst.reversed_dir / "f1.c").exists()
            else ""
        )

        monkeypatch.setattr(
            "rebrew.verify.cli.verify_entry",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("verify must not run")),
        )
        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dry_run=True)
        assert res["action"] == "would-import"
        after = (
            (cfg_dst.reversed_dir / "f1.c").read_text(encoding="utf-8")
            if (cfg_dst.reversed_dir / "f1.c").exists()
            else ""
        )
        assert after == before

    def test_missing_source_file_reports_error(self, tmp_path: Path) -> None:
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "nope.c", 11)
        assert res["status"] == "READ_ERROR"

    def test_conflicting_destination_file_refused(self, tmp_path: Path) -> None:
        """Importing to a filename annotating a DIFFERENT VA refuses;
        overwriting would delete another function's source."""
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        write_source(
            cfg_src.reversed_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        # The destination has an UNRELATED f1.c for a different VA.
        write_source(
            cfg_dst.reversed_dir / "f1.c",
            "/* ADDRESS: DST 0x999000 */\nint other(void){ return 9; }\n",
            encoding="utf-8",
            metadata_fields={"DST.0x999000": {"kind": "FUNCTION"}},
        )

        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11)
        assert res["status"] == "TARGET_CONFLICT"
        # The destination file is untouched.
        text = (cfg_dst.reversed_dir / "f1.c").read_text(encoding="utf-8")
        assert (
            SourceFixture("/* ADDRESS: DST 0x999000 */", {"DST.0x999000": {"kind": "FUNCTION"}})
            in text
        )
        assert "other" in text

    def test_destination_own_file_overwritten(self, tmp_path: Path, monkeypatch) -> None:
        """The destination's OWN annotation file (same VA) is overwritten: the
        normal import target."""
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        write_source(
            cfg_src.reversed_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        write_source(
            cfg_dst.reversed_dir / "f1.c",
            "/* ADDRESS: DST 0x401040 */\nint f1(void){ return 0; }\n",
            encoding="utf-8",
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION"}},
        )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _exact_verify_entry)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)

        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="f1.c")
        assert res["action"] == "imported"
        text = (cfg_dst.reversed_dir / "f1.c").read_text(encoding="utf-8")
        assert text.splitlines()[-1] == "int f1(void){ return 1; }"
        assert "FUNCTION:" not in text
        assert "return 0" not in text
        from rebrew.metadata.functions import get_entry

        row = get_entry(tmp_path, B_F1, "DST")
        assert row["kind"] == "FUNCTION"
        assert row["size"] == 11
        assert row["file"] == "src_DST/f1.c"
        (backup,) = (tmp_path / ".rebrew" / "source-backups").iterdir()
        assert "return 0" in backup.read_text(encoding="utf-8")
        assert backup.name in res["message"]

    def test_a_copy_that_fails_verification_keeps_the_destination_source(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        write_source(
            cfg_src.reversed_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        hand = "/* ADDRESS: DST 0x401040 */\nint f1(void){ /* hand work */ return 1; }\n"
        write_source(
            cfg_dst.reversed_dir / "f1.c",
            hand,
            encoding="utf-8",
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION", "status": "PROVEN"}},
        )
        metadata = tmp_path / "rebrew-functions.toml"
        before = metadata.read_bytes()
        source_before = (cfg_dst.reversed_dir / "f1.c").read_bytes()
        applied: list[Any] = []
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _near_verify_entry)
        monkeypatch.setattr(
            "rebrew.verify.cli.apply_status_updates", lambda fixes, cfg: applied.append(fixes)
        )

        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="f1.c")

        assert res["action"] == "skipped-unverified"
        assert "kept" in res["message"]
        assert (cfg_dst.reversed_dir / "f1.c").read_bytes() == source_before
        assert metadata.read_bytes() == before
        assert applied == []
        # Nothing was replaced, so no pre-image is kept either.
        assert not (tmp_path / ".rebrew" / "source-backups").exists()

    @pytest.mark.parametrize("existing_destination", [True, False])
    def test_copy_restores_destination_if_verification_raises(
        self, tmp_path: Path, monkeypatch, existing_destination: bool
    ) -> None:
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        source = cfg_src.reversed_dir / "f1.c"
        destination = cfg_dst.reversed_dir / "f1.c"
        write_source(
            source,
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        original = b"/* ADDRESS: DST 0x401040 */\r\nint f1(void){ return 0; }\r\n"
        if existing_destination:
            write_source(
                destination,
                original.decode(),
                encoding="utf-8",
                metadata_fields={"DST.0x401040": {"kind": "FUNCTION"}},
            )
            destination.chmod(0o640)
        metadata = tmp_path / "rebrew-functions.toml"
        before = metadata.read_bytes()

        def fail_verify(*args, **kwargs):
            assert b"return 1" in destination.read_bytes()
            raise OSError("verification interrupted")

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fail_verify)
        with pytest.raises(OSError, match="verification interrupted"):
            ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="f1.c")

        assert metadata.read_bytes() == before
        if existing_destination:
            assert destination.read_bytes() == original
            assert destination.stat().st_mode & 0o777 == 0o640
        else:
            assert not destination.exists()

    def test_unmatched_copy_still_applies_status(self, tmp_path: Path, monkeypatch) -> None:
        """A copy that fails verify stays imported-unverified and still applies STATUS.

        Identity is recorded before verify. The written body is pure C.
        """
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        write_source(
            cfg_src.reversed_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        from rebrew.compiler.compile import CompareResult
        from rebrew.metadata.functions import get_entry

        applied: list[Any] = []

        def fake_verify(entry, cfg, cache=None, **kw):
            assert get_entry(tmp_path, B_F1, "DST")["kind"] == "FUNCTION"
            return CompareResult(
                matched=False,
                status="NEAR_MATCHING",
                match_percent=40.0,
                delta=4,
                obj_bytes=b"x",
                reloc_offsets=[],
                message="NEAR",
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify)
        monkeypatch.setattr(
            "rebrew.verify.cli.apply_status_updates",
            lambda fixes, cfg: applied.append(fixes),
        )
        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11)
        assert res["action"] == "imported-unverified"
        assert res["status"] == "NEAR_MATCHING"
        assert applied and applied[0][0][1] == "NEAR_MATCHING"
        text = (cfg_dst.reversed_dir / "f1.c").read_text(encoding="utf-8")
        assert text.splitlines()[-1] == "int f1(void){ return 1; }"
        assert "SIZE:" not in text

    def test_markerless_single_function_is_copied_whole(self, tmp_path: Path, monkeypatch) -> None:
        """One function row and no marker: the file is copied as pure C."""
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        body = "int f1(void){ return 1; }\n"
        src_path = cfg_src.reversed_dir / "f1.c"
        write_source(src_path, body, encoding="utf-8")
        from rebrew.metadata.functions import get_entry, identity_file, record_function_identity

        record_function_identity(
            tmp_path,
            module="SRC",
            va=A_F1,
            file=identity_file(src_path, tmp_path),
            kind="FUNCTION",
            name="f1",
            symbol="_f1",
            size=11,
        )
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _exact_verify_entry)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 13)
        assert res["action"] == "imported"
        assert (cfg_dst.reversed_dir / "f1.c").read_text(encoding="utf-8").endswith(body)
        row = get_entry(tmp_path, B_F1, "DST")
        assert row["kind"] == "FUNCTION"
        assert row["name"] == "f1"
        assert row["symbol"] == "_f1"
        assert row["size"] == 13

    def test_markerless_file_without_a_row_is_an_error(self, tmp_path: Path) -> None:
        cfg_src = self._cfg(tmp_path, "SRC", tmp_path / "a.exe")
        cfg_dst = self._cfg(tmp_path, "DST", tmp_path / "b.exe")
        (cfg_src.reversed_dir / "f1.c").write_text("int f1(void){ return 1; }\n", encoding="utf-8")
        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11)
        assert res["action"] == "error"
        assert res["status"] == "NO_DEFINITION"
        assert res["message"] == "source f1.c has no definition for 0x401000"
        assert not (cfg_dst.reversed_dir / "f1.c").exists()


class TestSizelessMatching:
    """Sizeless registry entries match via the disassembly-derived extent.

    Sizeless registries (discovery-only catalogs) still import:
    ret-terminated functions size from the disassembler with a warning;
    unsizeable ones show "sizeless, use --va" instead of vanishing.
    """

    def _cfg(self, tmp_path: Path, target: str, binary: Path) -> SimpleNamespace:
        rev = tmp_path / f"src_{target}"
        rev.mkdir(parents=True, exist_ok=True)
        return SimpleNamespace(
            root=tmp_path,
            target_name=target,
            module=target,
            reversed_dir=rev,
            metadata_dir=tmp_path,
            target_binary=binary,
        )

    def test_disasm_sizes_ret_only(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "x.exe").write_bytes(_pe_a())
        cfg = self._cfg(tmp_path, "DST", tmp_path / "x.exe")
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda _p, _va, with_kind=False: (11, "ret") if with_kind else 11,
        )
        sizes, refused = ci.disasm_sizes(cfg, [A_F1, A_F2])
        assert sizes == {A_F1: 11, A_F2: 11}
        assert refused == []

    @pytest.mark.parametrize("kind", ["jmp", "padding", "ud2"])
    def test_disasm_sizes_refuses_nonreturn_and_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str
    ) -> None:
        (tmp_path / "x.exe").write_bytes(_pe_a())
        cfg = self._cfg(tmp_path, "DST", tmp_path / "x.exe")

        def fake_extent(_p: Path, va: int, with_kind: bool = False):  # type: ignore[no-untyped-def]
            if va == A_F1:
                return (8, kind) if with_kind else 8
            return None

        monkeypatch.setattr("rebrew.formats.binary_loader.function_extent_from_disasm", fake_extent)
        sizes, refused = ci.disasm_sizes(cfg, [A_F1, A_F2])
        assert sizes == {}
        assert refused == [A_F1, A_F2]

    def test_unmatched_dest_bytes_sizeless_matches(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pa = tmp_path / "a.exe"
        pa.write_bytes(_pe_a())
        cfg = self._cfg(tmp_path, "DST", pa)
        _patch_matching(monkeypatch, "annotations_by_va", lambda _c: {A_F1: ("STUB", "f1.c")})
        _patch_matching(monkeypatch, "registry", lambda _c: {A_F1: {"canonical_size": 0}})
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda _p, _va, with_kind=False: (len(F1), "ret") if with_kind else len(F1),
        )
        out = ci.unmatched_dest_bytes(cfg)
        assert out[A_F1] == F1

    def test_unmatched_dest_bytes_only_va_sizeless(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pa = tmp_path / "a.exe"
        pa.write_bytes(_pe_a())
        cfg = self._cfg(tmp_path, "DST", pa)
        _patch_matching(monkeypatch, "annotations_by_va", lambda _c: {A_F1: ("STUB", "f1.c")})
        _patch_matching(monkeypatch, "registry", lambda _c: {A_F1: {"canonical_size": 0}})
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda _p, _va, with_kind=False: (len(F1), "ret") if with_kind else len(F1),
        )
        out = ci.unmatched_dest_bytes(cfg, only_va=A_F1)
        assert out[A_F1] == F1

    def test_matched_donor_uses_managed_body_extent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import update_field

        pa = tmp_path / "a.exe"
        pa.write_bytes(_pe_a())
        cfg = self._cfg(tmp_path, "SRC", pa)
        _patch_matching(monkeypatch, "annotations_by_va", lambda _c: {A_F1: ("EXACT", "f1.c")})
        _patch_matching(monkeypatch, "registry", lambda _c: {A_F1: {"canonical_size": len(F1) + 4}})
        update_field(cfg.metadata_dir, A_F1, "size", len(F1), module="SRC")
        assert ci.matched_source_bytes(cfg)[A_F1] == F1

    def test_donor_extent_is_target_scoped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import update_field

        pa = tmp_path / "a.exe"
        pa.write_bytes(_pe_a())
        cfg = self._cfg(tmp_path, "SRC", pa)
        _patch_matching(monkeypatch, "annotations_by_va", lambda _c: {A_F1: ("EXACT", "f1.c")})
        _patch_matching(monkeypatch, "registry", lambda _c: {A_F1: {"canonical_size": len(F1)}})
        update_field(cfg.metadata_dir, A_F1, "size", 1, module="DST")
        assert ci.matched_source_bytes(cfg)[A_F1] == F1

    def test_matched_source_bytes_sizeless_matches(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pa = tmp_path / "a.exe"
        pa.write_bytes(_pe_a())
        cfg = self._cfg(tmp_path, "SRC", pa)
        _patch_matching(monkeypatch, "annotations_by_va", lambda _c: {A_F1: ("EXACT", "f1.c")})
        _patch_matching(monkeypatch, "registry", lambda _c: {A_F1: {"canonical_size": 0}})
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.function_extent_from_disasm",
            lambda _p, _va, with_kind=False: (len(F1), "ret") if with_kind else len(F1),
        )
        out = ci.matched_source_bytes(cfg)
        assert out[A_F1] == F1

    def test_selected_addresses_scope_sizing_and_reads(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = tmp_path / "a.exe"
        binary.write_bytes(_pe_a())
        cfg = self._cfg(tmp_path, "SRC", binary)
        statuses = {A_F1: ("EXACT", "f1.c"), A_F2: ("RELOC", "f2.c")}
        _patch_matching(monkeypatch, "annotations_by_va", lambda _cfg: statuses)
        _patch_matching(
            monkeypatch, "registry", lambda _cfg: {va: {"canonical_size": 0} for va in statuses}
        )
        sized: list[int] = []
        reads: list[int] = []

        def extent(_binary: Path, va: int, *, with_kind: bool) -> tuple[int, str]:
            assert with_kind
            sized.append(va)
            return len(F1), "ret"

        def extract(_info: object, va: int, size: int, *, trim_padding: bool) -> bytes:
            assert not trim_padding
            reads.append(va)
            return F1[:size]

        monkeypatch.setattr("rebrew.formats.binary_loader.function_extent_from_disasm", extent)
        monkeypatch.setattr("rebrew.formats.binary_loader.extract_bytes_at_va", extract)
        assert ci.matched_source_bytes(cfg, only_va=A_F1) == {A_F1: F1}
        assert sized == reads == [A_F1]

        statuses.update({A_F1: ("STUB", "f1.c"), A_F2: ("STUB", "f2.c")})
        sized.clear()
        assert ci.matched_source_bytes(cfg, only_va=A_F1) == {}
        assert ci.sizeless_dest_vas(cfg, only_va=A_F2) == ({A_F2: len(F1)}, [])
        assert sized == [A_F2]
        assert reads == [A_F1]


class TestCLI:
    def _project(self, tmp_path: Path) -> Path:
        (tmp_path / "rebrew-project.toml").write_text(
            "[project]\nname = 'probe'\ndefault_target = 'DST'\n"
            "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
            "[targets.SRC]\nbinary = 'a.exe'\n"
            "[targets.DST]\nbinary = 'b.exe'\n",
            encoding="utf-8",
        )
        (tmp_path / "a.exe").write_bytes(_pe_a())
        (tmp_path / "b.exe").write_bytes(_pe_b())
        return tmp_path

    @pytest.mark.parametrize(
        "flag", ["--shared", "--promote", "--same-va-preview", "--pair-evidence"]
    )
    def test_bindiff_review_refuses_conflicting_modes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, flag: str
    ) -> None:
        from typer.testing import CliRunner

        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(
            import_related_app, ["--from", "SRC", "--bindiff-review", flag, "--json"]
        )
        assert result.exit_code == 2
        assert "separate read-only report" in result.output

    def test_bindiff_reviews_ambiguous_donors_without_writing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        pytest.importorskip("angr")
        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        call = bytes.fromhex("e8 0b 00 00 00 c3")
        leaf = bytes.fromhex("31 c0 c3")
        binary = make_pe(call.ljust(16, b"\xcc") * 2 + leaf)
        (tmp_path / "a.exe").write_bytes(binary)
        (tmp_path / "b.exe").write_bytes(binary)
        _patch_matching(
            monkeypatch, "matched_source_bytes", lambda cfg, only_va: {A_F1: call, A_F2: call}
        )
        _patch_matching(monkeypatch, "unmatched_dest_bytes", lambda cfg, va: {A_F2: call})
        before = {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
        result = CliRunner().invoke(
            import_related_app,
            [
                "--from",
                "SRC",
                "--bindiff-review",
                "--va",
                hex(A_F2),
                "--source-va",
                hex(A_F2),
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        row = cli_payload(result)["items"][0]
        assert row["structural"] == "ambiguous"
        assert row["bindiff_src_va"] == f"0x{A_F2:08x}"
        candidate, alternative = row["candidates"]
        assert candidate["bindiff_match"] and not alternative["bindiff_match"]
        assert candidate["matched_callers"] == [
            {"src_va": f"0x{A_F1:08x}", "dst_va": f"0x{A_F1:08x}"}
        ]
        assert candidate["matched_callees"] == [
            {"src_va": f"0x{A_F3:08x}", "dst_va": f"0x{A_F3:08x}"}
        ]
        assert before == {path: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}

    def test_bindiff_reports_missing_optional_dependency(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys

        from typer.testing import CliRunner

        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        _patch_matching(monkeypatch, "matched_source_bytes", lambda cfg, only_va: {A_F1: F1})
        _patch_matching(monkeypatch, "unmatched_dest_bytes", lambda cfg, va: {B_F1: F1})
        monkeypatch.setitem(sys.modules, "angr", None)
        result = CliRunner().invoke(
            import_related_app, ["--from", "SRC", "--bindiff-review", "--json"]
        )
        assert result.exit_code == 2
        assert "[prove]" in cli_payload(result)["error"]

    def test_conditional_donor_reports_row_and_continues(self, tmp_path: Path, monkeypatch) -> None:
        import json as json_mod

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        _patch_matching(
            monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: F1, A_F2: F2}
        )
        _patch_matching(
            monkeypatch,
            "unmatched_dest_bytes",
            lambda cfg, only_va=None: {B_F1: F1, B_F2: F2},
        )
        monkeypatch.setattr(
            "rebrew.cross_import.cross_match",
            lambda d, s, **k: {B_F1: (A_F1, 100.0), B_F2: (A_F2, 100.0)},
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {})
        _patch_matching(
            monkeypatch,
            "annotations_by_va",
            lambda cfg: {
                B_F1: ("STUB", "f1.c"),
                B_F2: ("STUB", "f2.c"),
                A_F1: ("EXACT", "f1.c"),
                A_F2: ("EXACT", "f2.c"),
            },
        )

        def fake_import(dst_cfg, src_cfg, dst_va, src_va, *args, **kwargs):
            if src_va == A_F1:
                raise ValueError(
                    "cannot extract a conditional definition from a multi-function file"
                )
            return {
                "dst_va": "0x401040",
                "src_va": "0x401050",
                "score": 100.0,
                "action": "imported",
                "status": "EXACT",
                "filepath": "f2.c",
                "message": "",
            }

        monkeypatch.setattr("rebrew.cross_import.import_function", fake_import)
        result = CliRunner().invoke(
            umbrella,
            ["source", "import-related", "--from", "SRC", "--json", "--dry-run"],
        )
        assert result.exit_code == 0, result.output
        rows = json_mod.loads(result.output)["results"]
        errors = [row for row in rows if row["action"] == "error"]
        imported = [row for row in rows if row["action"] == "imported"]
        assert len(errors) == 1
        assert "conditional definition" in errors[0]["message"]
        assert len(imported) == 1

    def test_same_target_guard(self, tmp_path: Path, monkeypatch) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        runner = CliRunner()
        result = runner.invoke(umbrella, ["source", "import-related", "--from", "DST"])
        assert result.exit_code != 0
        assert "--from must name a different target" in result.output

    def test_json_flow_with_mocked_import(self, tmp_path: Path, monkeypatch) -> None:
        import json as json_mod

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        _patch_matching(
            monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: F1, A_F2: F2}
        )
        _patch_matching(
            monkeypatch,
            "unmatched_dest_bytes",
            lambda cfg, only_va=None: {B_F1: F1, B_F2: F2},
        )
        monkeypatch.setattr(
            "rebrew.cross_import.cross_match", lambda d, s, **k: {B_F1: (A_F1, 100.0)}
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {})
        _patch_matching(
            monkeypatch,
            "annotations_by_va",
            lambda cfg: {B_F1: ("STUB", "f1.c"), A_F1: ("EXACT", "f1.c")},
        )
        monkeypatch.setattr(
            "rebrew.cross_import.import_function",
            lambda *a, **k: {
                "dst_va": "0x401040",
                "src_va": "0x401000",
                "score": 100.0,
                "action": "imported",
                "status": "EXACT",
                "filepath": "f1.c",
                "message": "",
            },
        )

        runner = CliRunner()
        result = runner.invoke(
            umbrella,
            ["source", "import-related", "--from", "SRC", "--json", "--dry-run"],
        )
        assert result.exit_code == 0, result.output
        payload = json_mod.loads(result.output)
        assert payload["from"] == "SRC"
        assert payload["results"][0]["action"] == "imported"

    def test_limit_zero_imports_nothing(self, tmp_path: Path, monkeypatch) -> None:
        """--limit 0 imports nothing (the old guard ran after the first append)."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        _patch_matching(
            monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: F1, A_F2: F2}
        )
        _patch_matching(
            monkeypatch,
            "unmatched_dest_bytes",
            lambda cfg, only_va=None: {B_F1: F1, B_F2: F2},
        )
        monkeypatch.setattr(
            "rebrew.cross_import.cross_match",
            lambda d, s, **k: {B_F1: (A_F1, 100.0), B_F2: (A_F2, 100.0)},
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {})
        _patch_matching(
            monkeypatch,
            "annotations_by_va",
            lambda cfg: {B_F1: ("STUB", "f1.c"), A_F1: ("EXACT", "f1.c")},
        )
        calls: list[Any] = []

        def _fake_import(*a: Any, **k: Any) -> dict[str, Any]:
            calls.append(a)
            return {
                "dst_va": "0x401040",
                "src_va": "0x401000",
                "score": 100.0,
                "action": "imported",
                "status": "EXACT",
                "filepath": "f1.c",
                "message": "",
            }

        monkeypatch.setattr("rebrew.cross_import.import_function", _fake_import)
        runner = CliRunner()
        result = runner.invoke(
            umbrella, ["source", "import-related", "--from", "SRC", "--json", "--limit", "0"]
        )
        assert result.exit_code == 0, result.output
        assert calls == []

    def test_promotions_count_against_the_limit(self, tmp_path: Path, monkeypatch) -> None:
        """--promote --limit 1 moves one source file, not every matched one."""
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        _patch_matching(
            monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: F1, A_F2: F2}
        )
        _patch_matching(
            monkeypatch,
            "unmatched_dest_bytes",
            lambda cfg, only_va=None: {B_F1: F1, B_F2: F2},
        )
        monkeypatch.setattr(
            "rebrew.cross_import.cross_match",
            lambda d, s, **k: {B_F1: (A_F1, 100.0), B_F2: (A_F2, 100.0)},
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {})
        _patch_matching(
            monkeypatch,
            "annotations_by_va",
            lambda cfg: {A_F1: ("EXACT", "f1.c"), A_F2: ("EXACT", "f2.c")},
        )
        promoted: list[str] = []

        def _fake_promote(cfg: Any, src_file: str, *, dry_run: bool) -> dict[str, Any]:
            promoted.append(src_file)
            return {"action": "promoted", "message": ""}

        monkeypatch.setattr("rebrew.cross_import.promote_to_shared", _fake_promote)
        result = CliRunner().invoke(
            umbrella,
            ["source", "import-related", "--from", "SRC", "--json", "--promote", "--limit", "1"],
        )
        assert result.exit_code == 0, result.output
        assert len(promoted) == 1

    def test_sizeless_refusal_row(self, tmp_path: Path, monkeypatch) -> None:
        """An unsizeable sizeless dest VA gets the 'sizeless, use --va' row,
        not silence."""
        import json as json_mod

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        _patch_matching(monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: F1})
        _patch_matching(
            monkeypatch,
            "unmatched_dest_bytes",
            lambda cfg, only_va=None: {B_F1: F1},
        )
        monkeypatch.setattr(
            "rebrew.cross_import.cross_match", lambda d, s, **k: {B_F1: (A_F1, 100.0)}
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {})
        _patch_matching(
            monkeypatch,
            "annotations_by_va",
            lambda cfg: {B_F1: ("STUB", "f1.c"), A_F1: ("EXACT", "f1.c")},
        )
        # B_F1 sized by disassembly, 0x499999 refused by it.
        _patch_matching(
            monkeypatch,
            "sizeless_dest_vas",
            lambda cfg, only_va=None: ({B_F1: len(F1)}, [0x499999]),
        )
        monkeypatch.setattr(
            "rebrew.cross_import.import_function",
            lambda *a, **k: {
                "dst_va": "0x00401040",
                "src_va": "0x00401000",
                "score": 100.0,
                "action": "would-import",
                "status": "",
                "filepath": "f1.c",
                "message": "",
            },
        )

        runner = CliRunner()
        result = runner.invoke(
            umbrella,
            ["source", "import-related", "--from", "SRC", "--json", "--dry-run"],
        )
        assert result.exit_code == 0, result.output
        payload = json_mod.loads(result.output)
        rows = {r["dst_va"]: r for r in payload["results"]}
        refused = rows["0x00499999"]
        assert refused["action"] == "skipped"
        assert "sizeless function" in refused["message"]
        assert "--va" in refused["message"]

    def test_disasm_sized_import_carries_warning(self) -> None:
        """The sizing warning fills an empty message, never a real one."""
        res = ci.merge_sizeless_warning({"message": ""}, 11)
        assert "disassembly-derived extent" in res["message"]
        assert "--va" in res["message"]
        res = ci.merge_sizeless_warning({"message": "real mismatch"}, 11)
        assert res["message"] == "real mismatch"
        res = ci.merge_sizeless_warning({"message": ""}, None)
        assert res["message"] == ""


class TestMingwEndToEnd:
    """Real compile+verify round-trip through the mingw-16.2.0 docker image."""

    @pytest.mark.skipif(
        not image_present(TOOLCHAINS["mingw-16.2.0"].image or ""),
        reason="mingw-16.2.0 image not built (rebrew toolchain build mingw-16.2.0)",
    )
    def test_import_compiles_and_verifies(self, docker_project: Path) -> None:
        from rebrew.config import ProjectConfig

        pa = docker_project / "a.exe"
        pb = docker_project / "b.exe"
        pa.write_bytes(_pe_a())
        pb.write_bytes(_pe_b())

        def _cfg(target: str, binary: Path) -> ProjectConfig:
            rev = docker_project / f"src_{target}"
            rev.mkdir(parents=True, exist_ok=True)
            fl = docker_project / f"{target}.txt"
            if target == "SRC":
                fl.write_text(
                    f"0x{A_F1:08x} {len(F1)} f1\n0x{A_F2:08x} {len(F2)} f2\n", encoding="utf-8"
                )
            else:
                fl.write_text(
                    f"0x{B_F1:08x} {len(F1)} f1\n0x{B_F2:08x} {len(F2)} f2\n", encoding="utf-8"
                )
            return ProjectConfig(
                root=docker_project,
                target_name=target,
                target_binary=binary,
                reversed_dir=rev,
                compiler_command="i686-w64-mingw32-gcc",
                compiler_profile="mingw-16.2.0",
                # mingw-16.2.0 needs explicit gcc flags (MSVC "/O2 /Gd" /
                # "/nologo /c /MT" defaults are invalid for gcc).
                base_cflags="",
                cflags="-O2",
                compiler_includes="",
                compiler_libs="",
            )

        cfg_src = _cfg("SRC", pa)
        cfg_dst = _cfg("DST", pb)
        # Source: a matched function (STATUS EXACT) with compilable source.
        from rebrew.metadata.functions import update_source_status

        update_source_status(cfg_src.metadata_dir, "EXACT", "SRC", A_F1)
        write_source(
            cfg_src.reversed_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        write_source(
            cfg_dst.reversed_dir / "f1.c",
            "/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 0; }\n",
            encoding="utf-8",
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION", "size": 0}},
        )

        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", len(F1), dst_file="f1.c")
        # Require a real verify outcome, not a tooling failure; any compare
        # verdict passes (mingw-16.2.0 matches structurally, docs/TOOLCHAIN.md).
        assert res["status"] not in (
            "COMPILE_ERROR",
            "EXTRACT_ERROR",
            "INTERNAL_ERROR",
            "READ_ERROR",
        ), f"{res['status']}: {res.get('message')} (error: {res.get('error')})"
        text = (cfg_dst.reversed_dir / "f1.c").read_text(encoding="utf-8")
        assert "FUNCTION:" not in text
        assert "SIZE:" not in text
        from rebrew.metadata.functions import get_entry

        row = get_entry(cfg_dst.metadata_dir, B_F1, "DST")
        assert row["kind"] == "FUNCTION"
        assert row["name"] == "f1"
        # A copy over the destination's own source is kept only when it verifies.
        if res["action"] == "imported":
            assert "int f1(void){ return 1; }" in text
            assert row["size"] == len(F1)
        else:
            assert res["action"] == "skipped-unverified", res
            assert "int f1(void){ return 0; }" in text


class TestSharedImport:
    """`--shared`: record a destination row for one file (ADR-010).

    ``_stack_marker`` does not insert a marker line.
    """

    def test_shared_import_records_destination_row(self, tmp_path: Path, monkeypatch) -> None:
        rev = tmp_path / "src_shared"
        rev.mkdir(parents=True)
        src_file = rev / "f1.c"
        write_source(
            src_file,
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
            metadata_dir=tmp_path,
        )
        cfg_src = SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=rev,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "a.exe",
            source_ext=".c",
            module="SRC",
            posix_style=False,
        )
        dst_rev = tmp_path / "src_DST"
        dst_rev.mkdir(parents=True)
        cfg_dst = _dst_cfg(tmp_path, dst_rev)

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _exact_verify_entry)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")

        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11)
        assert res["action"] == "imported-shared"
        text = src_file.read_text(encoding="utf-8")
        assert text.splitlines()[-1] == "int f1(void){ return 1; }"
        assert "FUNCTION:" not in text
        assert not (dst_rev / "f1.c").exists()  # no copy: one file serves both
        from rebrew.metadata.functions import get_entry

        row = get_entry(tmp_path, B_F1, "DST")
        assert row["kind"] == "FUNCTION"
        assert row["name"] == "f1"
        assert row["symbol"] == "_f1"
        assert row["size"] == 11
        assert row["file"] == "src_shared/f1.c"
        src_row = get_entry(tmp_path, A_F1, "SRC")
        assert src_row["kind"] == "FUNCTION"
        assert src_row["file"] == "src_shared/f1.c"


class TestPromoteToShared:
    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        rev = tmp_path / "src_SRC"
        rev.mkdir(parents=True, exist_ok=True)
        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True, exist_ok=True)
        return SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=shared,
            module="SRC",
        )

    def test_promote_moves_preserving_path(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path)
        sub = cfg.reversed_dir / "Units" / "vfs"
        sub.mkdir(parents=True)
        write_source(
            sub / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        res = ci.promote_to_shared(cfg, "Units/vfs/f1.c")
        assert res["action"] == "promoted"
        assert (cfg.shared_dir / "Units" / "vfs" / "f1.c").is_file()
        assert not (cfg.reversed_dir / "Units" / "vfs" / "f1.c").exists()

    def test_promote_retargets_the_row_file(self, tmp_path: Path) -> None:
        """A pure-C row's ``file`` follows the move. The marker does not."""
        cfg = self._cfg(tmp_path)
        cfg.metadata_dir = tmp_path
        src = cfg.reversed_dir / "f1.c"
        src.write_text("int f1(void){ return 1; }\n", encoding="utf-8")
        from rebrew.metadata.data import load_data_metadata, record_data_rows
        from rebrew.metadata.functions import get_entry, identity_file, record_function_identity

        record_function_identity(
            tmp_path,
            module="SRC",
            va=0x401000,
            file=identity_file(src, tmp_path),
            kind="FUNCTION",
            name="f1",
            symbol="_f1",
        )
        record_data_rows(
            tmp_path,
            [
                {
                    "module": "SRC",
                    "va": 0x402000,
                    "identity": {
                        "file": identity_file(src, tmp_path),
                        "kind": "DATA",
                        "name": "g_gap",
                    },
                }
            ],
        )
        res = ci.promote_to_shared(cfg, "f1.c")
        assert res["action"] == "promoted"
        moved = cfg.shared_dir / "f1.c"
        assert moved.is_file()
        assert "FUNCTION:" not in moved.read_text(encoding="utf-8")
        new_file = identity_file(moved, tmp_path)
        row = get_entry(tmp_path, 0x401000, "SRC")
        assert row["file"] == new_file
        assert row["kind"] == "FUNCTION"
        data = load_data_metadata(tmp_path)[("SRC", 0x402000)]
        assert data["file"] == new_file

    def test_promote_twice_converges_on_the_shared_source(self, tmp_path: Path) -> None:
        """A retry after the move leaves the file and its metadata where they landed."""
        cfg = self._cfg(tmp_path)
        cfg.metadata_dir = tmp_path
        src = cfg.reversed_dir / "f1.c"
        src.write_text("int f1(void){ return 1; }\n", encoding="utf-8")
        from tree_snapshot import digest as tree_digest

        from rebrew.metadata.functions import get_entry, identity_file, record_function_identity

        record_function_identity(
            tmp_path,
            module="SRC",
            va=0x401000,
            file=identity_file(src, tmp_path),
            kind="FUNCTION",
            name="f1",
            symbol="_f1",
        )
        first = ci.promote_to_shared(cfg, "f1.c")
        assert first["action"] == "promoted"
        moved = cfg.shared_dir / "f1.c"
        before = tree_digest(tmp_path)
        stored = get_entry(tmp_path, 0x401000, "SRC")["file"]
        source_relative = os.path.relpath(moved, cfg.reversed_dir)

        second = ci.promote_to_shared(cfg, source_relative)

        assert second["action"] == "already-shared"
        assert moved.read_text(encoding="utf-8") == "int f1(void){ return 1; }\n"
        assert get_entry(tmp_path, 0x401000, "SRC")["file"] == stored
        assert tree_digest(tmp_path) == before
        assert not (cfg.shared_dir / "src").exists()

    @pytest.mark.parametrize("shared_relative", [False, True])
    def test_promote_retry_repairs_identity_after_the_move(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shared_relative: bool
    ) -> None:
        """A crash after the move but before metadata publication is repairable."""
        cfg = self._cfg(tmp_path)
        cfg.metadata_dir = tmp_path
        src = cfg.reversed_dir / "f1.c"
        src.write_text("int f1(void){ return 1; }\n", encoding="utf-8")
        from tree_snapshot import digest as tree_digest

        from rebrew.metadata.functions import get_entry, identity_file, record_function_identity

        old_file = identity_file(src, tmp_path)
        record_function_identity(
            tmp_path,
            module="SRC",
            va=0x401000,
            file=old_file,
            kind="FUNCTION",
            name="f1",
            symbol="_f1",
        )
        retarget = ci.retarget_moved_identity

        def fail_publication(*_args: Any, **_kwargs: Any) -> None:
            raise OSError("metadata publication interrupted")

        monkeypatch.setattr(
            "rebrew.cross_import.importer.retarget_moved_identity", fail_publication
        )
        with pytest.raises(OSError, match="metadata publication interrupted"):
            ci.promote_to_shared(cfg, "f1.c")

        moved = cfg.shared_dir / "f1.c"
        assert moved.is_file()
        assert not src.exists()
        assert get_entry(tmp_path, 0x401000, "SRC")["file"] == old_file

        monkeypatch.setattr("rebrew.cross_import.importer.retarget_moved_identity", retarget)
        retry_path = os.path.relpath(moved, cfg.reversed_dir) if shared_relative else "f1.c"
        retried = ci.promote_to_shared(cfg, retry_path)

        assert retried["action"] == "already-shared"
        assert get_entry(tmp_path, 0x401000, "SRC")["file"] == identity_file(moved, tmp_path)
        converged = tree_digest(tmp_path)
        assert ci.promote_to_shared(cfg, retry_path)["action"] == "already-shared"
        assert tree_digest(tmp_path) == converged

    def test_promote_retry_finishes_an_interrupted_cross_filesystem_copy(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Equal source and destination bytes are a copy waiting for its unlink."""

        cfg = self._cfg(tmp_path)
        cfg.metadata_dir = tmp_path
        src = cfg.reversed_dir / "f1.c"
        src.write_text("int f1(void){ return 1; }\n", encoding="utf-8")
        from rebrew.metadata.functions import get_entry, identity_file, record_function_identity

        record_function_identity(
            tmp_path,
            module="SRC",
            va=0x401000,
            file=identity_file(src, tmp_path),
            kind="FUNCTION",
            name="f1",
            symbol="_f1",
        )
        move, retarget = shutil.move, ci.retarget_moved_identity

        def copy_without_unlink(source: Any, destination: Any) -> None:
            shutil.copyfile(source, destination)

        def fail_publication(*_args: Any, **_kwargs: Any) -> None:
            raise OSError("metadata publication interrupted")

        monkeypatch.setattr(shutil, "move", copy_without_unlink)
        monkeypatch.setattr(
            "rebrew.cross_import.importer.retarget_moved_identity", fail_publication
        )
        with pytest.raises(OSError, match="metadata publication interrupted"):
            ci.promote_to_shared(cfg, "f1.c")

        moved = cfg.shared_dir / "f1.c"
        assert src.is_file() and moved.is_file()
        monkeypatch.setattr(shutil, "move", move)
        monkeypatch.setattr("rebrew.cross_import.importer.retarget_moved_identity", retarget)

        retried = ci.promote_to_shared(cfg, "f1.c")

        assert retried["action"] == "promoted"
        assert not src.exists()
        assert get_entry(tmp_path, 0x401000, "SRC")["file"] == identity_file(moved, tmp_path)

    def test_promote_moves_across_filesystems(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """shared_dir on another mount: rename raises EXDEV, the move still lands."""
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "f1.c").write_text("x")

        def _exdev(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
            raise OSError(errno.EXDEV, "Invalid cross-device link")

        monkeypatch.setattr(os, "rename", _exdev)
        res = ci.promote_to_shared(cfg, "f1.c")
        assert res["action"] == "promoted"
        assert (cfg.shared_dir / "f1.c").read_text() == "x"
        assert not (cfg.reversed_dir / "f1.c").exists()

    def test_promote_dry_run_moves_nothing(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "f1.c").write_text("x")
        res = ci.promote_to_shared(cfg, "f1.c", dry_run=True)
        assert res["action"] == "would-promote"
        assert (cfg.reversed_dir / "f1.c").is_file()

    def test_promote_conflict_when_shared_exists(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path)
        (cfg.reversed_dir / "f1.c").write_text("x")
        (cfg.shared_dir / "f1.c").write_text("y")
        res = ci.promote_to_shared(cfg, "f1.c")
        assert res["action"] == "error"
        assert res["status"] == "TARGET_CONFLICT"

    def test_promote_no_shared_dir_errors(self, tmp_path: Path) -> None:
        cfg = self._cfg(tmp_path)
        cfg.shared_dir = None
        (cfg.reversed_dir / "f1.c").write_text("x")
        res = ci.promote_to_shared(cfg, "f1.c")
        assert res["action"] == "error"
        assert res["status"] == "NO_SHARED_DIR"

    def test_shared_import_auto_promotes(self, tmp_path: Path, monkeypatch) -> None:
        """A shared import accepts a source that starts in the per-target tree."""
        rev = tmp_path / "src_SRC"
        rev.mkdir(parents=True)
        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        write_source(
            rev / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
            metadata_dir=tmp_path,
        )
        cfg_src = SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=shared,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "a.exe",
            source_ext=".c",
            module="SRC",
            posix_style=False,
        )
        dst_rev = tmp_path / "src_DST"
        dst_rev.mkdir(parents=True)
        cfg_dst = _dst_cfg(tmp_path, dst_rev)

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _exact_verify_entry)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")

        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11)
        assert res["action"] == "imported-shared"

    def test_cli_shared_promotes_before_stacking(self, tmp_path: Path, monkeypatch) -> None:
        """The CLI moves a per-target source under src/shared before importing it."""
        from typer.testing import CliRunner

        (tmp_path / "rebrew-project.toml").write_text(
            "[project]\nname = 'probe'\ndefault_target = 'DST'\nshared_dir = 'src/shared'\n"
            "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
            "[targets.SRC]\nbinary = 'a.exe'\n"
            "[targets.DST]\nbinary = 'b.exe'\n",
            encoding="utf-8",
        )
        (tmp_path / "a.exe").write_bytes(b"MZ")
        (tmp_path / "b.exe").write_bytes(b"MZ")
        (tmp_path / "src" / "SRC").mkdir(parents=True)
        (tmp_path / "src" / "DST").mkdir(parents=True)
        (tmp_path / "src" / "shared").mkdir(parents=True)
        write_source(
            tmp_path / "src" / "SRC" / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        monkeypatch.chdir(tmp_path)
        _patch_matching(monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: F1})
        _patch_matching(
            monkeypatch,
            "unmatched_dest_bytes",
            lambda cfg, only_va=None: {B_F1: F1},
        )
        monkeypatch.setattr(
            "rebrew.cross_import.cross_match", lambda d, s, **k: {B_F1: (A_F1, 100.0)}
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {B_F1: {"canonical_size": 11}})
        _patch_matching(
            monkeypatch,
            "annotations_by_va",
            lambda cfg: (
                {B_F1: ("STUB", ""), A_F1: ("EXACT", "f1.c")}
                if cfg.target_name == "DST"
                else {A_F1: ("EXACT", "f1.c")}
            ),
        )
        monkeypatch.setattr(
            "rebrew.cross_import.import_shared_function",
            lambda *a, **k: {
                "dst_va": "0x401040",
                "src_va": "0x401000",
                "score": 100.0,
                "action": "imported-shared",
                "status": "EXACT",
                "filepath": "../shared/f1.c",
                "message": "",
            },
        )

        from rebrew.app.main import app as umbrella

        runner = CliRunner()
        result = runner.invoke(
            umbrella, ["source", "import-related", "--from", "SRC", "--shared", "--target", "DST"]
        )
        assert result.exit_code == 0, result.output
        assert (tmp_path / "src" / "shared" / "f1.c").is_file()
        assert not (tmp_path / "src" / "SRC" / "f1.c").exists()

        # State after a crash between move and metadata publication; the retry
        # repairs it though the shared file exists and the import is mocked OK.
        from rebrew.metadata.functions import get_entry, identity_file, record_function_identity

        moved = tmp_path / "src" / "shared" / "f1.c"
        record_function_identity(
            tmp_path,
            module="SRC",
            va=A_F1,
            file=identity_file(tmp_path / "src" / "SRC" / "f1.c", tmp_path),
            kind="FUNCTION",
            name="f1",
            symbol="_f1",
        )
        retried = runner.invoke(
            umbrella, ["source", "import-related", "--from", "SRC", "--shared", "--target", "DST"]
        )
        assert retried.exit_code == 0, retried.output
        assert get_entry(tmp_path, A_F1, "SRC")["file"] == identity_file(moved, tmp_path)


class TestSharedSupersede:
    def _cfgs(self, tmp_path: Path) -> tuple[SimpleNamespace, SimpleNamespace]:
        rev = tmp_path / "src_SRC"
        rev.mkdir(parents=True)
        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        dst_rev = tmp_path / "src_DST"
        dst_rev.mkdir(parents=True)
        cfg_src = SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=shared,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "a.exe",
            source_ext=".c",
            module="SRC",
            posix_style=False,
        )
        cfg_dst = _dst_cfg(tmp_path, dst_rev)
        return cfg_src, cfg_dst

    def _ok_verify(self, monkeypatch) -> None:

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _exact_verify_entry)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")

    def test_matched_shared_import_deletes_stub(self, tmp_path: Path, monkeypatch) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path)
        write_source(
            cfg_src.shared_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        write_source(
            cfg_dst.reversed_dir / "stub.c",
            "/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 0; }\n",
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION", "size": 0}},
        )
        self._ok_verify(monkeypatch)
        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="stub.c")
        assert res["action"] == "imported-shared"
        assert "superseded stub.c" in res["message"]
        assert not (cfg_dst.reversed_dir / "stub.c").exists()

    def test_unverified_shared_import_keeps_stub(self, tmp_path: Path, monkeypatch) -> None:

        cfg_src, cfg_dst = self._cfgs(tmp_path)
        write_source(
            cfg_src.shared_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        write_source(
            cfg_dst.reversed_dir / "stub.c",
            "/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 0; }\n",
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION", "size": 0}},
        )
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _near_verify_entry)
        applied: list[Any] = []
        monkeypatch.setattr(
            "rebrew.verify.cli.apply_status_updates",
            lambda *a, **k: applied.append(a),
        )
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")
        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="stub.c")
        # A failed new claim is not recorded. The stub stays the only owner.
        assert res["action"] == "skipped-unverified"
        assert res["message"].endswith(
            "(destination already annotates this VA; claim not recorded)"
        )
        assert applied == []
        assert (cfg_dst.reversed_dir / "stub.c").is_file()
        assert "FUNCTION: DST" not in (cfg_src.shared_dir / "f1.c").read_text()

    @pytest.mark.parametrize(
        "owner",
        [
            "other_target",
            "managed_target",
            "inline_target",
            "other_function",
            "data",
            "data_declaration",
            "unmarked_function",
            "unmarked_global",
        ],
    )
    def test_shared_import_preserves_other_stub_owners(
        self, tmp_path: Path, monkeypatch, owner: str
    ) -> None:
        from rebrew.metadata.data import load_data_metadata, record_data_rows
        from rebrew.metadata.functions import load_metadata, record_function_identity, update_field

        cfg_src, cfg_dst = self._cfgs(tmp_path)
        write_source(
            cfg_src.shared_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        stub = cfg_dst.reversed_dir / "stub.c"
        text = SourceFixture(
            "/* ADDRESS: DST 0x401040 */\n\n", {"DST.0x401040": {"kind": "FUNCTION", "size": 11}}
        )
        if owner in {"other_target", "managed_target", "inline_target"}:
            if owner != "managed_target":
                text += SourceFixture(
                    "/* ADDRESS: OTHER 0x501040 */\n", {"OTHER.0x501040": {"kind": "FUNCTION"}}
                )
            module, va, symbol = "OTHER", 0x501040, "_f1"
            if owner == "inline_target":
                module = ""
        elif owner == "other_function":
            module, va, symbol = "DST", B_F2, "_second"
        else:
            module, va, symbol = "", 0, ""
        text += "int f1(void){ return __LINE__; }\n"
        if owner in {"other_function", "unmarked_function"}:
            text += "int second(void){ return __LINE__; }\n"
        if owner in {"data", "unmarked_global"}:
            text += "int counter = 3;\n"
        if owner == "data_declaration":
            text += "extern int counter;\n"
        text += SourceFixture(
            "/* Example: ADDRESS: DST 0x401040\n*/\n", {"DST.0x401040": {"kind": "FUNCTION"}}
        )
        write_source(
            stub,
            text,
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION", "size": 11}},
        )
        if module:
            record_function_identity(
                tmp_path,
                module=module,
                va=va,
                file="src_DST/stub.c",
                kind="FUNCTION",
                name=symbol[1:],
                symbol=symbol,
                size=11,
            )
            update_field(tmp_path, va, "note", "preserve this owner", module)
        if owner in {"data", "data_declaration"}:
            record_data_rows(
                tmp_path,
                [
                    {
                        "module": "DST",
                        "va": 0x403000,
                        "identity": {
                            "file": "src_DST/stub.c",
                            "name": "counter",
                            "kind": "DATA",
                        },
                        "fields": {"size": 4, "type": "int"},
                    }
                ],
            )
        before_functions = load_metadata(tmp_path)
        before_data = load_data_metadata(tmp_path)
        self._ok_verify(monkeypatch)
        result = ci.import_shared_function(
            cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="stub.c"
        )
        assert result["action"] == "imported-shared"
        assert stub.exists(), "importing one identity must not delete other source owners"
        kept = stub.read_text()
        assert len(kept.splitlines()) == len(text.splitlines())
        assert "int f1(void){ return __LINE__; }" in kept
        assert "/* Example: ADDRESS: DST 0x401040\n*/" in kept
        assert not kept.startswith("// FUNCTION: DST")
        if owner in {"other_target", "inline_target"}:
            assert (
                SourceFixture(
                    "/* ADDRESS: OTHER 0x501040 */", {"OTHER.0x501040": {"kind": "FUNCTION"}}
                )
                in kept
            )
        for identity, row in before_functions.items():
            if identity != ("DST", B_F1):
                assert load_metadata(tmp_path)[identity] == row
        assert load_data_metadata(tmp_path) == before_data

    @pytest.mark.parametrize("ending", [b"\n", b"\r\n"])
    def test_preserved_stub_keeps_legacy_encoding_and_line_endings(
        self, tmp_path: Path, monkeypatch, ending: bytes
    ) -> None:
        src, dst = self._cfgs(tmp_path)
        write_source(
            src.shared_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        stub = dst.reversed_dir / "stub.c"
        lines = [
            b"/* ADDRESS: DST 0x401040 */",
            b"/* ADDRESS: OTHER 0x501040 */",
            b"/* caf\xe9 */",
            b"int old(void){ return __LINE__; }",
        ]
        original = ending.join(lines) + ending
        stub.write_bytes(original)
        self._ok_verify(monkeypatch)
        result = ci.import_shared_function(dst, src, B_F1, A_F1, "f1.c", 11, dst_file="stub.c")
        assert result["action"] == "imported-shared"
        assert stub.read_bytes() == ending + ending.join(lines[1:]) + ending

    def test_shared_stub_is_retired_only_after_its_last_target_moves(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        from rebrew.metadata.functions import get_entry, record_function_identity

        src, dst = self._cfgs(tmp_path)
        write_source(
            src.shared_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION"}},
        )
        stub = dst.reversed_dir / "stub.c"
        write_source(
            stub,
            "/* ADDRESS: DST 0x401040 */\n/* ADDRESS: OTHER 0x501040 */\nint old(void){ return 0; }\n",
            metadata_fields={
                "DST.0x401040": {"kind": "FUNCTION"},
                "OTHER.0x501040": {"kind": "FUNCTION"},
            },
        )
        for module, va in [("DST", B_F1), ("OTHER", 0x501040)]:
            record_function_identity(
                tmp_path,
                module=module,
                va=va,
                file="src_DST/stub.c",
                kind="FUNCTION",
                name="old",
                symbol="_old",
                size=11,
            )
        self._ok_verify(monkeypatch)
        first = ci.import_shared_function(dst, src, B_F1, A_F1, "f1.c", 11, dst_file="stub.c")
        assert first["action"] == "imported-shared" and stub.exists()
        other = SimpleNamespace(**{**vars(dst), "target_name": "OTHER", "module": "OTHER"})
        last = ci.import_shared_function(other, src, 0x501040, A_F1, "f1.c", 11, dst_file="stub.c")
        assert last["action"] == "imported-shared" and not stub.exists()
        for module, va in [("DST", B_F1), ("OTHER", 0x501040)]:
            assert get_entry(tmp_path, va, module)["file"] == "src/shared/f1.c"

    def test_unverified_rollback_restores_cflags_and_status(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """Rollback covers pre-verify metadata writes: a withdrawn claim
        restores the destination's cflags override and keeps the stub's
        earned STATUS."""
        from rebrew.metadata.functions import (
            get_entry,
            load_metadata,
            update_field,
            update_source_status,
        )

        cfg_src, cfg_dst = self._cfgs(tmp_path)
        write_source(
            cfg_src.shared_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        write_source(
            cfg_dst.reversed_dir / "stub.c",
            "/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 0; }\n",
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION", "size": 0}},
        )
        update_field(tmp_path, 0x401040, "cflags", "/G5", "DST")
        update_source_status(tmp_path, "EXACT", "DST", 0x401040)
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _near_verify_entry)
        # Real apply_status_updates: the rollback must make it a no-op.
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "/O2")
        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="stub.c")
        assert res["action"] == "skipped-unverified"
        assert res["message"].endswith(
            "(destination already annotates this VA; claim not recorded)"
        )
        assert get_entry(tmp_path, 0x401040, "DST").get("cflags") == "/G5"
        entry = load_metadata(tmp_path).get(("DST", 0x401040), {})
        assert entry.get("status") == "EXACT"

    def test_unverified_import_does_not_create_new_cflags_override(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A rejected claim writes no flags or empty metadata table."""
        from rebrew.metadata.functions import get_entry

        cfg_src, cfg_dst = self._cfgs(tmp_path)
        write_source(
            cfg_src.shared_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        write_source(
            cfg_dst.reversed_dir / "stub.c",
            "/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 0; }\n",
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION", "size": 0}},
        )
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _near_verify_entry)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "/O2")
        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="stub.c")
        assert res["action"] == "skipped-unverified"
        assert res["message"].endswith(
            "(destination already annotates this VA; claim not recorded)"
        )
        assert "cflags" not in get_entry(tmp_path, 0x401040, "DST")
        assert (tmp_path / "rebrew-functions.toml").is_file()

    def test_failed_reverify_of_stacked_claim_applies_status(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A destination marker already on the source block keeps the verify result.

        A failed re-verify still applies STATUS, keeps the cflags write, and
        leaves the file text alone.
        """
        from rebrew.metadata.functions import get_entry, update_field

        cfg_src, cfg_dst = self._cfgs(tmp_path)
        original = SourceFixture(
            "/* ADDRESS: SRC 0x401000 */\n\n/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 1; }\n",
            {
                "SRC.0x401000": {"kind": "FUNCTION", "size": 11},
                "DST.0x401040": {"kind": "FUNCTION", "size": 11},
            },
        )
        write_source(
            cfg_src.shared_dir / "f1.c",
            original,
            encoding="utf-8",
            metadata_fields={
                "SRC.0x401000": {"kind": "FUNCTION", "size": 11},
                "DST.0x401040": {"kind": "FUNCTION", "size": 11},
            },
        )
        update_field(tmp_path, B_F1, "cflags", "/G5", "DST")
        applied: list[Any] = []
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _near_verify_entry)
        monkeypatch.setattr(
            "rebrew.verify.cli.apply_status_updates",
            lambda fixes, cfg: applied.append(fixes),
        )
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "/O2")
        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11)
        assert res["action"] == "imported-unverified"
        assert "claim not recorded" not in res["message"]
        assert applied and applied[0][0][1] == "NEAR_MATCHING"
        assert get_entry(tmp_path, B_F1, "DST").get("cflags") == "/O2"
        assert (cfg_src.shared_dir / "f1.c").read_text(encoding="utf-8") == original

    def test_failed_reverify_of_toml_claim_applies_status(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A destination row already naming this file is not a new claim.

        The file has only the source marker; the destination identity is
        stored, so a failed re-verify still applies STATUS and keeps cflags.
        """
        from rebrew.metadata.functions import (
            get_entry,
            identity_file,
            record_function_identity,
            update_field,
        )

        cfg_src, cfg_dst = self._cfgs(tmp_path)
        path = cfg_src.shared_dir / "f1.c"
        original = SourceFixture(
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            {"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        write_source(
            path,
            original,
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        record_function_identity(
            tmp_path,
            module="DST",
            va=B_F1,
            file=identity_file(path, tmp_path),
            kind="FUNCTION",
            name="f1",
            symbol="_f1",
            size=11,
        )
        update_field(tmp_path, B_F1, "cflags", "/G5", "DST")
        applied: list[Any] = []
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _near_verify_entry)
        monkeypatch.setattr(
            "rebrew.verify.cli.apply_status_updates",
            lambda fixes, cfg: applied.append(fixes),
        )
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "/O2")
        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11)
        assert res["action"] == "imported-unverified"
        assert "claim not recorded" not in res["message"]
        assert applied and applied[0][0][1] == "NEAR_MATCHING"
        assert get_entry(tmp_path, B_F1, "DST").get("cflags") == "/O2"
        assert path.read_text(encoding="utf-8") == original

    def test_same_file_stub_never_deleted(self, tmp_path: Path, monkeypatch) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path)
        write_source(
            cfg_src.shared_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        self._ok_verify(monkeypatch)
        res = ci.import_shared_function(
            cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dst_file="../shared/f1.c"
        )
        assert res["action"] == "imported-shared"
        assert (cfg_src.shared_dir / "f1.c").is_file()


class TestSharedCflagsPortable:
    """Shared imports record no absolute source-dir include.

    The copy path needs ``/I<abs parent>`` (destination lacks the source
    headers); a shared file moves with its tree and compiler/compile.py adds
    src_parent, so an absolute include only bakes one checkout path into
    metadata (guild-rebrew GOLDTL.0x004c75e0 carried
    ``/I/home/.../server.dll/...``).
    """

    def test_shared_cflags_have_no_absolute_include(self, tmp_path: Path, monkeypatch) -> None:
        rev = tmp_path / "src_SRC"
        rev.mkdir(parents=True)
        sub = rev / "Units" / "vfs"
        sub.mkdir(parents=True)
        write_source(
            sub / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "cflags": "/O1 /Gd"}},
            metadata_dir=tmp_path,
        )
        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        dst_rev = tmp_path / "src_DST"
        dst_rev.mkdir(parents=True)
        cfg_src = SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=shared,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "a.exe",
            source_ext=".c",
            module="SRC",
            posix_style=False,
        )
        cfg_dst = _dst_cfg(tmp_path, dst_rev)

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _exact_verify_entry)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)

        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "Units/vfs/f1.c", 11)
        assert res["action"] == "imported-shared"
        from rebrew.metadata.functions import load_metadata

        cflags = load_metadata(cfg_dst.metadata_dir)[("DST", B_F1)]["cflags"]
        assert cflags == "/O1 /Gd"
        assert str(tmp_path) not in cflags


class TestSharedDryRunPath:
    def test_dry_run_reports_project_relative_path(self, tmp_path: Path) -> None:
        """Dry-run filepath is project-portable (../shared/f.c), not an
        absolute checkout path leaking into CI logs and JSON."""
        rev = tmp_path / "src" / "SRC"
        rev.mkdir(parents=True)
        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        write_source(
            shared / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
            metadata_dir=tmp_path,
        )
        cfg_src = SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=shared,
            module="SRC",
        )
        dst_rev = tmp_path / "src" / "DST"
        dst_rev.mkdir(parents=True)
        cfg_dst = SimpleNamespace(
            root=tmp_path,
            target_name="DST",
            reversed_dir=dst_rev,
            metadata_dir=tmp_path,
            module="DST",
        )
        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f1.c", 11, dry_run=True)
        assert res["action"] == "would-import-shared"
        assert res["filepath"] == "../shared/f1.c"
        assert str(tmp_path) not in res["filepath"]
        assert res["message"] == "would record DST 0x401040"
        assert (tmp_path / "rebrew-functions.toml").is_file()


class TestUnifiedTreeMarkerMove:
    """Unified tree (``shared_dir`` == ``reversed_dir``): one file holds the
    source body AND the destination's own claim.

    The copy path must never write one extracted function over it (deleting
    co-resident functions, duplicating the body). The shared path records
    the destination row for the source body without inserting a marker or
    dropping a claim from the text.
    """

    SRC_FILE = SourceFixture(
        "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n\n/* ADDRESS: SRC 0x401010 */\n\nint f2(void){ return 2; }\n",
        {
            "SRC.0x401000": {"kind": "FUNCTION", "size": 11},
            "SRC.0x401010": {"kind": "FUNCTION", "size": 11},
        },
    )

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        rev = tmp_path / "src"
        rev.mkdir(parents=True)
        return SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=rev,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "a.exe",
            source_ext=".c",
            module="SRC",
            posix_style=False,
        )

    def _cfgs(self, tmp_path: Path) -> tuple[SimpleNamespace, SimpleNamespace]:
        """SRC and DST configs over ONE tree: the unified layout."""
        src = self._cfg(tmp_path)
        dst = SimpleNamespace(**{**vars(src), "target_name": "DST", "module": "DST"})
        return src, dst

    def test_copy_refuses_when_source_body_is_in_destination_file(self, tmp_path: Path) -> None:
        src, dst = self._cfgs(tmp_path)
        (src.reversed_dir / "f1.c").write_text(self.SRC_FILE, encoding="utf-8")
        before = (src.reversed_dir / "f1.c").read_text(encoding="utf-8")

        res = ci.import_function(dst, src, 0x401040, 0x401000, "f1.c", 11, dry_run=True)
        assert res["action"] == "error"
        assert res["status"] == "TARGET_CONFLICT"
        assert "--shared" in res["message"]
        assert (src.reversed_dir / "f1.c").read_text(encoding="utf-8") == before

    def test_copy_refuses_destination_file_without_this_va(self, tmp_path: Path) -> None:
        src, dst = self._cfgs(tmp_path)
        (src.reversed_dir / "f1.c").write_text(self.SRC_FILE, encoding="utf-8")
        (src.reversed_dir / "other.c").write_text("int unrelated(void){ return 0; }\n")
        res = ci.import_function(
            dst, src, 0x401040, 0x401000, "f1.c", 11, dst_file="other.c", dry_run=True
        )
        assert res["status"] == "TARGET_CONFLICT"
        assert "overwrite" in res["message"]

    def test_copy_reports_source_without_the_marker(self, tmp_path: Path) -> None:
        """One bad annotation row must not abort a whole-inventory run."""
        src, dst = self._cfgs(tmp_path)
        (src.reversed_dir / "f1.c").write_text(self.SRC_FILE, encoding="utf-8")
        res = ci.import_function(dst, src, 0x401040, 0x409999, "f1.c", 11, dry_run=True)
        assert res["action"] == "error"
        assert res["status"] == "NO_DEFINITION"
        assert res["message"] == ("source f1.c has no definition for 0x409999")

    def test_shared_import_records_retarget_on_same_file(self, tmp_path: Path, monkeypatch) -> None:

        src, dst = self._cfgs(tmp_path)
        path = src.reversed_dir / "f1.c"
        write_source(
            path,
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n\n/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "SRC.0x401000": {"kind": "FUNCTION", "size": 11},
                "DST.0x401040": {"kind": "FUNCTION", "size": 3},
            },
        )
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _exact_verify_entry)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")

        res = ci.import_shared_function(dst, src, 0x401040, 0x401000, "f1.c", 11)
        assert res["action"] == "imported-shared"
        assert "(retargeted DST 0x401040 onto the 0x401000 body)" in res["message"]
        text = path.read_text(encoding="utf-8")
        assert "FUNCTION:" not in text
        assert "return 1" in text
        assert "return 0" in text  # the other body is not dropped
        from rebrew.metadata.functions import get_entry

        row = get_entry(tmp_path, 0x401040, "DST")
        assert row["kind"] == "FUNCTION"
        assert row["name"] == "f1"
        assert row["size"] == 11

    def test_shared_import_dry_run_announces_the_retarget(self, tmp_path: Path) -> None:
        src, dst = self._cfgs(tmp_path)
        write_source(
            src.reversed_dir / "f1.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n\n/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 0; }\n",
            encoding="utf-8",
            metadata_fields={
                "SRC.0x401000": {"kind": "FUNCTION", "size": 11},
                "DST.0x401040": {"kind": "FUNCTION", "size": 3},
            },
        )
        before = (src.reversed_dir / "f1.c").read_text(encoding="utf-8")
        res = ci.import_shared_function(dst, src, 0x401040, 0x401000, "f1.c", 11, dry_run=True)
        assert res["action"] == "would-import-shared"
        assert res["message"] == "would retarget DST 0x401040 onto the 0x401000 body"
        assert (src.reversed_dir / "f1.c").read_text(encoding="utf-8") == before
        assert (tmp_path / "rebrew-functions.toml").is_file()

    def test_failed_move_is_reverted(self, tmp_path: Path, monkeypatch) -> None:

        src, dst = self._cfgs(tmp_path)
        path = src.reversed_dir / "f1.c"
        original = SourceFixture(
            "/* ADDRESS: SRC 0x401000 */\n\nint f1(void){ return 1; }\n\n/* ADDRESS: DST 0x401040 */\n\nint f1(void){ return 0; }\n",
            {
                "SRC.0x401000": {"kind": "FUNCTION", "size": 11},
                "DST.0x401040": {"kind": "FUNCTION", "size": 3},
            },
        )
        write_source(
            path,
            original,
            encoding="utf-8",
            metadata_fields={
                "SRC.0x401000": {"kind": "FUNCTION", "size": 11},
                "DST.0x401040": {"kind": "FUNCTION", "size": 3},
            },
        )
        monkeypatch.setattr("rebrew.verify.cli.verify_entry", _near_verify_entry)
        applied: list[Any] = []
        monkeypatch.setattr(
            "rebrew.verify.cli.apply_status_updates",
            lambda *a, **k: applied.append(a),
        )
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")

        res = ci.import_shared_function(dst, src, 0x401040, 0x401000, "f1.c", 11)
        assert res["action"] == "skipped-unverified"
        assert res["message"].endswith("(claim not recorded)")
        assert "destination already annotates" not in res["message"]
        assert applied == []
        assert path.read_text(encoding="utf-8") == original


class TestCandidatesOnly:
    """The "what is already reversed elsewhere?" listing.

    A whole-inventory run prints a row per destination function (thousands of
    "no unambiguous match", few findings). ``--candidates-only`` keeps the
    findings and counts the rest, in table and JSON modes.
    """

    def _project(self, tmp_path: Path) -> Path:
        (tmp_path / "rebrew-project.toml").write_text(
            "[project]\nname = 'probe'\ndefault_target = 'DST'\n"
            "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
            "[targets.SRC]\nbinary = 'a.exe'\n"
            "[targets.DST]\nbinary = 'b.exe'\n",
            encoding="utf-8",
        )
        (tmp_path / "a.exe").write_bytes(_pe_a())
        (tmp_path / "b.exe").write_bytes(_pe_b())
        return tmp_path

    def _patch(self, monkeypatch) -> None:
        _patch_matching(
            monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: F1, A_F2: F2}
        )
        _patch_matching(
            monkeypatch,
            "unmatched_dest_bytes",
            lambda cfg, only_va=None: {B_F1: F1, B_F2: F2},
        )
        monkeypatch.setattr(
            "rebrew.cross_import.cross_match", lambda d, s, **k: {B_F1: (A_F1, 100.0)}
        )
        _patch_matching(monkeypatch, "registry", lambda cfg: {})
        _patch_matching(
            monkeypatch,
            "annotations_by_va",
            lambda cfg: {A_F1: ("EXACT", "Units/vfs/f1.c")},
        )

    def _run_import(self, tmp_path: Path, monkeypatch, *extra: str) -> dict[str, Any]:
        """Run ``source import-related`` against the shared stub inventory."""
        import json as json_mod

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        self._patch(monkeypatch)
        monkeypatch.setattr(
            "rebrew.cross_import.import_function",
            lambda *a, **k: {
                "dst_va": "0x401040",
                "src_va": "0x401000",
                "score": 100.0,
                "action": "would-import",
                "status": "",
                "filepath": "Units/vfs/f1.c",
                "message": "",
            },
        )
        result = CliRunner().invoke(
            umbrella,
            ["source", "import-related", "--from", "SRC", "--json", "--dry-run", *extra],
        )
        assert result.exit_code == 0, result.output
        payload: dict[str, Any] = json_mod.loads(result.output)
        return payload

    def test_json_lists_findings_and_names_the_source_file(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        payload = self._run_import(tmp_path, monkeypatch, "--candidates-only")
        rows = {r["dst_va"]: r for r in payload["results"]}
        assert set(rows) == {"0x401040"}  # the matchless destination is hidden
        assert payload["skipped_count"] == 1
        assert rows["0x401040"]["src_file"] == "Units/vfs/f1.c"
        assert rows["0x401040"]["src_status"] == "EXACT"

    def test_without_the_flag_every_destination_is_listed(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        payload = self._run_import(tmp_path, monkeypatch)
        assert len(payload["results"]) == 2
        assert "skipped_count" not in payload


class TestVerifiedSymbolFollowsTheBlock:
    """The verified symbol is the one the SOURCE VA's block defines.

    In a multi-function file the FIRST definition is another function, so a
    marker on a later block compared the first function's bytes
    (guild-rebrew: "Size 33B vs 235B" on ErrorModule.c; never verified).
    """

    MULTI = SourceFixture(
        "/* ADDRESS: SRC 0x401000 */\n\nint first(void){ return 1; }\n\n/* ADDRESS: SRC 0x401010 */\n\nint second(void){ return 2; }\n",
        {
            "SRC.0x401000": {"kind": "FUNCTION", "size": 11},
            "SRC.0x401010": {"kind": "FUNCTION", "size": 13},
        },
    )

    def test_name_for_va_picks_the_blocks_definition(self) -> None:
        assert ci.symbol_for_va(self.MULTI, "SRC", 0x401010, "f") == ("second", "_second")
        assert ci.symbol_for_va(self.MULTI, "SRC", 0x401000, "f") == ("first", "_first")

    def test_name_for_va_unknown_va(self) -> None:
        assert ci.symbol_for_va(self.MULTI, "SRC", 0x409999, "f") == ("f", "_f")
        assert ci.symbol_for_va(self.MULTI, "DST", 0x401010, "f") == ("f", "_f")

    def test_name_for_va_marker_only_block_borrows_below(self) -> None:
        """A marker prepended above another block owns no body of its own."""
        text = SourceFixture(
            "/* ADDRESS: DST 0x401040 */\n\n/* ADDRESS: SRC 0x401010 */\n\nint second(void){ return 2; }\n",
            {
                "DST.0x401040": {"kind": "FUNCTION", "size": 13},
                "SRC.0x401010": {"kind": "FUNCTION", "size": 13},
            },
        )
        assert ci.symbol_for_va(text, "DST", 0x401040, "f") == ("second", "_second")

    def test_shared_import_verifies_the_blocks_symbol(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.compiler.compile import CompareResult

        rev = tmp_path / "src"
        rev.mkdir()
        cfg_src = SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=rev,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "a.exe",
            source_ext=".c",
            module="SRC",
            posix_style=False,
        )
        cfg_dst = SimpleNamespace(**{**vars(cfg_src), "target_name": "DST", "module": "DST"})
        (rev / "f.c").write_text(
            self.MULTI + "\n/* ADDRESS: DST 0x401040 */\nint old_second(void){ return 0; }\n",
            encoding="utf-8",
        )
        seen: dict[str, Any] = {}

        def fake_verify(entry, cfg, cache=None, **kw):
            seen["entry"] = entry
            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"x",
                reloc_offsets=[],
                message="EXACT MATCH",
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")

        res = ci.import_shared_function(cfg_dst, cfg_src, 0x401040, 0x401010, "f.c", 13)
        assert res["action"] == "imported-shared"
        assert seen["entry"].symbol == "_second"
        assert seen["entry"].name == "second"


class TestImportSize:
    """The imported marker never claims less than the matched source body.

    A stale destination size (old skeleton ``// SIZE:``) verified only a
    prefix as EXACT MATCH; ``rebrew verify --no-cache`` then flagged
    SIZE_MISMATCH (guild-rebrew GOLD 0x00449d80: 23 bytes for a 25-byte body).
    """

    def test_stale_destination_size_is_raised(self) -> None:
        assert ci.import_size(23, bytes(25)) == 25

    def test_equal_sizes_are_kept(self) -> None:
        assert ci.import_size(25, bytes(25)) == 25

    def test_larger_destination_size_is_kept(self) -> None:
        """A destination body longer than the source stays its own size."""
        assert ci.import_size(40, bytes(25)) == 40

    def test_missing_source_code_keeps_destination_size(self) -> None:
        assert ci.import_size(23, None) == 23
        assert ci.import_size(23, b"") == 23

    def test_size_band_is_exact_at_large_magnitudes(self) -> None:
        # The 0.8/1.25 float gate lost one-byte steps past 2**53; integer
        # cross-multiplication stays exact.
        from rebrew.cross_import.evidence import _size_within_band

        ref = (1 << 60) + 12345
        assert _size_within_band(ref, ref)
        # Just over the 1.25 boundary fails; just inside passes.
        small = 100
        assert _size_within_band(125, small)
        assert not _size_within_band(126, small)
        assert _size_within_band(80, small)
        assert not _size_within_band(79, small)
        assert not _size_within_band(0, small)
        assert not _size_within_band(small, 0)
        # Huge equal sizes stay inside the band without float conversion.
        assert _size_within_band(10**30, 10**30)
        assert not _size_within_band(10**30 * 2, 10**30)

    def test_global_pair_score_exact_at_decimal_boundary(self) -> None:
        # 23 matching mnemonics over 40+40 symbols is exactly 57.5.
        # 100 * ratio() in float is 57.49999999999999, floored to
        # 57.499999, which fails a 57.5 gate the exact score meets.
        from rebrew.cross_import.evidence import Instructions, global_pair_candidates

        def _insn(mnems: tuple) -> Instructions:
            return Instructions(tuple(mnems), (), (), len(mnems))

        donor = _insn(tuple(["x"] * 23 + [f"d{i}" for i in range(17)]))
        dest = _insn(tuple(["x"] * 23 + [f"e{i}" for i in range(17)]))
        items = global_pair_candidates({0x2000: donor}, {0x1000: dest}, min_score=57.5, min_gap=0.0)
        assert [item["score"] for item in items] == [57.5]

    @pytest.mark.parametrize(
        ("a", "b", "expected"),
        [
            (-4, -2, 1.0),
            (-4, 2, 0.0),
            (3, 0, 0.0),
            (0, 0, 1.0),
            (3, 12, 0.25),
            (12, 3, 0.25),
            ("3", 12.0, 0.25),
            (True, 0, 1.0),
            (10**400, 10**400 + 1, float.fromhex("0x1.fffffffffffffp-1")),
        ],
    )
    def test_stock_count_ratio_preserves_exact_numeric_boundaries(
        self, a: Any, b: Any, expected: float
    ) -> None:
        assert ci_matching._count_ratio(a, b) == expected

    def test_stock_ranking_reuses_blank_results_across_whole_blocks(self) -> None:
        from rebrew.compare.similar import similarity_scores

        blank: dict[str, Any] = {"histogram": {}, "calls": 0, "branches": 0, "size": 0}
        live = {**blank, "histogram": {"mov": 2}, "size": 80}
        donors = {50: live, 20: {**live, "histogram": {"ret": 1}}, 70: blank}
        destinations = {i: live if i in (0, 513) else blank for i in range(520)}
        rows = list(
            ci_matching.rank_source_candidates(
                destinations, donors, 0.0, 2.0, similarity_scores_fn=similarity_scores
            )
        )
        assert [va for va, _, _ in rows] == list(destinations)
        assert rows[0][1][0] == rows[513][1][0] == (100.0, 50)
        assert rows[256] == (256, [(0.0, 70), (0.0, 50)], "ambiguous")
        rows[256][1].clear()
        assert rows[257] == (257, [(0.0, 70), (0.0, 50)], "ambiguous")

    def test_score_gap_exact_boundary(self) -> None:
        # 9.99983 - 4.99983 is 4.999999999999999 in float, so ``>= 5.0``
        # flipped matched to ambiguous; the decimal gap stays exact.
        from rebrew.cross_import.matching import score_gap_at_least

        assert score_gap_at_least(9.99983, 4.99983, 5.0)
        assert score_gap_at_least(100.0, 95.0, 5.0)
        assert not score_gap_at_least(9.99983, 4.99984, 5.0)
        assert not score_gap_at_least(9.99983, 4.99983, 5.000001)

    def test_score_gate_rejects_out_of_range_bounds(self) -> None:
        from rebrew.cross_import.matching import rank_source_candidates, score_gate_usable

        assert score_gate_usable(95.0, 5.0)
        assert score_gate_usable(0.0, 0.0)
        assert score_gate_usable(100.0, 100.0)
        # A min_score above 100 is the match-nothing sentinel and stays
        # usable; below 0 admits scores the ranker cannot produce. A
        # negative gap is met by every tied runner-up (80 >= 80 - -5),
        # matching ambiguous pairs, so negative bounds fail closed.
        assert score_gate_usable(150.0, 5.0)
        assert not score_gate_usable(-50.0, 5.0)
        assert not score_gate_usable(50.0, -5.0)
        tied = list(
            rank_source_candidates(
                {1: {}},
                {10: {}, 20: {}},
                50.0,
                -5.0,
                similarity_score_fn=lambda d, s: 80.0,
            )
        )
        assert tied[0][2] == "no-match"

    def test_score_gap_rejects_non_finite(self) -> None:
        # ``--min-gap nan`` (and a corrupt NaN/inf score) used to raise
        # ``decimal.InvalidOperation`` out of ranking; treat as no gap.
        from rebrew.cross_import.matching import score_gap_at_least

        assert not score_gap_at_least(float("nan"), 1.0, 5.0)
        assert not score_gap_at_least(100.0, float("nan"), 5.0)
        assert not score_gap_at_least(100.0, 95.0, float("nan"))
        assert not score_gap_at_least(float("inf"), 1.0, 5.0)
        assert not score_gap_at_least(100.0, 95.0, True)

    def test_rank_sanitizes_non_finite_scores(self) -> None:
        # A corrupt NaN/inf score feeding the heap made nlargest ordering
        # input-order noise: [(nan, 20), (80.0, 10)] read as no-match while
        # the finite 80.0 cleared the gate, and inf/NaN reached JSON output.
        # Non-finite scores read as 0.0 before ranking.
        import math

        from rebrew.cross_import.matching import rank_source_candidates

        def located(scores: tuple[float, float]) -> tuple[list[tuple[float, int]], str]:
            it = iter(scores)
            out = list(
                rank_source_candidates(
                    {1: {}},
                    {10: {}, 20: {}},
                    50.0,
                    5.0,
                    similarity_scores_fn=lambda d, c: iter([next(it), next(it)]),
                )
            )
            return out[0][1], out[0][2]

        ranked, verdict = located((50.0, float("nan")))
        assert ranked[0] == (50.0, 10)
        assert verdict == "matched"
        ranked, verdict = located((float("inf"), 80.0))
        assert ranked[0] == (80.0, 20)
        assert verdict == "matched"
        ranked, _verdict = located((float("nan"), float("-inf")))
        assert all(math.isfinite(score) for score, _va in ranked)

    def test_import_size_negative_is_sizeless(self) -> None:
        # A corrupt negative registry size survived as the claimed size
        # when no source bytes were at hand.
        from rebrew.cross_import.matching import import_size

        assert import_size(-8, None) == 0
        assert import_size(-8, b"") == 0
        assert import_size(-8, b"ab") == 2
        assert import_size(4, b"ab") == 4


#: MSVC inline asm tree-sitter cannot parse: no ``function_definition`` node,
#: so no name from the syntax tree.
_ASM_BODY = (
    "{\n\tint d;\n\t{\n\t\tchar* p;\n\t\t__asm {\n\t\t\tmov edi, p\n"
    "\t\t\tjle short L1\n\t\t\trep stosb\n\t\tL1:\n\t\t\tadd ecx, ebx\n\t\t}\n"
    "\t}\n\td = 0;\n\treturn d;\n}\n"
)


class TestVerifiedSymbolShapes:
    """The verified symbol is the definition's name, whatever surrounds it.

    guild-rebrew ``--shared`` runs failed with ``EXTRACT_ERROR: Symbol '_type'
    not found in .obj`` (also ``_x``, ``_x2``, ``_ZEXPORT``, ``_g_6a8774``):
    macro-qualified definitions named the macro, and unparseable bodies fell
    back to the first declaration line (struct member or ``extern``).
    """

    SHAPES: ClassVar[list] = [
        pytest.param(
            "int ZEXPORT deflate(strm, flush)\n    z_streamp strm;\n    int flush;\n"
            "{\n    return flush;\n}\n",
            "_deflate",
            id="kr-macro-qualified",
        ),
        pytest.param(
            "typedef struct Deed {\n\tunsigned char type;\n\tint flags;\n} Deed;\n\n"
            "int __cdecl deed_init(Deed* d)\n" + _ASM_BODY,
            "_deed_init",
            id="struct-member-before-asm-body",
        ),
        pytest.param(
            "extern char g_6a8774[];\nextern int g_774a00;\n"
            "int __cdecl fill(char* e)\n" + _ASM_BODY,
            "_fill",
            id="externs-before-asm-body",
        ),
        pytest.param(
            "int __cdecl set_type(int type)\n" + _ASM_BODY,
            "_set_type",
            id="parameter-named-type",
        ),
        pytest.param(
            "int __stdcall two_args(int a, int b)\n{\n    return a + b;\n}\n",
            "_two_args@8",
            id="stdcall-decorated",
        ),
    ]

    def _cfgs(self, tmp_path: Path) -> tuple[SimpleNamespace, SimpleNamespace]:
        rev = tmp_path / "src"
        rev.mkdir()
        cfg_src = SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=rev,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "a.exe",
            source_ext=".c",
            module="SRC",
            posix_style=False,
        )
        cfg_dst = SimpleNamespace(
            **{
                **vars(cfg_src),
                "target_name": "DST",
                "module": "DST",
                "reversed_dir": tmp_path / "src_DST",
            }
        )
        cfg_dst.reversed_dir.mkdir()
        return cfg_src, cfg_dst

    def _capture_verify(self, monkeypatch) -> dict[str, Any]:
        from rebrew.compiler.compile import CompareResult

        seen: dict[str, Any] = {}

        def fake_verify(entry, cfg, cache=None, **kw):
            seen["entry"] = entry
            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"x",
                reloc_offsets=[],
                message="EXACT MATCH",
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")
        return seen

    @pytest.mark.parametrize(("body", "symbol"), SHAPES)
    def test_shared_import_verifies_the_definition(
        self, tmp_path: Path, monkeypatch, body: str, symbol: str
    ) -> None:
        cfg_src, _cfg_dst = self._cfgs(tmp_path)
        cfg_dst = SimpleNamespace(**{**vars(_cfg_dst), "reversed_dir": cfg_src.reversed_dir})
        write_source(
            cfg_src.reversed_dir / "f.c",
            body,
            metadata_dir=tmp_path,
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11, "symbol": symbol}},
        )
        seen = self._capture_verify(monkeypatch)
        res = ci.import_shared_function(cfg_dst, cfg_src, B_F1, A_F1, "f.c", 11)
        assert res["action"] == "imported-shared"
        assert seen["entry"].symbol == symbol

    @pytest.mark.parametrize(
        "other_definition",
        [
            "int hand_written_helper(void) { return 9; }\n",
            "int hand_written_state = 9;\n",
            "typedef unsigned long hand_written_type;\n",
            "#define HAND_WRITTEN_VALUE 9\n",
        ],
        ids=["function", "storage", "type", "macro"],
    )
    def test_copy_import_preserves_an_unbound_destination_definition(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, other_definition: str
    ) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path)
        write_source(
            cfg_src.reversed_dir / "f.c",
            "/* ADDRESS: SRC 0x401000 */\nint f(void) { return 1; }\n",
            metadata_dir=tmp_path,
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11}},
        )
        replacing = cfg_dst.reversed_dir / "f.c"
        original = "/* ADDRESS: DST 0x401040 */\nint f(void) { return 0; }\n" + other_definition
        write_source(
            replacing,
            original,
            metadata_dir=tmp_path,
            metadata_fields={"DST.0x401040": {"kind": "FUNCTION", "size": 11}},
        )
        seen = self._capture_verify(monkeypatch)
        result = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f.c", 11)
        assert replacing.read_text(encoding="utf-8") == original, result
        assert result["status"] == "TARGET_CONFLICT"
        assert not seen

    @pytest.mark.parametrize(("body", "symbol"), SHAPES)
    def test_copy_import_verifies_the_definition(
        self, tmp_path: Path, monkeypatch, body: str, symbol: str
    ) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path)
        write_source(
            cfg_src.reversed_dir / "f.c",
            body,
            metadata_dir=tmp_path,
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 11, "symbol": symbol}},
        )
        seen = self._capture_verify(monkeypatch)
        res = ci.import_function(cfg_dst, cfg_src, B_F1, A_F1, "f.c", 11)
        assert res["action"] == "imported"
        assert seen["entry"].symbol == symbol


#: Merged-entry destination: 62-byte function at 0x401000 (ends ``pop esi;
#: ret``), ``nop; nop`` to the 16-byte boundary, then the next function the
#: discoverer folded into the same entry.
_MERGED_VA = 0x401000
_MERGED_BODY = 62
_MERGED_ENTRY = 100


def _merged_pe(tail: bytes = b"\x90\x90") -> bytes:
    body = b"\x56" + b"\x33\xc0" * 29 + b"\x40\x5e\xc3"
    assert len(body) == _MERGED_BODY
    return make_pe(body + tail + b"\x81\xec\xb0\x03\x00\x00" + b"\xc3" * 0x20)


class TestMergedInventoryEntry:
    """A destination entry that merges two functions still takes a true twin.

    guild-rebrew GOLD 0x5510f0: inventory 1056 bytes, function 62 (``pop esi;
    ret``, ``nop; nop``, then a missed function). The twin compiles to those
    62 bytes, but the inventory size gave SIZE_MISMATCH and reverted the
    import (104 of 181 GOLD twins in one run).
    """

    def _cfgs(self, tmp_path: Path, pe: bytes) -> tuple[SimpleNamespace, SimpleNamespace]:
        rev = tmp_path / "src"
        rev.mkdir()
        dst_bin = tmp_path / "b.exe"
        dst_bin.write_bytes(pe)
        cfg_src = SimpleNamespace(
            root=tmp_path,
            target_name="SRC",
            reversed_dir=rev,
            shared_dir=rev,
            metadata_dir=tmp_path,
            target_binary=tmp_path / "a.exe",
            source_ext=".c",
            module="SRC",
            posix_style=False,
        )
        cfg_dst = SimpleNamespace(
            **{**vars(cfg_src), "target_name": "DST", "module": "DST", "target_binary": dst_bin}
        )
        write_source(
            rev / "f.c",
            "/* ADDRESS: SRC 0x401000 */\n\nint f(void){ return 1; }\n",
            encoding="utf-8",
            metadata_fields={"SRC.0x401000": {"kind": "FUNCTION", "size": 62}},
            metadata_dir=tmp_path,
        )
        return cfg_src, cfg_dst

    def _verify(
        self, monkeypatch, *, prefix_diffs: int = 0, obj_size: int = _MERGED_BODY
    ) -> list[int]:
        """Fake verify: SIZE_MISMATCH at the entry size, RELOC at the body size."""
        from rebrew.compiler.compile import CompareResult

        sizes: list[int] = []

        def fake_verify(entry, cfg, cache=None, **kw):
            sizes.append(entry.size)
            if entry.size == obj_size:
                return CompareResult(
                    matched=True,
                    status="RELOC",
                    match_percent=100.0,
                    delta=0,
                    obj_bytes=b"x" * obj_size,
                    reloc_offsets=[4],
                    message="RELOC-NORM MATCH (1 relocs)",
                )
            common = min(obj_size, entry.size)
            return CompareResult(
                matched=False,
                status="SIZE_MISMATCH",
                match_percent=50.0,
                delta=abs(entry.size - obj_size) + prefix_diffs,
                obj_bytes=b"x" * common,
                reloc_offsets=[4],
                message=f"SIZE_MISMATCH: Size {obj_size}B vs {entry.size}B",
                match_count=common - prefix_diffs,
                full_obj_size=obj_size,
                full_obj_bytes=b"x" * obj_size,
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")
        return sizes

    def _dst_sizes(self, cfg_dst: SimpleNamespace, path: Path) -> tuple[int, Any]:
        from rebrew.metadata.bindings import read_source_bindings
        from rebrew.metadata.functions import get_entry

        text = path.read_text(encoding="utf-8")
        assert "FUNCTION:" not in text
        assert "SIZE:" not in text
        seen = [
            a.size
            for a in read_source_bindings(
                path, target_name="DST", metadata_dir=cfg_dst.metadata_dir
            )
            if a.va == _MERGED_VA
        ]
        recorded = get_entry(cfg_dst.metadata_dir, _MERGED_VA, "DST").get("size")
        return seen[0], recorded

    def test_merged_entry_sized_to_the_body(self, tmp_path: Path, monkeypatch) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path, _merged_pe())
        sizes = self._verify(monkeypatch)
        res = ci.import_shared_function(cfg_dst, cfg_src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        assert res["action"] == "imported-shared"
        assert res["status"] == "RELOC"
        assert "destination inventory entry merges functions" in res["message"]
        assert "62-byte body" in res["message"]
        assert sizes == [_MERGED_ENTRY, _MERGED_BODY]
        assert self._dst_sizes(cfg_dst, cfg_src.reversed_dir / "f.c") == (62, 62)

    def test_padded_signature_passes_default_gate_then_verifies_the_body(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path, _merged_pe())
        code = ci.target_bytes_by_va(cfg_dst, {_MERGED_VA: 64})[_MERGED_VA]
        src_sig = ci.signature_for(cfg_dst, code[:_MERGED_BODY], A_F1)
        dst_sig = ci.signature_for(cfg_dst, code, _MERGED_VA)
        assert src_sig is not None and dst_sig is not None
        assert ci.cross_match({_MERGED_VA: dst_sig}, {A_F1: src_sig}) == {_MERGED_VA: (A_F1, 100.0)}
        sizes = self._verify(monkeypatch)
        res = ci.import_shared_function(cfg_dst, cfg_src, _MERGED_VA, A_F1, "f.c", 64)
        assert res["action"] == "imported-shared" and res["status"] == "RELOC"
        assert sizes == [64, _MERGED_BODY]
        assert self._dst_sizes(cfg_dst, cfg_src.reversed_dir / "f.c") == (62, 62)

    def test_int3_padding_accepted(self, tmp_path: Path, monkeypatch) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path, _merged_pe(b"\xcc\xcc"))
        self._verify(monkeypatch)
        res = ci.import_shared_function(cfg_dst, cfg_src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        assert res["action"] == "imported-shared"

    @pytest.mark.parametrize("shared", [True, False])
    def test_body_retry_records_its_own_comparison_inputs(
        self, tmp_path: Path, monkeypatch, shared: bool
    ) -> None:
        import hashlib

        import rebrew.verify.cli as verify
        from rebrew.formats.binary_loader import extract_raw_bytes
        from rebrew.metadata.functions import get_entry

        src, dst = self._cfgs(tmp_path, _merged_pe())
        apply_updates = verify.apply_status_updates
        self._verify(monkeypatch)
        original_verify = verify.verify_entry

        def measured(entry, cfg, **kw):
            result = original_verify(entry, cfg, **kw)
            reference = extract_raw_bytes(cfg.target_binary, entry.va, entry.size)
            entry.comparison_inputs = {
                "reference_size": str(entry.size),
                "reference_hash": hashlib.sha256(reference).hexdigest(),
                "input_hash": hashlib.sha256(reference).hexdigest(),
            }
            return result

        monkeypatch.setattr(verify, "verify_entry", measured)
        monkeypatch.setattr(verify, "apply_status_updates", apply_updates)
        if shared:
            result = ci.import_shared_function(dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        else:
            dst.reversed_dir = tmp_path / "destination"
            dst.reversed_dir.mkdir()
            result = ci.import_function(dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        assert result["status"] == "RELOC"
        row = get_entry(tmp_path, _MERGED_VA, "DST")
        assert row["size"] == _MERGED_BODY
        assert row["verification"]["reference_size"] == str(_MERGED_BODY)
        reference = extract_raw_bytes(dst.target_binary, _MERGED_VA, _MERGED_BODY)
        assert row["verification"]["reference_hash"] == hashlib.sha256(reference).hexdigest()

    @pytest.mark.parametrize("shared", [True, False])
    def test_verified_import_replaces_wrong_identity_name(
        self, tmp_path: Path, monkeypatch, shared: bool
    ) -> None:
        from rebrew.metadata.functions import get_entry, record_function_identity

        src, dst = self._cfgs(tmp_path, _merged_pe())
        identity_file = "src/f.c"
        if not shared:
            dst.reversed_dir = tmp_path / "destination"
            dst.reversed_dir.mkdir()
            write_source(
                dst.reversed_dir / "f.c",
                "/* ADDRESS: DST 0x401000 */\nint other(void){return 0;}\n",
                metadata_fields={"DST.0x401000": {"kind": "FUNCTION"}},
            )
            identity_file = "destination/f.c"
        record_function_identity(
            tmp_path,
            module="DST",
            va=_MERGED_VA,
            file=identity_file,
            kind="FUNCTION",
            name="other",
            symbol="_other",
            size=_MERGED_ENTRY,
        )
        self._verify(monkeypatch)
        importer = ci.import_shared_function if shared else ci.import_function
        result = importer(dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY, dst_file="f.c")
        assert result["status"] == "RELOC"
        row = get_entry(tmp_path, _MERGED_VA, "DST")
        assert row["name"] == "f"
        assert row["symbol"] == "_f"

    @pytest.mark.parametrize("shared", [True, False])
    def test_retired_destination_row_is_refused_before_any_write(
        self, tmp_path: Path, monkeypatch, shared: bool
    ) -> None:
        """A refused import leaves the row's size and writer alone and never compiles.

        guild-rebrew: a shared import over 130 retired GOLD rows errored on
        each yet had rewritten its size (384 to 378, updated_by cross-import).
        """
        from rebrew.metadata.binding_history import change_source_binding
        from rebrew.metadata.functions import get_entry, record_function_identity

        src, dst = self._cfgs(tmp_path, _merged_pe())
        if not shared:
            dst.reversed_dir = tmp_path / "destination"
            dst.reversed_dir.mkdir()
        record_function_identity(
            tmp_path,
            module="DST",
            va=_MERGED_VA,
            file="src/old.c",
            kind="FUNCTION",
            name="old",
            symbol="_old",
            size=_MERGED_ENTRY,
        )
        change_source_binding(tmp_path, "DST", _MERGED_VA, reason="wrong body")
        before = get_entry(tmp_path, _MERGED_VA, "DST")
        sizes = self._verify(monkeypatch)
        importer = ci.import_shared_function if shared else ci.import_function
        with pytest.raises(ValueError, match="retired source bindings"):
            importer(dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        after = get_entry(tmp_path, _MERGED_VA, "DST")
        assert after["size"] == before["size"] == _MERGED_ENTRY
        assert after.get("updated_by") == before.get("updated_by")
        assert sizes == []

    def _verify_with_bindings(self, monkeypatch, bindings: list[dict]) -> None:
        from rebrew.compiler.compile import CompareResult

        def fake_verify(entry, cfg, cache=None, **kw):
            return CompareResult(
                matched=True,
                status="RELOC",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"x" * entry.size,
                reloc_offsets=[4],
                message="RELOC-NORM MATCH (2 relocs)",
                relocation_bindings=bindings,
            )

        monkeypatch.setattr("rebrew.verify.cli.verify_entry", fake_verify)
        monkeypatch.setattr("rebrew.verify.cli.apply_status_updates", lambda *a, **k: None)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "")

    _BINDINGS = (
        {"offset": 4, "symbol": "_fcn_0043b500", "kind": "rel32", "status": "UNRESOLVED"},
        {"offset": 9, "symbol": "_known", "kind": "rel32", "status": "VALIDATED"},
    )

    @pytest.mark.parametrize("shared", [True, False])
    def test_unresolved_operands_are_listed_on_the_result(
        self, tmp_path: Path, monkeypatch, shared: bool
    ) -> None:
        src, dst = self._cfgs(tmp_path, _merged_pe())
        self._verify_with_bindings(monkeypatch, list(self._BINDINGS))
        if not shared:
            dst.reversed_dir = tmp_path / "destination"
            dst.reversed_dir.mkdir()
        importer = ci.import_shared_function if shared else ci.import_function
        result = importer(dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_BODY)
        assert result["status"] == "RELOC"
        assert result["unresolved_relocations"] == [
            {"offset": 4, "symbol": "_fcn_0043b500", "kind": "rel32"}
        ]

    @pytest.mark.parametrize("shared", [True, False])
    def test_require_resolved_records_nothing_for_unresolved_operands(
        self, tmp_path: Path, monkeypatch, shared: bool
    ) -> None:
        from rebrew.metadata.functions import get_entry

        src, dst = self._cfgs(tmp_path, _merged_pe())
        self._verify_with_bindings(monkeypatch, list(self._BINDINGS))
        if not shared:
            dst.reversed_dir = tmp_path / "destination"
            dst.reversed_dir.mkdir()
        importer = ci.import_shared_function if shared else ci.import_function
        result = importer(dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_BODY, require_resolved=True)
        assert result["action"] == "skipped-unresolved"
        assert "_fcn_0043b500" in result["message"]
        assert get_entry(tmp_path, _MERGED_VA, "DST") == {}
        assert not (tmp_path / "destination" / "f.c").exists()

    def test_require_resolved_accepts_fully_resolved_operands(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        src, dst = self._cfgs(tmp_path, _merged_pe())
        self._verify_with_bindings(monkeypatch, list(self._BINDINGS[1:]))
        result = ci.import_shared_function(
            dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_BODY, require_resolved=True
        )
        assert result["action"] == "imported-shared"
        assert "unresolved_relocations" not in result

    def test_shared_import_uses_selected_function_flags(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.verify.cli as verify
        from rebrew.metadata.functions import record_function_identity

        src, dst = self._cfgs(tmp_path, _merged_pe())
        path = src.reversed_dir / "f.c"
        path.write_text("int first(void){return 0;}\nint selected(void){return 1;}\n")
        for module, va, name, flags in [
            ("SRC", A_F1, "first", "/O1 /DFIRST"),
            ("SRC", A_F2, "selected", "/O2 /DSELECTED"),
            ("OTHER", A_F2, "selected", "/O1 /DFOREIGN"),
        ]:
            record_function_identity(
                tmp_path,
                module=module,
                va=va,
                file="src/f.c",
                kind="FUNCTION",
                name=name,
                symbol="_" + name,
                size=62,
                cflags=flags,
            )
        # Keep the real flag resolver; only compilation is substituted.
        from rebrew.compiler.compile import CompareResult

        observed = []

        def measured(entry, cfg, **kw):
            observed.append(entry.cflags)
            return CompareResult(
                matched=True,
                status="EXACT",
                match_percent=100.0,
                delta=0,
                obj_bytes=b"x" * entry.size,
                reloc_offsets=[],
                message="EXACT MATCH",
            )

        monkeypatch.setattr(verify, "verify_entry", measured)
        result = ci.import_shared_function(dst, src, _MERGED_VA, A_F2, "f.c", _MERGED_BODY)
        assert result["status"] == "EXACT"
        assert observed == ["/O2 /DSELECTED"]

    def test_failed_body_retry_keeps_original_comparison_inputs(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import rebrew.verify.cli as verify
        from rebrew.compiler.compile import CompareResult
        from rebrew.metadata.bindings import SourceBinding

        _src, dst = self._cfgs(tmp_path, _merged_pe())
        self._verify(monkeypatch)
        first_verify = verify.verify_entry

        def measured(entry, cfg, **kw):
            entry.comparison_inputs = {"reference_size": str(entry.size)}
            if entry.size == _MERGED_BODY:
                return CompareResult(
                    matched=False,
                    status="NEAR_MATCHING",
                    match_percent=90.0,
                    delta=1,
                    obj_bytes=b"x" * entry.size,
                    reloc_offsets=[],
                    message="NEAR",
                )
            return first_verify(entry, cfg, **kw)

        monkeypatch.setattr(verify, "verify_entry", measured)
        entry = SourceBinding(
            va=_MERGED_VA,
            name="f",
            symbol="_f",
            size=_MERGED_ENTRY,
            filepath="f.c",
            kind="FUNCTION",
            module="DST",
        )
        result, body = ci.verify_import(entry, dst, cache=None, name_to_va=None)
        assert not result.matched and body is None
        assert entry.size == _MERGED_ENTRY
        assert entry.comparison_inputs == {"reference_size": str(_MERGED_ENTRY)}

    def test_failed_import_keeps_existing_identity_name(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.metadata.functions import get_entry, record_function_identity

        src, dst = self._cfgs(tmp_path, _merged_pe())
        record_function_identity(
            tmp_path,
            module="DST",
            va=_MERGED_VA,
            file="src/f.c",
            kind="FUNCTION",
            name="other",
            symbol="_other",
            size=_MERGED_ENTRY,
        )
        self._verify(monkeypatch, prefix_diffs=1)
        result = ci.import_shared_function(
            dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY, dst_file="f.c"
        )
        assert result["status"] != "RELOC"
        row = get_entry(tmp_path, _MERGED_VA, "DST")
        assert row["name"] == "other" and row["symbol"] == "_other"

    def test_inherited_flags_remove_stale_destination_override(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        from rebrew.metadata.functions import get_entry, record_function_identity

        src, dst = self._cfgs(tmp_path, _merged_pe())
        dst.cflags = "/O2 /Gd"
        record_function_identity(
            tmp_path,
            module="DST",
            va=_MERGED_VA,
            file="src/f.c",
            kind="FUNCTION",
            name="f",
            symbol="_f",
            size=_MERGED_ENTRY,
            cflags="/O1 /DOLD",
        )
        self._verify(monkeypatch)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "/O2 /Gd")
        result = ci.import_shared_function(
            dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY, dst_file="f.c"
        )
        assert result["status"] == "RELOC"
        assert "cflags" not in get_entry(tmp_path, _MERGED_VA, "DST")

    def test_failed_managed_retarget_preserves_entire_prior_record(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        import rebrew.verify.cli as verify
        from rebrew.metadata.functions import (
            get_entry,
            record_function_identity,
            update_field,
            update_statuses_batch,
        )

        src, dst = self._cfgs(tmp_path, _merged_pe())
        record_function_identity(
            tmp_path,
            module="DST",
            va=_MERGED_VA,
            file="src/f.c",
            kind="FUNCTION",
            name="other",
            symbol="_other",
            size=_MERGED_ENTRY,
            cflags="/O1 /DOLD",
        )
        update_field(tmp_path, _MERGED_VA, "note", "keep prior evidence", "DST")
        update_statuses_batch(
            tmp_path, [{"module": "DST", "va": _MERGED_VA, "new_status": "RELOC"}]
        )
        prior = get_entry(tmp_path, _MERGED_VA, "DST")
        source = (src.reversed_dir / "f.c").read_bytes()
        preview = ci.import_shared_function(
            dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY, dst_file="f.c", dry_run=True
        )
        assert preview["message"].startswith("would retarget DST")
        assert get_entry(tmp_path, _MERGED_VA, "DST") == prior
        apply_updates = verify.apply_status_updates
        self._verify(monkeypatch, prefix_diffs=1)
        monkeypatch.setattr(verify, "apply_status_updates", apply_updates)
        monkeypatch.setattr("rebrew.cross_import.importer.source_flags", lambda *a, **k: "/O2 /Gd")
        result = ci.import_shared_function(
            dst, src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY, dst_file="f.c"
        )
        assert result["action"] == "skipped-unverified"
        assert get_entry(tmp_path, _MERGED_VA, "DST") == prior
        assert (src.reversed_dir / "f.c").read_bytes() == source

    def test_aligned_body_needs_no_padding(self, tmp_path: Path, monkeypatch) -> None:
        """A body ending on the boundary: the next function starts right there."""
        cfg_src, cfg_dst = self._cfgs(tmp_path, _merged_pe(b"\x55\x8b"))
        self._verify(monkeypatch, obj_size=64)
        res = ci.import_shared_function(cfg_dst, cfg_src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        assert res["action"] == "imported-shared"
        assert self._dst_sizes(cfg_dst, cfg_src.reversed_dir / "f.c") == (64, 64)

    def test_code_after_the_body_rejected(self, tmp_path: Path, monkeypatch) -> None:
        """No padding at the boundary: the entry's tail may be this function's code."""
        cfg_src, cfg_dst = self._cfgs(tmp_path, _merged_pe(b"\x55\x8b"))
        sizes = self._verify(monkeypatch)
        res = ci.import_shared_function(cfg_dst, cfg_src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        assert res["action"] == "skipped-unverified"
        assert res["status"] == "SIZE_MISMATCH"
        assert "(claim not recorded)" in res["message"]
        assert "destination already annotates" not in res["message"]
        assert sizes == [_MERGED_ENTRY]
        assert "DST" not in (cfg_src.reversed_dir / "f.c").read_text(encoding="utf-8")

    def test_prefix_diffs_rejected(self, tmp_path: Path, monkeypatch) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path, _merged_pe())
        sizes = self._verify(monkeypatch, prefix_diffs=1)
        res = ci.import_shared_function(cfg_dst, cfg_src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        assert res["action"] == "skipped-unverified"
        assert sizes == [_MERGED_ENTRY]

    def test_longer_body_rejected(self, tmp_path: Path, monkeypatch) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path, _merged_pe())
        sizes = self._verify(monkeypatch, obj_size=_MERGED_ENTRY + 16)
        res = ci.import_shared_function(cfg_dst, cfg_src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        assert res["action"] == "skipped-unverified"
        assert sizes == [_MERGED_ENTRY]

    def test_copy_import_sized_to_the_body(self, tmp_path: Path, monkeypatch) -> None:
        cfg_src, cfg_dst = self._cfgs(tmp_path, _merged_pe())
        cfg_dst.reversed_dir = tmp_path / "src_DST"
        cfg_dst.reversed_dir.mkdir()
        sizes = self._verify(monkeypatch)
        res = ci.import_function(cfg_dst, cfg_src, _MERGED_VA, A_F1, "f.c", _MERGED_ENTRY)
        assert res["action"] == "imported"
        assert "62-byte body" in res["message"]
        assert sizes == [_MERGED_ENTRY, _MERGED_BODY]
        assert self._dst_sizes(cfg_dst, cfg_dst.reversed_dir / "f.c") == (62, 62)


class TestSourceVA:
    """An evidenced donor disambiguates twins without bypassing matching."""

    def _setup(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        TestCLI()._project(tmp_path)
        monkeypatch.chdir(tmp_path)
        from rebrew.config import load_config

        source = load_config(tmp_path, target="SRC").reversed_dir
        source.mkdir(parents=True, exist_ok=True)
        for name, va in [("f1.c", A_F1), ("f2.c", A_F2)]:
            write_source(
                source / name,
                f"/* ADDRESS: SRC 0x{va:x} */\nint f(void) {{ return 0; }}\n",
                metadata_fields={f"SRC.0x{va:x}": {"kind": "FUNCTION"}},
            )
        _patch_matching(
            monkeypatch,
            "matched_source_bytes",
            lambda cfg, only_va=None: {va: F1 for va in (A_F1, A_F2) if only_va in (None, va)},
        )
        _patch_matching(monkeypatch, "unmatched_dest_bytes", lambda cfg, only_va=None: {B_F1: F1})
        _patch_matching(monkeypatch, "registry", lambda cfg: {})
        _patch_matching(monkeypatch, "sizeless_dest_vas", lambda cfg, only_va=None: ({}, []))
        monkeypatch.setattr(
            ci,
            "annotations_by_va",
            lambda cfg: {A_F1: ("EXACT", "f1.c"), A_F2: ("RELOC", "f2.c")},
        )

        def preview(*args: Any, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["dry_run"] is True
            return {
                "dst_va": f"0x{args[2]:08x}",
                "src_va": f"0x{args[3]:08x}",
                "score": None,
                "action": "would-import",
                "status": "",
                "filepath": args[4],
                "message": "",
            }

        monkeypatch.setattr(ci, "import_function", preview)
        monkeypatch.setattr(ci, "import_shared_function", preview)

    @pytest.mark.parametrize("shared", [False, True])
    @pytest.mark.parametrize("donor", [A_F1, A_F2])
    def test_selects_evidenced_twin_at_default_gap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shared: bool, donor: int
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._setup(tmp_path, monkeypatch)
        args = ["source", "import-related", "--from", "SRC", "--dry-run", "--json"]
        if shared:
            args.append("--shared")
        runner = CliRunner()
        ambiguous = runner.invoke(umbrella, args)
        assert ambiguous.exit_code == 0, ambiguous.output
        assert cli_payload(ambiguous)["results"][0]["action"] == "skipped"
        selected = runner.invoke(umbrella, [*args, "--va", hex(B_F1), "--source-va", hex(donor)])
        assert selected.exit_code == 0, selected.output
        row = cli_payload(selected)["results"][0]
        assert row["src_va"] == f"0x{donor:08x}"
        assert row["score"] == 100.0
        assert row["action"] == "would-import"
        assert row["src_file"] == ("f1.c" if donor == A_F1 else "f2.c")

    @pytest.mark.parametrize("source_va", ["bad-address", "0x409999"])
    def test_invalid_or_unmatched_donor_is_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source_va: str
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._setup(tmp_path, monkeypatch)
        result = CliRunner().invoke(
            umbrella,
            [
                "source",
                "import-related",
                "--from",
                "SRC",
                "--source-va",
                source_va,
                "--dry-run",
                "--json",
            ],
        )
        assert result.exit_code == 2, result.output
        payload = cli_payload(result)
        assert payload["code"] == 2
        if source_va == "bad-address":
            assert payload["error"] == "Invalid hex VA: 'bad-address'"
        else:
            assert payload["error"] == (
                f"source VA {source_va} is not an available EXACT/RELOC donor in target 'SRC'"
            )

    def test_explicit_donor_still_obeys_score_threshold(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._setup(tmp_path, monkeypatch)
        result = CliRunner().invoke(
            umbrella,
            [
                "source",
                "import-related",
                "--from",
                "SRC",
                "--source-va",
                hex(A_F1),
                "--min-score",
                "101",
                "--dry-run",
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["results"][0]["action"] == "skipped"

    @pytest.mark.parametrize(
        "extra",
        [["--min-score", "-1"], ["--min-gap", "-1"]],
    )
    def test_out_of_range_gate_is_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: list[str]
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._setup(tmp_path, monkeypatch)
        result = CliRunner().invoke(
            umbrella,
            ["source", "import-related", "--from", "SRC", *extra, "--dry-run", "--json"],
        )
        assert result.exit_code == 2, result.output
        assert cli_payload(result) == {
            "error": "--min-score and --min-gap must be finite numbers",
            "code": 2,
        }


class TestSameVaPreview:
    """The read-only same-VA byte preview at the CLI boundary."""

    def _project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            "[project]\nname = 'probe'\ndefault_target = 'DST'\n"
            "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
            "[targets.SRC]\nbinary = 'a.exe'\n"
            "[targets.DST]\nbinary = 'b.exe'\n",
            encoding="utf-8",
        )
        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        data = fixture.read_bytes()
        (tmp_path / "a.exe").write_bytes(data)
        (tmp_path / "b.exe").write_bytes(data)
        monkeypatch.chdir(tmp_path)

    def test_requires_va(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        _patch_matching(monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: F1})
        result = CliRunner().invoke(
            umbrella,
            ["source", "import-related", "--from", "SRC", "--same-va-preview", "--json"],
        )
        assert result.exit_code == 2, result.output
        assert cli_payload(result)["error"] == (
            "--same-va-preview requires --va (repeatable; one or more hex VAs)"
        )

    def test_exact_and_differ(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

        info = load_binary(tmp_path / "a.exe")
        raw = extract_bytes_at_va(info, A_F1, len(F1), trim_padding=False)
        assert raw is not None and len(raw) == len(F1)
        _patch_matching(monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: raw})
        result = CliRunner().invoke(
            umbrella,
            [
                "source",
                "import-related",
                "--from",
                "SRC",
                "--same-va-preview",
                "--va",
                hex(A_F1),
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["mode"] == "same-va-preview"
        assert payload["results"][0]["verdict"] == "exact"
        assert payload["inputs_digest"]

        differ = bytes([raw[0] ^ 0xFF]) + raw[1:]
        _patch_matching(
            monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {A_F1: differ}
        )
        result = CliRunner().invoke(
            umbrella,
            [
                "source",
                "import-related",
                "--from",
                "SRC",
                "--same-va-preview",
                "--va",
                hex(A_F1),
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["results"][0]["verdict"] == "differ"

    def test_reloc_equal(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import lief
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        # mini_pe.exe lacks base relocations: add HIGHLOW at image_base +
        # 0x1004, as tests/test_relocations.py does.
        binary = lief.PE.parse(tmp_path / "b.exe")
        assert binary is not None
        section = binary.get_section(".text")
        assert section is not None
        section.virtual_size = 16
        block = lief.PE.Relocation()
        block.virtual_address = 0x1000
        block.add_entry(lief.PE.RelocationEntry(4, lief.PE.RelocationEntry.BASE_TYPES.HIGHLOW))
        binary.add_relocation(block)
        binary.write(tmp_path / "b.exe")

        from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary
        from rebrew.formats.relocations import relocation_spans

        info = load_binary(tmp_path / "b.exe")
        spans = relocation_spans(info)
        assert spans and spans[0][1] == 4
        site_va, width = spans[0]
        base_va = info.image_base + 0x1000
        size = (site_va - base_va) + width
        assert size > width
        raw = extract_bytes_at_va(info, site_va, size, trim_padding=False)
        assert raw is not None and len(raw) == size
        donor = bytearray(raw)
        donor[:width] = b"\xde\xad\xbe\xef"
        _patch_matching(
            monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {site_va: bytes(donor)}
        )
        result = CliRunner().invoke(
            umbrella,
            [
                "source",
                "import-related",
                "--from",
                "SRC",
                "--same-va-preview",
                "--va",
                hex(site_va),
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        row = cli_payload(result)["results"][0]
        assert row["verdict"] == "reloc-equal", row
        assert row["reloc_offsets"]

    def test_unavailable_when_no_donor(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch)
        _patch_matching(monkeypatch, "matched_source_bytes", lambda cfg, only_va=None: {})
        result = CliRunner().invoke(
            umbrella,
            [
                "source",
                "import-related",
                "--from",
                "SRC",
                "--same-va-preview",
                "--va",
                hex(A_F1),
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["results"][0]["verdict"] == "unavailable"


class TestInteriorPreview:
    """The read-only interior-entry preview at the CLI boundary."""

    def _project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, code: bytes) -> None:
        (tmp_path / "rebrew-project.toml").write_text(
            "[project]\nname = 'probe'\ndefault_target = 'DST'\n"
            "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
            "[targets.SRC]\nbinary = 'a.exe'\n"
            "[targets.DST]\nbinary = 'b.exe'\n",
            encoding="utf-8",
        )
        data = make_pe(code)
        (tmp_path / "a.exe").write_bytes(data)
        (tmp_path / "b.exe").write_bytes(data)
        monkeypatch.chdir(tmp_path)

    def _inventory(self, tmp_path: Path, entries: list[dict[str, Any]]) -> None:
        import json

        for target in ("SRC", "DST"):
            rev = tmp_path / "src" / target
            rev.mkdir(parents=True, exist_ok=True)
            (rev / "function_structure.json").write_text(json.dumps(entries), encoding="utf-8")

    def test_requires_va(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        self._project(tmp_path, monkeypatch, F1)
        self._inventory(tmp_path, [{"va": A_F1, "size": len(F1), "name": "f1"}])
        result = CliRunner().invoke(
            umbrella,
            ["source", "import-related", "--from", "SRC", "--interior-preview", "--json"],
        )
        assert result.exit_code == 2, result.output
        assert cli_payload(result)["error"] == (
            "--interior-preview requires --va (repeatable; one or more hex VAs)"
        )

    def test_external_caller(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import struct

        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        # Head A_F1 spans 0x20; interior A_F1+0x10 has a prologue and is called
        # from 0x401030 (outside head).
        interior = A_F1 + 0x10
        call_site = A_F1 + 0x30
        rel = interior - (call_site + 5)
        caller = b"\xe8" + struct.pack("<i", rel) + b"\xc3"
        head_body = F1 + b"\x90" * (0x10 - len(F1))
        code = _place({0x00: head_body, 0x10: F3, 0x30: caller}, 0x40)
        self._project(tmp_path, monkeypatch, code)
        self._inventory(
            tmp_path,
            [
                {"va": A_F1, "size": 0x20, "name": "head"},
                {"va": call_site, "size": len(caller), "name": "caller"},
            ],
        )
        result = CliRunner().invoke(
            umbrella,
            [
                "source",
                "import-related",
                "--from",
                "SRC",
                "--interior-preview",
                "--va",
                hex(interior),
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["mode"] == "interior-preview"
        row = payload["results"][0]
        assert row["va"] == f"0x{interior:08x}"
        assert row["head_va"] == f"0x{A_F1:08x}"
        assert row["head_offset"] == 0x10
        assert row["head_end"] == f"0x{A_F1 + 0x20:08x}"
        assert row["external_callers"] == 1, row
        assert row["prologue"] is True, row
        assert payload["inputs_digest"]

    def test_no_external_caller(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app as umbrella

        interior = A_F1 + 0x04
        head_body = F1 + b"\x90" * (0x20 - len(F1))
        code = _place({0x00: head_body, 0x20: F3}, 0x30)
        self._project(tmp_path, monkeypatch, code)
        self._inventory(
            tmp_path,
            [
                {"va": A_F1, "size": 0x20, "name": "head"},
                {"va": A_F2, "size": len(F3), "name": "other"},
            ],
        )
        result = CliRunner().invoke(
            umbrella,
            [
                "source",
                "import-related",
                "--from",
                "SRC",
                "--interior-preview",
                "--va",
                hex(interior),
                "--json",
            ],
        )
        assert result.exit_code == 0, result.output
        row = cli_payload(result)["results"][0]
        assert row["head_va"] == f"0x{A_F1:08x}"
        assert row["head_offset"] == 0x04
        assert row["external_callers"] == 0, row
        assert row["prologue"] is False, row


class TestSameVaPreviewChunkSeams:
    """The differ-count lane in ``same_va_preview_rows`` is exact at seams.

    The mismatch count is a chunked big-int XOR over ``_COMPARE_CHUNK``
    bytes (``rebrew.cross_import.matching``); diffs landing on a seam or
    in the short tail must count exactly once against a scalar oracle.
    Shrink the chunk so seams land inside small bodies; under-counting
    one seam byte is the planted fault the compare must reject.
    """

    def test_differ_message_counts_every_byte_across_chunk_seams(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.cross_import.matching as matching

        chunk = 16
        monkeypatch.setattr(matching, "_COMPARE_CHUNK", chunk)

        def _flip(byte: int) -> int:
            return 0xFF if byte != 0xFF else 0xFE

        for size in (48, 2 * chunk + 1, 3 * chunk, 3 * chunk + 5):
            body = bytes((i % 251) + 1 for i in range(size))
            other = bytearray(body)
            diff_offs = sorted({0, chunk - 1, chunk, chunk + 1, 2 * chunk - 1, 2 * chunk, size - 1})
            for off in diff_offs:
                if 0 <= off < size:
                    other[off] = _flip(body[off])
            want = sum(1 for a, b in zip(body, other, strict=True) if a != b)

            src_bin = tmp_path / f"src{size}.exe"
            dst_bin = tmp_path / f"dst{size}.exe"
            src_bin.write_bytes(make_pe(body))
            dst_bin.write_bytes(make_pe(bytes(other)))
            cfg_src = SimpleNamespace(
                root=tmp_path,
                target_name="SRC",
                reversed_dir=tmp_path,
                metadata_dir=tmp_path,
                target_binary=src_bin,
                source_ext=".c",
                module="SRC",
                posix_style=False,
            )
            cfg_dst = SimpleNamespace(
                root=tmp_path,
                target_name="DST",
                reversed_dir=tmp_path,
                metadata_dir=tmp_path,
                target_binary=dst_bin,
                source_ext=".c",
                module="DST",
                posix_style=False,
            )
            _patch_matching(
                monkeypatch,
                "matched_source_bytes",
                lambda cfg, only_va=None, _b=body: {0x401000: _b},
            )
            rows, _digest = matching.same_va_preview_rows(
                cast("Any", cfg_src), cast("Any", cfg_dst), [0x401000]
            )
            assert rows[0]["verdict"] == "differ"
            assert rows[0]["message"] == f"{want} of {size} bytes differ at the same VA"
            assert rows[0]["message"] != f"{want - 1}/{size} byte(s) differ at the same VA"

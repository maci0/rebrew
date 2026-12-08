"""Tests for the rebrew library scan-signatures module -- pure-function helpers."""

from typing import ClassVar
lazy from pathlib import Path

import pytest
from cli_json import cli_payload

from rebrew.library.flirt import find_func_size, iter_match_offsets, load_signatures_for

# ---------------------------------------------------------------------------
# find_func_size
# ---------------------------------------------------------------------------


class TestFindFuncSize:
    """Tests for find_func_size() function boundary estimation."""

    def test_ret_c3(self) -> None:
        """Finds C3 (ret) and returns offset + 1."""
        code = b"\x55\x8b\xec\xc3"  # push ebp; mov ebp, esp; ret
        size = find_func_size(code, 0)
        assert size == 4  # 0..3 inclusive, ret at index 3

    def test_ret_c2_imm16(self) -> None:
        """Finds C2 xx xx (ret imm16) and returns offset + 3."""
        code = b"\x55\x8b\xec\xc2\x08\x00"  # push ebp; mov ebp, esp; ret 8
        size = find_func_size(code, 0)
        assert size == 6

    def test_offset_nonzero(self) -> None:
        """Works with non-zero start offset."""
        code = b"\xcc\xcc\x55\x8b\xec\xc3"  # padding, then push/mov/ret
        size = find_func_size(code, 2)
        assert size == 4

    def test_no_ret_returns_max_scan(self) -> None:
        """When no ret is found, returns max_scan length."""
        code = bytes(100)  # 100 zero bytes, no ret
        size = find_func_size(code, 0)
        assert size == 100

    def test_ret_c2_near_end(self) -> None:
        """A three-byte RET imm16 may end at the buffer boundary."""
        code = b"\x55\xc2\x04\x00"
        size = find_func_size(code, 0)
        assert size == 4

    def test_max_scan_capped_at_4096(self) -> None:
        """Max scan is capped at 4096 bytes."""
        code = bytes(8192)  # 8K of zeros
        size = find_func_size(code, 0)
        assert size == 4096

    def test_empty_at_offset(self) -> None:
        """When offset == len(code), max_scan is 0."""
        code = b"\xc3"
        size = find_func_size(code, 1)
        assert size == 0


class TestIterMatchOffsets:
    def test_too_small_returns_empty(self) -> None:
        assert list(iter_match_offsets(31, stride=16, min_window=32)) == []

    def test_exact_window_includes_zero(self) -> None:
        assert list(iter_match_offsets(32, stride=16, min_window=32)) == [0]

    def test_includes_final_valid_offset(self) -> None:
        assert list(iter_match_offsets(64, stride=16, min_window=32)) == [0, 16, 32]


# ---------------------------------------------------------------------------
# load_signatures_for
# ---------------------------------------------------------------------------


class TestLoadSignatures:
    """Tests for load_signatures_for() -- filesystem tests."""

    def test_empty_directory(self, tmp_path: Path) -> None:
        """Returns empty list when directory has no .sig/.pat files."""
        assert load_signatures_for([tmp_path]) == []

    @pytest.mark.parametrize(
        "index",
        [
            pytest.param("[]", id="array"),
            pytest.param("1", id="number"),
            pytest.param('{"files": []}', id="no-version"),
            pytest.param('{"schema_version": 3, "files": []}', id="files-array"),
        ],
    )
    def test_index_of_another_shape_is_refused(self, tmp_path: Path, index: str) -> None:
        """An ``index.json`` whose top level or ``files`` is not an object is refused,
        not read as no index: every file unfiltered is the load that does not fit in
        memory."""
        from rebrew.config import ConfigError
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        sig_dir = tmp_path / "sigs"
        sig_dir.mkdir()
        line = bytes_to_pat_line("_f", bytes(range(40)), set())
        (sig_dir / "lib.pat").write_text(line + "\n---\n", encoding="utf-8")
        (sig_dir / "index.json").write_text(index, encoding="utf-8")
        with pytest.raises(ConfigError, match="index"):
            load_signatures_for([sig_dir], "x86")


class TestSmallSectionGuard:
    """Edge cases for find_func_size with very small inputs."""

    def test_tiny_code_with_ret(self) -> None:
        """Even very small code should find a ret if present."""
        code = bytes([0xC3])  # just a ret
        size = find_func_size(code, 0)
        assert size == 1

    def test_empty_code(self) -> None:
        """Empty code (offset == len) should return 0."""
        code = b""
        size = find_func_size(code, 0)
        assert size == 0  # min(4096, 0) = 0


def _patch_flirt(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    matcher: object | None = None,
    raw_size: int = 64,
) -> None:
    from types import SimpleNamespace

    import rebrew.library.flirt as flirt_mod

    monkeypatch.setattr(
        flirt_mod,
        "require_config",
        lambda target=None, json_mode=False: SimpleNamespace(
            root=tmp_path, target_binary=tmp_path / "x.dll"
        ),
    )
    monkeypatch.setattr(flirt_mod, "load_signatures_for", lambda dirs, arch, **_kw: [object()])
    if matcher is None:
        matcher = SimpleNamespace(match=lambda data: [])
    monkeypatch.setattr(
        flirt_mod,
        "flirt",
        SimpleNamespace(compile=lambda s: matcher, parse_sig=lambda b: [], parse_pat=lambda b: []),
    )
    monkeypatch.setattr(
        flirt_mod,
        "load_binary",
        lambda p: SimpleNamespace(
            sections={".text": SimpleNamespace(va=0x1000, file_offset=0, raw_size=raw_size)},
            data=b"\xcc" * raw_size,
        ),
    )


class TestCliSurface:
    def test_help_lists_va_flag(self) -> None:
        """--va (single-function check) is part of the CLI contract."""
        from typer.testing import CliRunner

        from rebrew.library.flirt import app

        result = CliRunner().invoke(app, ["--help"])
        assert result.exit_code == 0
        assert "--va" in result.stdout

    def test_va_out_of_section_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod

        _patch_flirt(monkeypatch, tmp_path)
        result = CliRunner().invoke(flirt_mod.app, ["--va", "0x2000"])
        assert result.exit_code != 0
        assert "is in no code section" in result.output


class TestAmbiguousReporting:
    """--show-ambiguous keeps multi-candidate matches instead of dropping them."""

    def test_ambiguous_kept_with_flag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod

        class FakeMatch:
            names: ClassVar[list[tuple[str, str, int]]] = [
                ("_isalpha", "public", 0),
                ("_isupper", "public", 0),
                ("_islower", "public", 0),
                ("_isdigit", "public", 0),
            ]

        class FakeMatcher:
            def match(self, buf: bytes) -> list[object]:
                return [FakeMatch()]

        _patch_flirt(monkeypatch, tmp_path, matcher=FakeMatcher())
        result = CliRunner().invoke(flirt_mod.app, ["--show-ambiguous", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["match_count"] == 0  # all four are ambiguous
        assert data["skipped_ambiguous"] == 3
        assert len(data["ambiguous_matches"]) == 3
        first = data["ambiguous_matches"][0]
        # Sorted: python-flirt returns a match's signatures in no fixed order (D-engines8-043).
        assert first["names"] == ["_isalpha", "_isdigit", "_islower", "_isupper"]
        assert first["more"] is False

    def test_ambiguous_empty_without_flag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod

        class FakeMatch:
            names: ClassVar[list[tuple[str, str, int]]] = [
                ("_a", "public", 0),
                ("_b", "public", 0),
                ("_c", "public", 0),
                ("_d", "public", 0),
            ]

        class FakeMatcher:
            def match(self, buf: bytes) -> list[object]:
                return [FakeMatch()]

        _patch_flirt(monkeypatch, tmp_path, matcher=FakeMatcher())
        result = CliRunner().invoke(flirt_mod.app, ["--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["skipped_ambiguous"] == 3
        assert data["ambiguous_matches"] == []  # not collected by default

    def test_names_capped_at_report_limit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod

        class FakeMatch:
            names: ClassVar[list[tuple[str, str, int]]] = [
                (f"_fn{i}", "public", 0) for i in range(30)
            ]

        class FakeMatcher:
            def match(self, buf: bytes) -> list[object]:
                return [FakeMatch()]

        _patch_flirt(monkeypatch, tmp_path, matcher=FakeMatcher())
        result = CliRunner().invoke(flirt_mod.app, ["--show-ambiguous", "--json"])
        data = cli_payload(result)
        first = data["ambiguous_matches"][0]
        assert len(first["names"]) == flirt_mod._MAX_AMBIGUOUS_REPORT
        assert first["more"] is True


class TestSmallTextSectionSchema:
    """A tiny .text section must still emit the full JSON schema (the old
    early return used different keys and skipped the --va check entirely)."""

    def test_small_text_full_schema(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:

        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod

        _patch_flirt(monkeypatch, tmp_path, raw_size=16)
        result = CliRunner().invoke(flirt_mod.app, ["--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        for key in (
            "binary",
            "sig_dirs",
            "signature_count",
            "text_size",
            "min_size",
            "match_count",
            "skipped_ambiguous",
            "matches",
            "ambiguous_matches",
        ):
            assert key in data
        assert data["text_size"] == 16
        assert "warning" in data
        assert data["matches"] == []

    def test_small_text_va_check_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod

        _patch_flirt(monkeypatch, tmp_path, raw_size=16)
        # VA 0x1005 lies inside the tiny .text section, so the single-VA check runs.
        result = CliRunner().invoke(flirt_mod.app, ["--json", "--va", "0x1005"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["match_count"] == 0

    def test_small_text_va_out_of_section_still_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod

        _patch_flirt(monkeypatch, tmp_path, raw_size=16)
        result = CliRunner().invoke(flirt_mod.app, ["--va", "0x2000"])
        assert result.exit_code != 0
        assert "is in no code section" in result.output


class TestMultiSectionScan:
    """Every executable section is scanned, not only `.text`.

    Linkers with -ffunction-sections leave `.text` nearly empty (U-Boot's own
    `.text` is 376 of its 489 KB of code), so a `.text`-only scan identifies
    almost nothing.  `is_code` comes from the ELF loader.
    """

    def _setup(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace

        import rebrew.library.flirt as flirt_mod

        monkeypatch.setattr(
            flirt_mod,
            "require_config",
            lambda target=None, json_mode=False: SimpleNamespace(
                root=tmp_path, target_binary=tmp_path / "x"
            ),
        )
        monkeypatch.setattr(flirt_mod, "load_signatures_for", lambda dirs, arch, **_kw: [object()])
        monkeypatch.setattr(
            flirt_mod,
            "flirt",
            SimpleNamespace(
                compile=lambda s: _FakeMatcher(),
                parse_sig=lambda b: [],
                parse_pat=lambda b: [],
            ),
        )
        monkeypatch.setattr(
            flirt_mod,
            "load_binary",
            lambda p: SimpleNamespace(
                sections={
                    ".text": SimpleNamespace(va=0x1000, file_offset=0, raw_size=64, is_code=True),
                    ".text_rest": SimpleNamespace(
                        va=0x2000, file_offset=64, raw_size=128, is_code=True
                    ),
                    ".rodata": SimpleNamespace(
                        va=0x3000, file_offset=192, raw_size=64, is_code=False
                    ),
                },
                data=b"A" * 64 + b"B" * 128 + b"C" * 64,
            ),
        )

    def test_matches_from_every_code_section(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod

        self._setup(tmp_path, monkeypatch)
        result = CliRunner().invoke(flirt_mod.app, ["--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        names = {n for m in data["matches"] for n in m["names"]}
        assert "fn_A" in names  # .text
        assert "fn_B" in names  # .text_rest
        assert "fn_C" not in names  # .rodata is data, never scanned
        assert data["text_size"] == 192  # 64 + 128, data section excluded
        vas = {m["va"] for m in data["matches"]}
        assert any(int(v, 16) >= 0x2000 for v in vas)  # .text_rest was scanned

    def test_va_probe_finds_the_containing_section(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from typer.testing import CliRunner

        import rebrew.library.flirt as flirt_mod

        self._setup(tmp_path, monkeypatch)
        result = CliRunner().invoke(flirt_mod.app, ["--json", "--va", "0x2000"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert {n for m in data["matches"] for n in m["names"]} == {"fn_B"}


class TestMissingFlirtBinding:
    """A skipped python-flirt source build must degrade, not AttributeError."""

    def test_parse_and_compile_raise_signature_file_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.library.flirt as flirt_mod
        from rebrew.library.flirt import (
            SignatureFileError,
            compile_signatures,
            parse_signature_file,
        )

        monkeypatch.setattr(flirt_mod, "flirt", None)
        sig = tmp_path / "x.pat"
        sig.write_text("x", encoding="utf-8")
        with pytest.raises(SignatureFileError, match="python-flirt is not installed"):
            parse_signature_file(sig)
        with pytest.raises(SignatureFileError, match="python-flirt is not installed"):
            compile_signatures([])


class _FakeMatch:
    def __init__(self, name: str) -> None:
        self.names = [(name, "public", 0)]


class _FakeMatcher:
    """Names the match after the section marker byte it was handed."""

    def match(self, buf: bytes) -> list[object]:
        if not buf:
            return []
        return [_FakeMatch(f"fn_{chr(buf[0])}")]

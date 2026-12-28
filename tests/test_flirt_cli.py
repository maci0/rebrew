"""CLI tests for rebrew library scan-signatures — main() with stubbed signature loading."""

from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from bin_util import DOS_CODE_BYTES, DOS_LIB_FUNC, DOS_LIB_FUNC_OFFSET, make_linked_dos_program
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.library.flirt import app


def _cfg(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
        root=tmp_path,
        target_binary=tmp_path / "x.dll",
        reversed_dir=tmp_path / "src",
    )


def _patch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    sigs: list | None = None,
    text_bytes: bytes = b"\x90" * 0x200,
    sections: dict | None = None,
) -> SimpleNamespace:
    cfg = _cfg(tmp_path)
    (tmp_path / "x.dll").write_bytes(b"MZ" + b"\x00" * 100)
    monkeypatch.setattr("rebrew.library.flirt.require_config", lambda **kw: cfg)
    monkeypatch.setattr(
        "rebrew.library.flirt.load_signatures_for",
        lambda dirs, arch, **_kw: sigs if sigs is not None else [],
    )

    class _EmptyMatcher:
        def match(self, data):
            return []

    monkeypatch.setattr("rebrew.library.flirt.flirt.compile", lambda sigs: _EmptyMatcher())
    monkeypatch.setattr(
        "rebrew.library.flirt.load_binary",
        lambda p: SimpleNamespace(
            data=text_bytes,
            sections=sections
            if sections is not None
            else {
                ".text": SimpleNamespace(
                    file_offset=0, size=len(text_bytes), raw_size=len(text_bytes), va=0x1000
                )
            },
        ),
    )
    return cfg


class TestFlirtCli:
    def test_signatures_that_do_not_compile_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import struct

        import flirt

        compile_ = flirt.compile
        name = b"probe"
        header = b"IDASGN" + struct.pack("<BBIHHHHH", 10, 0, 0xFFFF, 0xFFFF, 0xFFFF, 0, 1, 0)
        header += bytes(12) + struct.pack("<BH", len(name), 0) + struct.pack("<IHH", 1, 32, 0)
        # A zero body parses as one signature with an empty pattern.
        _patch(tmp_path, monkeypatch, sigs=flirt.parse_sig(header + name + bytes(64)))
        monkeypatch.setattr("rebrew.library.flirt.flirt.compile", compile_)
        result = CliRunner().invoke(app, ["--json", str(tmp_path)])
        assert result.exit_code == 2, result.output
        assert cli_payload(result)["error"] == ("the signatures do not compile into a matcher")

    def test_no_signatures_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(tmp_path, monkeypatch, sigs=[])
        result = CliRunner().invoke(app, ["--json", str(tmp_path)])
        assert result.exit_code != 0
        assert "No signatures loaded" in result.output

    def test_a_directory_without_signature_files_is_one_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _patch(tmp_path, monkeypatch)
        empty = tmp_path / "sigs"
        empty.mkdir()
        result = CliRunner().invoke(app, [str(empty)], env={"COLUMNS": "400"})
        assert result.exit_code == 2
        assert "error: no signature file for this binary in " in result.output
        assert "hint: Set REBREW_FLIRT_SIGS_DIR" in result.output
        assert "No signatures loaded" not in result.output

    def test_no_text_section_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(
            tmp_path,
            monkeypatch,
            sigs=["sig1"],
            sections={"__DATA": SimpleNamespace(file_offset=0, size=4, raw_size=4, va=0x2000)},
        )
        result = CliRunner().invoke(app, ["--json", str(tmp_path)])
        assert result.exit_code != 0
        assert "Could not find .text section" in result.output

    def test_tiny_text_warning(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(tmp_path, monkeypatch, sigs=["sig1"], text_bytes=b"\x90" * 16)
        result = CliRunner().invoke(app, ["--json", str(tmp_path)])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["matches"] == []
        assert "too small" in data["warning"]

    def test_matches_found(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        class _M:
            def __init__(self, names) -> None:
                self.names = names

        class _Matcher:
            def match(self, data):
                return [_M([("printf", 0, 0)])]

        # 0x40 bytes of ret-stubs: each C3 ends a 1-byte function at stride.
        _patch(tmp_path, monkeypatch, sigs=["sig1"], text_bytes=b"\x90" * 0x10 + b"\xc3" * 0x30)
        monkeypatch.setattr("rebrew.library.flirt.flirt.compile", lambda sigs: _Matcher())
        result = CliRunner().invoke(app, ["--json", str(tmp_path)])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["match_count"] == 1
        assert data["matches"][0]["names"] == ["printf"]

    def test_ambiguous_skipped(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        class _M:
            def __init__(self, names) -> None:
                self.names = names

        class _Matcher:
            def match(self, data):
                names = [(f"fn{i}", 0, 0) for i in range(10)]
                return [_M(names)]

        _patch(tmp_path, monkeypatch, sigs=["sig1"], text_bytes=b"\x90" * 0x10 + b"\xc3" * 0x30)
        monkeypatch.setattr("rebrew.library.flirt.flirt.compile", lambda sigs: _Matcher())
        result = CliRunner().invoke(app, ["--json", str(tmp_path)])
        assert result.exit_code == 0
        data = cli_payload(result)
        # 10 names > _MAX_AMBIGUOUS → skipped.
        assert data["match_count"] == 0
        assert data["skipped_ambiguous"] == 3

    @pytest.mark.parametrize("show_ambiguous", [False, True])
    def test_broad_signature_name_dedup_is_linear(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, show_ambiguous: bool
    ) -> None:
        class CountedName(str):
            __slots__ = ()
            comparisons = 0
            __hash__ = str.__hash__

            def __eq__(self, other: object) -> bool:
                type(self).comparisons += 1
                return str.__eq__(self, other)

        labels = [CountedName(f"candidate_{i}") for i in range(2000)]

        class Matcher:
            def match(self, data):
                return [
                    SimpleNamespace(names=[("", 0, 0)] + [(n, 0, 0) for n in labels[:1000]]),
                    SimpleNamespace(names=[(n, 0, 0) for n in labels]),
                ]

        _patch(tmp_path, monkeypatch, sigs=["sig1"], text_bytes=b"\x90" * 32)
        monkeypatch.setattr("rebrew.library.flirt.flirt.compile", lambda sigs: Matcher())
        args = ["--json"]
        if show_ambiguous:
            args.append("--show-ambiguous")
        args.append(str(tmp_path))
        result = CliRunner().invoke(app, args)
        comparisons = CountedName.comparisons
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["match_count"] == 0
        assert data["skipped_ambiguous"] == 1
        if show_ambiguous:
            from rebrew.library.flirt import _MAX_AMBIGUOUS_REPORT

            assert data["ambiguous_matches"] == [
                {
                    "va": "0x00001000",
                    "size": 32,
                    # Sorted: a match's signatures come in no fixed order (D-engines8-043).
                    "names": sorted(str(n) for n in labels)[:_MAX_AMBIGUOUS_REPORT],
                    "more": True,
                }
            ]
        else:
            assert data["ambiguous_matches"] == []
        assert comparisons < len(labels) * 4


class TestZeroFill:
    def test_a_zero_lead_signature_is_not_reported_on_zero_fill(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import flirt

        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        zero_fragment = "0" * 64 + " 00 0000 0020 :0000 _fragment"
        library = bytes_to_pat_line("_libfunc", DOS_LIB_FUNC, set())
        sigs = flirt.parse_pat(f"{zero_fragment}\n{library}\n---\n")
        text = bytes(0x40) + DOS_LIB_FUNC.ljust(0x40, b"\x90") + bytes(0x40)
        compile_ = flirt.compile
        _patch(tmp_path, monkeypatch, sigs=sigs, text_bytes=text)
        monkeypatch.setattr("rebrew.library.flirt.flirt.compile", compile_)
        result = CliRunner().invoke(app, ["--json", "--min-size", "0", str(tmp_path)])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert [(m["va"], m["names"]) for m in data["matches"]] == [("0x00001040", ["_libfunc"])]
        assert data["skipped_zero_fill"] == 6

    def test_a_short_zero_lead_at_the_end_of_zero_fill_is_skipped(self) -> None:
        """`COPYLZFILE`'s lead is 16 zero bytes: where a zero run ends, its window reaches code."""
        import flirt

        from rebrew.library.flirt import match_text
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        short = bytes_to_pat_line("COPYLZFILE", bytes(16), set())
        matcher = flirt.compile(flirt.parse_pat(f"{short}\n---\n"))
        zero_fill: list[int] = []
        code = bytes(0x40) + b"\x90" * 0x40
        assert match_text(matcher, code, 0x1000, stride=16, zero_fill=zero_fill) == []
        assert zero_fill == [0x1000, 0x1010, 0x1020, 0x1030]

    def test_identify_does_not_name_zero_fill(self) -> None:
        import flirt

        from rebrew.library.flirt import match_text

        matcher = flirt.compile(flirt.parse_pat("0" * 64 + " 00 0000 0020 :0000 _fragment\n---\n"))
        assert match_text(matcher, bytes(0x100), 0x1000) == []


class TestUnstatedArchitecture:
    """A checkout file whose index states no architecture loads only on request, marked."""

    def _checkout(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        import json

        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        sigs = tmp_path / "recondb" / "sigs"
        sigs.mkdir(parents=True)
        binary = make_linked_dos_program(sigs)
        wrong = bytes_to_pat_line("_wrong", DOS_LIB_FUNC, set())
        (sigs / "other.pat").write_text(f"{wrong}\n---\n", encoding="utf-8")
        index = {"schema_version": 3, "files": {"lib.pat": {"arch": "x86"}, "other.pat": {}}}
        (sigs / "index.json").write_text(json.dumps(index), encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path, target_binary=binary)
        monkeypatch.setattr("rebrew.library.flirt.require_config", lambda **kw: cfg)
        return tmp_path / "recondb"

    def test_is_left_out_and_counted_by_default(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        repo = self._checkout(tmp_path, monkeypatch)
        result = CliRunner().invoke(app, ["--json", str(repo)])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert [(m["va"], m["names"]) for m in data["matches"]] == [
            (f"0x{DOS_LIB_FUNC_OFFSET:08x}", ["_libfunc"])
        ]
        assert data["skipped_unknown_architecture"] == 1

    def test_loads_on_request_with_each_match_marked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        repo = self._checkout(tmp_path, monkeypatch)
        result = CliRunner().invoke(app, ["--json", "--with-unknown-arch", str(repo)])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        va = f"0x{DOS_LIB_FUNC_OFFSET:08x}"
        assert [
            (m["va"], m["names"], m.get("signature_file"), m.get("architecture_not_stated"))
            for m in data["matches"]
        ] == [(va, ["_libfunc"], None, None), (va, ["_wrong"], "other.pat", True)]
        assert data["skipped_unknown_architecture"] == 0


class TestDosProgram:
    def test_finds_an_unaligned_function_and_skips_the_data_segment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        binary = make_linked_dos_program(tmp_path / "sigs")
        cfg = SimpleNamespace(root=tmp_path, target_binary=binary)
        monkeypatch.setattr("rebrew.library.flirt.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["--json", str(tmp_path / "sigs")])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["matches"] == [
            {
                "va": f"0x{DOS_LIB_FUNC_OFFSET:08x}",
                "size": len(DOS_LIB_FUNC),
                "names": ["_libfunc"],
            }
        ]
        assert data["text_size"] == DOS_CODE_BYTES

    def test_a_sibling_pattern_of_the_same_name_inside_the_lead_is_not_a_second_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.library.gen_flirt_pat import bytes_to_pat_line

        binary = make_linked_dos_program(tmp_path / "sigs")
        # Another memory model's pattern of the same function, matching 4 bytes in.
        sibling = bytes_to_pat_line("_libfunc", DOS_LIB_FUNC[4:], set())
        (tmp_path / "sigs" / "sibling.pat").write_text(f"{sibling}\n---\n", encoding="utf-8")
        cfg = SimpleNamespace(root=tmp_path, target_binary=binary)
        monkeypatch.setattr("rebrew.library.flirt.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["--json", "--min-size", "0", str(tmp_path / "sigs")])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert [m["va"] for m in data["matches"]] == [f"0x{DOS_LIB_FUNC_OFFSET:08x}"]
        assert data["skipped_same_name_overlap"] == 1

    def test_scans_at_most_a_loadable_module_of_a_header_at_its_maximum(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from bin_util import make_mz

        from rebrew.formats.binary_loader import MZ_LOAD_MODULE_MAX

        binary = make_linked_dos_program(tmp_path / "sigs")
        # The header's largest page count, one span the entry point proves code.
        image = bytearray(b"\x90" * (0xFFFF * 512 - 64))
        for at in (0x101, MZ_LOAD_MODULE_MAX + 0x101):
            image[at : at + len(DOS_LIB_FUNC)] = DOS_LIB_FUNC
        binary.write_bytes(make_mz(bytes(image), []))
        cfg = SimpleNamespace(root=tmp_path, target_binary=binary)
        monkeypatch.setattr("rebrew.library.flirt.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["--json", str(tmp_path / "sigs")])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert [m["va"] for m in data["matches"]] == ["0x00000101"]
        assert data["text_size"] == MZ_LOAD_MODULE_MAX


class TestFlirtSigsDirEnv:
    def test_missing_env_dir_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _patch(tmp_path, monkeypatch, sigs=[object()])
        monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", str(tmp_path / "typo"))
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code != 0
        assert "REBREW_FLIRT_SIGS_DIR" in cli_payload(result)["error"]


class TestFlirtInit:
    def test_copies_repo_sigs(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.library.flirt import _init_project_sigs

        repo = tmp_path / "repo"
        repo.mkdir()
        (repo / "a.pat").write_bytes(b"---\n")
        (repo / "b.sig").write_bytes(b"---\n")
        monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", str(repo))
        cfg = _cfg(tmp_path)

        _init_project_sigs(cfg, False)
        assert (tmp_path / "flirt_sigs" / "a.pat").exists()
        assert (tmp_path / "flirt_sigs" / "b.sig").exists()

        # Idempotent: existing files never overwritten.
        (tmp_path / "flirt_sigs" / "a.pat").write_bytes(b"custom")
        _init_project_sigs(cfg, False)
        assert (tmp_path / "flirt_sigs" / "a.pat").read_bytes() == b"custom"

    def test_missing_repo_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import typer

        from rebrew.library.flirt import _init_project_sigs

        monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", str(tmp_path / "nope"))
        with pytest.raises(typer.Exit):
            _init_project_sigs(_cfg(tmp_path), False)


class TestSignatureSetup:
    @pytest.mark.parametrize("matched_only", [False, True])
    def test_explicit_setup_copies_signatures_and_preserves_project_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, matched_only: bool
    ) -> None:

        from rebrew.app.main import app as umbrella
        from rebrew.library import flirt as module

        repo = tmp_path / "shared"
        repo.mkdir()
        (repo / "crt.sig").write_bytes(b"shared-crt")
        (repo / "other.sig").write_bytes(b"shared-other")
        dest = tmp_path / "flirt_sigs"
        dest.mkdir()
        (dest / "crt.sig").write_bytes(b"project-crt")
        monkeypatch.setattr(module, "require_config", lambda **kw: SimpleNamespace(root=tmp_path))
        monkeypatch.setattr(module, "_flirt_sigs_repo", lambda: repo)
        monkeypatch.setattr(module, "_detect_crt_linkage", lambda cfg: "static")
        monkeypatch.setattr(module, "_matched_sig_names", lambda linkage: {"crt.sig"})
        args = ["library", "init-signatures", "--json"]
        if matched_only:
            args.append("--matched-only")
        result = CliRunner().invoke(umbrella, args)
        assert result.exit_code == 0, result.output
        assert (dest / "crt.sig").read_bytes() == b"project-crt"
        assert (dest / "other.sig").exists() is not matched_only
        data = cli_payload(result)
        assert data["copied"] == (0 if matched_only else 1)
        assert data["linkage"] == ("static" if matched_only else "")

    def test_crt_linkage_failure_warns_not_debug_only(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A detection failure must warn, not vanish at DEBUG.

        ``""`` is also the legitimate no-CRT answer; a DEBUG-only record
        left a broken detector indistinguishable from a CRT-less binary,
        keeping every CRT-ish signature with no operator-visible reason.
        """
        import logging

        import rebrew.toolchain_detect as td
        from rebrew.library.flirt import _detect_crt_linkage

        # A missing binary is handled inside detect_toolchain (string-evidence
        # fallback, already WARNING there); force the unexpected-raise path
        # this handler owns so the test pins its level, not the detector's.
        def _boom(_path: Path) -> None:
            raise RuntimeError("detector exploded")

        cfg = SimpleNamespace(target_binary=tmp_path / "absent.dll")
        monkeypatch.setattr(td, "detect_toolchain", _boom)
        with caplog.at_level(logging.WARNING, logger="rebrew.library.flirt"):
            assert _detect_crt_linkage(cfg) == ""
        assert any("CRT linkage detection failed" in r.message for r in caplog.records)

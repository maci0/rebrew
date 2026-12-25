"""Tests for ``rebrew.text_audit`` and .text placement against source anchors.

The link pipeline is faked at ``rebrew.data.layout`` (link objects +
per-object symbol offsets) to test placement arithmetic: per-TU .text
contributions accumulate in link order onto the built ``.text`` base VA, and
each computed VA is compared with its marker. The export fallback runs against
a real LIEF-parseable minimal PE from ``bin_util``.
"""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from bin_util import make_coff_obj, make_pe
from cli_json import cli_payload
from source_util import SourceFixture, write_source
from typer.testing import CliRunner

FAKE_TEXT_VA = 0x1000

_TOML = """\
[project]
default_target = "game"

[targets.game]
binary = "game.exe"
module = "GAME"
reversed_dir = "src"
[compiler]
profile = "msvc-6.0"
command = "cl"
cflags = "/O2"
"""

_TWO_FUNCS_C = SourceFixture(
    "/* ADDRESS: GAME 0x00001000 */\n\nint alpha(void) { return 1; }\n",
    {"GAME.0x00001000": {"kind": "FUNCTION"}},
)

_TWO_FILES_B = SourceFixture(
    "/* ADDRESS: GAME 0x00001020 */\n\nint beta(void) { return 2; }\n",
    {"GAME.0x00001020": {"kind": "FUNCTION"}},
)


def _project(tmp_path: Path, sources: dict[str, str] | None = None) -> Path:
    write_source(tmp_path / "rebrew-project.toml", _TOML, encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    for name, text in (sources or {"a.c": _TWO_FUNCS_C}).items():
        write_source(src / name, text, encoding="utf-8")
    (tmp_path / "build").mkdir(exist_ok=True)
    return tmp_path


def _patch_layout(
    monkeypatch: pytest.MonkeyPatch,
    *,
    text_base: int = FAKE_TEXT_VA,
    objects: list[tuple[int, dict[str, int]]] | None = None,
    fail: Exception | None = None,
) -> None:
    import rebrew.data.layout as dl
    import rebrew.text_audit as ta

    monkeypatch.setattr(ta, "built_text_va", lambda _dll: text_base)
    if fail is not None:
        monkeypatch.setattr(
            dl, "link_objects", lambda _root, _target=None: (_ for _ in ()).throw(fail)
        )
        return

    objs = [Path(f"/fake/obj{i}.obj") for i in range(len(objects or []))]

    def _offsets(obj: Path) -> tuple[int, dict[str, int]]:
        index = int(str(obj).removeprefix("/fake/obj").removesuffix(".obj"))
        assert objects is not None
        return objects[index]

    monkeypatch.setattr(dl, "link_objects", lambda _root, _target=None: objs)
    monkeypatch.setattr(dl, "obj_text_symbol_offsets", _offsets)


def _export_pe(path: Path, names: list[str]) -> Path:
    """Minimal PE with an export table naming *names* at sequential RVAs."""
    code = b"\xc3" * 64
    text_va = 0x1000
    base = text_va + len(code)
    n = len(names)
    ftab, ntab, otab = 40, 40 + 4 * n, 40 + 8 * n
    strs = otab + 2 * n
    blob = bytearray(struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, 0, 1, n, n, 0, 0, 0))
    rvas = [text_va + 4 * i for i in range(n)]
    for r in rvas:
        blob += struct.pack("<I", r)
    cur = strs
    name_rvas = []
    for nm in names:
        name_rvas.append(base + cur)
        cur += len(nm) + 1
    for r in name_rvas:
        blob += struct.pack("<I", r)
    for i in range(n):
        blob += struct.pack("<H", i)
    for nm in names:
        blob += nm.encode("ascii") + b"\x00"
    dll_name_rva = base + len(blob)
    blob += b"game.dll\x00"
    struct.pack_into("<I", blob, 12, dll_name_rva)
    struct.pack_into("<I", blob, 28, base + ftab)
    struct.pack_into("<I", blob, 32, base + ntab)
    struct.pack_into("<I", blob, 36, base + otab)
    raw = bytearray(make_pe(code))
    off = 0x200 + len(code)  # .text raw data starts at file offset 0x200
    raw[off : off + len(bytes(blob))] = bytes(blob)
    lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    struct.pack_into("<II", raw, lfanew + 24 + 0x60, base, len(blob))
    path.write_bytes(bytes(raw))
    return path


class TestTextAuditCli:
    @pytest.mark.parametrize("marker", ["DATA", "GLOBAL", "STRING", "VTABLE"])
    def test_function_inventory_excludes_data_markers(self, tmp_path: Path, marker: str) -> None:
        from rebrew.config import load_config
        from rebrew.verify.hash import expected_text_functions

        _project(
            tmp_path,
            {
                "code.c": (
                    SourceFixture(
                        "/* ADDRESS: GAME 0x00001000 */\nint actual(void) { return 1; }\n/* ADDRESS: GAME 0x00001010 */\nint library(void) { return 2; }\n/* ADDRESS: GAME 0x00001020 */\nint stub(void) { return 0; }\n",
                        {
                            "GAME.0x00001000": {"kind": "FUNCTION"},
                            "GAME.0x00001010": {"kind": "LIBRARY"},
                            "GAME.0x00001020": {"kind": "STUB"},
                        },
                    )
                ),
                "data.c": SourceFixture(
                    "/* ADDRESS: GAME 0x00002000 */\nint value = 7;\n",
                    {"GAME.0x00002000": {"kind": marker}},
                ),
            },
        )
        assert expected_text_functions(load_config(tmp_path)) == {
            "actual": 0x1000,
            "library": 0x1010,
            "stub": 0x1020,
        }

    def test_missing_built_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path))
        # Wide terminal: Rich wraps at a per-environment width (e.g. under
        # pytest-xdist) and can split the path with an unrejoinable space.
        monkeypatch.setenv("COLUMNS", "200")
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 2
        assert "build/game" in result.output
        assert "not found" in result.output

    def test_custom_built_path_honored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.text_audit as ta
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path))
        (tmp_path / "build" / "other.dll").write_bytes(b"MZ")
        _patch_layout(monkeypatch, objects=[(16, {"alpha": 0})])
        seen: list[Path] = []

        def _capture(root: Path, binary: Path) -> dict[str, int]:
            seen.append(binary)
            return {"alpha": FAKE_TEXT_VA}

        monkeypatch.setattr(ta, "collect_actual_vas", _capture)
        result = CliRunner().invoke(app, ["--built", "build/other.dll", "--json"])
        assert result.exit_code == 0, result.output
        assert seen == [tmp_path / "build" / "other.dll"]

    def test_all_correct_reports_zero_misplaced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C, "b.c": _TWO_FILES_B}))
        (tmp_path / "build" / "game").write_bytes(b"MZ")
        # alpha at base+0 of TU#1; beta at offset 0 of TU#2 → base + 0x20.
        _patch_layout(monkeypatch, objects=[(0x20, {"alpha": 0}), (0x20, {"beta": 0})])
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["functions"] == 2
        assert payload["found"] == 2
        assert payload["correct"] == 2
        assert payload["misplaced"] == 0
        assert payload["missing"] == 0

    def test_misplaced_function_exits_mismatch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C, "b.c": _TWO_FILES_B}))
        (tmp_path / "build" / "game").write_bytes(b"MZ")
        # beta lands at base+0x10 instead of the marked 0x1020.
        _patch_layout(monkeypatch, objects=[(0x10, {"alpha": 0}), (0x20, {"beta": 0})])
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 1
        payload = cli_payload(result)
        assert payload["correct"] == 1
        assert payload["misplaced"] == 1
        assert payload["missing"] == 0
        assert payload["misplaced_list"] == [
            {
                "symbol": "beta",
                "status": "MISPLACED",
                "expected": "0x1020",
                "actual": "0x1010",
                "delta": -16,
            }
        ]
        assert payload["offset"] == 0
        assert payload["truncated"] is False

    def test_json_limit_reports_truncation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A page of misplaced functions names the remainder instead of dropping it."""
        from rebrew.text_audit import app

        gamma = SourceFixture(
            "/* ADDRESS: GAME 0x00001040 */\n\nint gamma(void) { return 3; }\n",
            {"GAME.0x00001040": {"kind": "FUNCTION"}},
        )
        monkeypatch.chdir(
            _project(tmp_path, {"a.c": _TWO_FUNCS_C, "b.c": _TWO_FILES_B, "c.c": gamma})
        )
        (tmp_path / "build" / "game").write_bytes(b"MZ")
        # Both later functions land short of their marked VAs.
        _patch_layout(
            monkeypatch,
            objects=[(0x10, {"alpha": 0}), (0x10, {"beta": 0}), (0x10, {"gamma": 0})],
        )
        result = CliRunner().invoke(app, ["--json", "--limit", "1"])
        assert result.exit_code == 1
        payload = cli_payload(result)
        assert payload["misplaced"] == 2
        assert len(payload["misplaced_list"]) == 1
        assert payload["offset"] == 0
        assert payload["limit"] == 1
        assert payload["truncated"] is True

        rest = CliRunner().invoke(app, ["--json", "--limit", "1", "--offset", "1"])
        assert rest.exit_code == 1
        page = cli_payload(rest)
        assert len(page["misplaced_list"]) == 1
        assert page["truncated"] is False
        assert page["misplaced_list"][0]["symbol"] != payload["misplaced_list"][0]["symbol"]

    def test_terminal_output_lists_misplaced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C, "b.c": _TWO_FILES_B}))
        (tmp_path / "build" / "game").write_bytes(b"MZ")
        _patch_layout(monkeypatch, objects=[(0x10, {"alpha": 0}), (0x20, {"beta": 0})])
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 1
        assert "correct-VA: 1" in result.output
        assert "misplaced: 1" in result.output
        assert "beta" in result.output
        assert "exp 0x00001020" in result.output
        assert "our 0x00001010" in result.output

    def test_missing_function_reported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C, "b.c": _TWO_FILES_B}))
        (tmp_path / "build" / "game").write_bytes(b"MZ")
        # beta has no .text symbol in the build: MISSING, not misplaced.
        _patch_layout(monkeypatch, objects=[(0x20, {"alpha": 0})])
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 1
        payload = cli_payload(result)
        assert payload["missing"] == 1
        assert payload["misplaced"] == 0
        assert payload["misplaced_list"][0]["status"] == "MISSING"

    def test_sibling_map_in_other_build_directory_precedes_objects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.data.layout as dl
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C, "b.c": _TWO_FILES_B}))
        built = tmp_path / "isolated" / "game.exe"
        built.parent.mkdir()
        built.write_bytes(make_pe(b"\xc3"))
        built.with_suffix(".map").write_text(
            " 0001:00000000 _alpha 00001000 f first.obj\n"
            " 0001:00000020 _beta 00001020 f second.obj\n"
            " 0002:00000000 _data 00002000 first.obj\n"
        )

        def refuse_objects(_root: Path) -> list[Path]:
            raise AssertionError("Map placement takes precedence over the object walk")

        monkeypatch.setattr(dl, "link_objects", refuse_objects)
        result = CliRunner().invoke(app, ["--built", str(built), "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert (payload["found"], payload["correct"], payload["missing"]) == (2, 2, 0)

    @pytest.mark.parametrize("map_rows", ["", " 0001:00000010 _alpha 00001010 f first.obj\n"])
    def test_map_missing_or_displaced_does_not_fall_back_to_matching_objects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, map_rows: str
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path))
        built = tmp_path / "build" / "game.exe"
        built.write_bytes(make_pe(b"\xc3"))
        built.with_suffix(".map").write_text(map_rows)
        _patch_layout(monkeypatch, objects=[(16, {"alpha": 0})])
        result = CliRunner().invoke(app, ["--built", str(built), "--json"])
        assert result.exit_code == 1, result.output
        payload = cli_payload(result)
        assert payload["correct"] == 0
        assert payload["missing"] + payload["misplaced"] == 1

    def test_all_missing_without_map_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path))
        (tmp_path / "build" / "game").write_bytes(make_pe(b"\xc3"))
        _patch_layout(monkeypatch, fail=FileNotFoundError("no objects"))
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 1, result.output
        payload = cli_payload(result)
        assert (payload["found"], payload["missing"]) == (0, 1)

    def test_sibling_map_does_not_hide_invalid_built_image(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path))
        built = tmp_path / "build" / "game.exe"
        built.write_bytes(b"MZ")
        built.with_suffix(".map").write_text(" 0001:00000000 _alpha 00001000 f first.obj\n")
        result = CliRunner().invoke(app, ["--built", str(built), "--json"])
        assert result.exit_code == 2, result.output
        assert "cannot read the build's .text layout" in result.output

    def test_objdump_failure_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path))
        (tmp_path / "build" / "game").write_bytes(b"MZ")
        _patch_layout(monkeypatch, fail=RuntimeError("objdump exploded"))
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 2
        assert "cannot read the build's .text layout" in result.output
        assert "objdump exploded" in result.output


class TestExportParseFailure:
    def test_parse_failure_raises_instead_of_reporting_everything_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A binary LIEF cannot read is a tool failure, not an export-less one.

        Returning ``{}`` here made the audit classify every function as
        MISSING and exit 0, a confident wrong answer about the build.
        """
        from types import SimpleNamespace

        import rebrew.formats.binary_loader as binary_loader
        import rebrew.text_audit as ta

        def _boom(_path: str) -> object:
            raise RuntimeError("truncated image")

        monkeypatch.setattr(
            binary_loader, "lief", SimpleNamespace(PE=SimpleNamespace(parse=_boom)), raising=False
        )
        binary = tmp_path / "game.dll"
        binary.write_bytes(b"MZ")
        with pytest.raises(ValueError, match="could not parse the built binary"):
            ta.exported_symbol_vas(binary)

    def test_unparseable_format_still_degrades_to_empty(self, tmp_path: Path) -> None:
        """LIEF returning None (not a PE, no export table) keeps the empty map."""
        from rebrew.text_audit import exported_symbol_vas

        assert exported_symbol_vas(tmp_path / "absent.dll") == {}


class TestExportFallback:
    def test_lief_export_vas_are_image_base_correct(self, tmp_path: Path) -> None:
        from rebrew.text_audit import exported_symbol_vas

        pe = _export_pe(tmp_path / "game.dll", ["alpha", "beta"])
        assert exported_symbol_vas(pe) == {"alpha": 0x401000, "beta": 0x401004}

    def test_fallback_used_when_no_objects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.data.layout as dl
        import rebrew.text_audit as ta

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C}))
        pe = _export_pe(tmp_path / "build" / "game", ["alpha"])
        monkeypatch.setattr(
            dl,
            "link_objects",
            lambda _root, _target=None: (_ for _ in ()).throw(FileNotFoundError("no rsp")),
        )
        monkeypatch.setattr(ta, "built_text_va", lambda _dll: FAKE_TEXT_VA)
        actual = ta.collect_actual_vas(tmp_path, pe)
        assert actual == {"alpha": 0x401000}

    def test_obj_text_offsets_read_text_section(self, tmp_path: Path) -> None:
        from rebrew.data.layout import obj_text_symbol_offsets

        obj = tmp_path / "a.obj"
        obj.write_bytes(
            make_coff_obj(b"\x55\x8b\xec\xc3", func_symbol="_alpha", extra_funcs=[("_beta", 8)])
        )
        size, syms = obj_text_symbol_offsets(obj)
        assert size == 4
        assert syms == {"alpha": 0, "beta": 8}

    def test_audit_text_classification(self) -> None:
        from rebrew.text_audit import audit_text

        rows, n_ok, n_bad, n_missing = audit_text(
            {"a": 0x1000, "b": 0x1020, "c": 0x1040},
            {"a": 0x1000, "b": 0x1010},
        )
        assert (n_ok, n_bad, n_missing) == (1, 1, 1)
        assert [r["status"] for r in rows] == ["MISPLACED", "MISSING", "OK"]


class TestEmptyTextAuditRefused:
    def test_zero_expected_functions_exit_2_not_pass(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Zero bound functions reads as all-zero counts and exit 0. Refuse."""
        from rebrew.app.main import app as root_app

        _project(tmp_path, sources={"a.c": "int f(void) { return 0; }\n"})
        built = tmp_path / "game.dll"
        built.write_bytes(make_pe(b"\xc3" * 16))
        monkeypatch.setattr("rebrew.text_audit.collect_actual_vas", lambda *_a: {}, raising=False)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(
            root_app, ["build", "check-text-placement", "--json", "--built", str(built)]
        )
        assert result.exit_code == 2, result.output
        flat = " ".join(result.output.split())
        assert "0 functions checked" in flat


class TestRoundingAudit:
    """Linked extents are compared with reference sizes rounded up to 16 bytes."""

    def test_short_extent_reports_earliest_and_following_shift(self) -> None:
        from rebrew.text_audit import audit_rounding

        report = audit_rounding(
            {"a": (0x1000, 100), "b": (0x1070, 16), "c": (0x1100, 16)},
            {"a": 0x1000, "b": 0x1060, "c": 0x10F0},
        )
        assert len(report["deviations"]) == 1
        row = report["deviations"][0]
        assert row["symbol"] == "a"
        assert row["reference_padded"] == 0x70
        assert row["linked_extent"] == 0x60
        assert row["deviation"] == -0x10
        # b sits -0x10 from its reference VA, c -0x10 too.
        assert row["following_shifted"] == 2
        assert report["following_shifted"] == 2

    def test_long_extent_is_not_reported(self) -> None:
        from rebrew.text_audit import audit_rounding

        # Layout data between two functions inflates the extent; that is not a
        # short body and must not be reported.
        report = audit_rounding(
            {"a": (0x1000, 100), "b": (0x1080, 16)},
            {"a": 0x1000, "b": 0x1080},
        )
        assert report["deviations"] == []

    def test_matching_extents_report_nothing(self) -> None:
        from rebrew.text_audit import audit_rounding

        report = audit_rounding(
            {"a": (0x1000, 100), "b": (0x1070, 16)},
            {"a": 0x1000, "b": 0x1070},
        )
        assert report["deviations"] == []
        assert report["following_shifted"] == 0

    def test_misplaced_rows_are_skipped(self) -> None:
        from rebrew.text_audit import audit_rounding

        report = audit_rounding(
            {"a": (0x1000, 100), "b": (0x1100, 16)},
            {"a": 0x1010, "b": 0x1060},
        )
        assert report["deviations"] == []


class TestDecoratedTextSymbols:
    """``__foo`` and ``_foo`` are different .text symbols."""

    def test_decorated_symbols_keep_distinct_c_names(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``lstrip("_")`` stored ``__foo`` and ``_foo`` as ``foo``.

        ``hook@@12`` stayed decorated. The C names are ``_foo``, ``foo``,
        and ``hook``, in the object, the export table, and the marker map.
        """
        import rebrew.data.layout as dl
        import rebrew.text_audit as ta
        from rebrew.config import load_config
        from rebrew.data.layout import obj_text_symbol_offsets
        from rebrew.verify.hash import expected_text_functions

        obj = tmp_path / "a.obj"
        obj.write_bytes(
            make_coff_obj(
                b"\xc3" * 12,
                func_symbol="__foo",
                extra_funcs=[("_foo", 4), ("hook@@12", 8)],
            )
        )
        _size, syms = obj_text_symbol_offsets(obj)
        assert syms == {"_foo": 0, "foo": 4, "hook": 8}

        monkeypatch.setattr(dl, "link_objects", lambda _root, _target=None: [obj])
        monkeypatch.setattr(ta, "built_text_va", lambda _binary: 0x1000)
        actual = ta.collect_actual_vas(tmp_path, tmp_path / "game.exe")
        assert actual == {"_foo": 0x1000, "foo": 0x1004, "hook": 0x1008}

        (tmp_path / "game.map").write_text(
            " 0001:00000000 __foo 00001000 f first.obj\n"
            " 0001:00000004 _foo 00001004 f first.obj\n"
            " 0001:00000008 _hook@12 00001008 f second.obj\n"
            " 0002:00000000 _data 00002000 first.obj\n"
        )
        assert ta.collect_actual_vas(tmp_path, tmp_path / "game.exe") == actual

        pe = _export_pe(tmp_path / "game.dll", ["__foo", "_foo", "hook@@12"])
        assert ta.exported_symbol_vas(pe) == {"_foo": 0x401000, "foo": 0x401004, "hook": 0x401008}

        monkeypatch.chdir(
            _project(
                tmp_path,
                {
                    "decorated.c": (
                        SourceFixture(
                            "/* ADDRESS: GAME 0x00003000 */\nint _foo(void) { return 0; }\n\n/* ADDRESS: GAME 0x00004000 */\nint foo(void) { return 1; }\n\n/* ADDRESS: GAME 0x00002000 */\nint __vectorcall hook(int a, int b, int c) { return 0; }\n",
                            {
                                "GAME.0x00003000": {"kind": "FUNCTION"},
                                "GAME.0x00004000": {"kind": "FUNCTION"},
                                "GAME.0x00002000": {"kind": "FUNCTION"},
                            },
                        )
                    )
                },
            )
        )
        expected = expected_text_functions(load_config(tmp_path))
        assert expected == {"_foo": 0x3000, "foo": 0x4000, "hook": 0x2000}


class TestCorrectListOption:
    """``--list-correct`` names the rows that can change without moving layout."""

    def test_correct_list_reports_ok_rows(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C, "b.c": _TWO_FILES_B}))
        (tmp_path / "build" / "game").write_bytes(b"MZ")
        _patch_layout(monkeypatch, objects=[(0x20, {"alpha": 0}), (0x20, {"beta": 0})])
        result = CliRunner().invoke(app, ["--json", "--list-correct"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["correct_list"] == [
            {"symbol": "alpha", "expected": "0x1000", "actual": "0x1000"},
            {"symbol": "beta", "expected": "0x1020", "actual": "0x1020"},
        ]

    def test_correct_list_absent_without_flag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C}))
        (tmp_path / "build" / "game").write_bytes(b"MZ")
        _patch_layout(monkeypatch, objects=[(0x20, {"alpha": 0})])
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0, result.output
        assert "correct_list" not in cli_payload(result)


class TestFieldsSelection:
    def test_json_fields_selects_row_keys(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C, "b.c": _TWO_FILES_B}))
        (tmp_path / "build" / "game").write_bytes(b"MZ")
        _patch_layout(monkeypatch, objects=[(0x10, {"alpha": 0}), (0x20, {"beta": 0})])
        result = CliRunner().invoke(app, ["--json", "--fields", "symbol,delta"])
        assert result.exit_code == 1, result.output
        payload = cli_payload(result)
        assert payload["misplaced_list"] == [{"symbol": "beta", "delta": -16}]
        assert payload["offset"] == 0
        assert payload["truncated"] is False

    def test_fields_requires_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C}))
        result = CliRunner().invoke(app, ["--fields", "symbol"])
        assert result.exit_code == 2
        assert "--fields requires JSON" in result.output

    def test_fields_unknown_value_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.text_audit import app

        monkeypatch.chdir(_project(tmp_path, {"a.c": _TWO_FUNCS_C}))
        result = CliRunner().invoke(app, ["--json", "--fields", "bogus"])
        assert result.exit_code == 2
        assert "Unknown --fields value" in result.output


_TLINK_FIXTURES = Path(__file__).parent / "fixtures"


def test_tlink32_map_places_functions_from_its_image(tmp_path: Path) -> None:
    """TLINK32 maps give segment:offset only; the linked image supplies the VAs.

    Fixtures: ``bcc32 -c a.c`` and ``tlink32 /Tpe /aa /c /m c0w32.obj a.obj`` in
    ``rebrew/borland:5.0-win32``, where a.c defines ``FUN_00477d78``, ``f`` and
    the data ``DAT_004a0328``.
    """
    import shutil

    import rebrew.text_audit as ta

    image = tmp_path / "a.exe"
    shutil.copy(_TLINK_FIXTURES / "tlink32_bcc50.exe", image)
    shutil.copy(_TLINK_FIXTURES / "tlink32_bcc50.map.txt", tmp_path / "a.map")
    actual = ta.collect_actual_vas(tmp_path, image)
    assert actual["FUN_00477d78"] == 0x40107C
    assert actual["f"] == 0x40108A
    assert "DAT_004a0328" not in actual


def test_tlink32_map_without_its_image_is_refused() -> None:
    from rebrew.data.ownership import parse_link_map

    text = (_TLINK_FIXTURES / "tlink32_bcc50.map.txt").read_text(encoding="ascii")
    with pytest.raises(ValueError, match="TLINK32 map"):
        parse_link_map(text)

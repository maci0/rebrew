"""Tests for rebrew.verify.placement: .data VA comparison against data metadata.

The link pipeline is faked at ``rebrew.data.layout`` (link objects +
per-object symbol offsets) to exercise placement arithmetic: per-TU .data
contributions accumulate in link order onto the built ``.data`` base VA, and
each symbol's computed VA is compared with metadata.
"""

from pathlib import Path
from types import SimpleNamespace

import pytest
from bin_util import make_pe
from cli_json import cli_payload
from source_util import write_store_fixture
from typer.testing import CliRunner

FAKE_DATA_VA = 0x3000

PROJECT_TOML = """\
[project]
name = "t"
default_target = "server"

[targets.server]
binary = "build/server"
format = "pe"
arch = "x86_32"
reversed_dir = "src"
module = "SERVER"

[compiler]
profile = "gcc-14.2.0"
command = "gcc"
includes = ""
libs = ""
"""


def test_data_shift_scores_prefers_zero_on_equal_tails() -> None:
    from rebrew.verify.placement import data_shift_scores

    tail = b"\x01\x02\x03\x04" * 4
    scores = data_shift_scores(tail, tail, step=4, shifts=1)
    best = max(scores, key=lambda row: (row["matches"], -abs(row["shift"])))
    assert best["shift"] == 0
    assert best["matches"] == len(tail)


def test_data_shift_scores_vector_lanes_match_scalar() -> None:
    """At/above 256 B both buffers take the NumPy lanes; below, the scalar loop.

    The reference counts each shift with the plain loop. Unequal lengths
    (short batch on either side), boundary width 256, and
    positive/negative shifts must agree exactly -- a lane drift in the
    shift window invents or drops matching bytes in placement scoring.
    """
    import random

    from rebrew.verify.placement import data_shift_scores

    def _scalar(reference: bytes, built: bytes, step: int, shifts: int) -> list[dict[str, int]]:
        width = len(reference)
        out: list[dict[str, int]] = []
        for delta in range(-shifts * step, shifts * step + 1, step):
            if delta < 0:
                ref_b = reference[-delta:]
                cand_b = built[: width + delta]
            else:
                ref_b = reference[: width - delta]
                cand_b = built[delta : delta + len(ref_b)]
            limit = min(len(ref_b), len(cand_b))
            out.append(
                {"shift": delta, "matches": sum(ref_b[i] == cand_b[i] for i in range(limit))}
            )
        return out

    rng = random.Random(1)
    for ref_len, built_len in ((300, 300), (300, 250), (256, 1000), (1000, 256), (257, 257)):
        reference = bytes(rng.randrange(4) for _ in range(ref_len))
        built = bytes(rng.randrange(4) for _ in range(built_len))
        for step, shifts in ((1, 3), (4, 2), (7, 1)):
            got = data_shift_scores(reference, built, step=step, shifts=shifts)
            want = _scalar(reference, built, step, shifts)
            assert got == want, (ref_len, built_len, step, shifts)
            # Planted fault: dropping the first shift row must fail the compare.
            if len(want) > 1:
                assert got != want[1:]


def test_data_shift_scores_forced_vector_and_fallback_match_scalar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Forced NumPy and no-numpy shift scores equal the clamped scalar walk.

    ``data_shift_scores`` routes through ``numpy_module`` above 256 B so
    tests can force each form; the ambient cases above run whichever lane
    the probe already selected, and their shift windows stay inside both
    buffers, so a missing ``max(0, width ± delta)`` clamp (Python's
    ``buf[:-N]`` is not empty) stays silent. Seeding the probe forces each
    form on wide buffers, oversize positive/negative shifts, and a short
    last batch; dropping the first shift row is a planted fault the
    compare must reject.
    """
    import random

    import rebrew.utils as utils
    from rebrew.verify.placement import data_shift_scores

    def _scalar(reference: bytes, built: bytes, step: int, shifts: int) -> list[dict[str, int]]:
        width = len(reference)
        out: list[dict[str, int]] = []
        for delta in range(-shifts * step, shifts * step + 1, step):
            if delta < 0:
                ref_b = reference[-delta:]
                cand_b = built[: max(0, width + delta)]
            else:
                ref_b = reference[: max(0, width - delta)]
                cand_b = built[delta : delta + len(ref_b)]
            limit = min(len(ref_b), len(cand_b))
            out.append(
                {"shift": delta, "matches": sum(ref_b[i] == cand_b[i] for i in range(limit))}
            )
        return out

    rng = random.Random(17)
    cases: list[tuple[bytes, bytes, int, int]] = [
        (b"\x01" * 256, b"\x01" * 256, 4, 2),
        (b"\x02" * 300, b"\x03" * 250, 1, 3),
        (rng.randbytes(257), rng.randbytes(257), 7, 1),
        # Oversize shifts: |delta| past both lengths must score an empty prefix.
        (b"\xaa" * 260, b"\xbb" * 260, 100, 4),
        (b"\x10" * 300, b"\x10" * 40, 80, 5),
    ]
    for _ in range(8):
        ref_len = rng.choice([256, 257, 300, 512])
        built_len = max(0, ref_len + rng.choice([-40, -1, 0, 1, 80]))
        cases.append(
            (
                rng.randbytes(ref_len),
                rng.randbytes(built_len),
                rng.choice([1, 4, 9, 64]),
                rng.choice([1, 2, 3, 6]),
            )
        )

    monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
    monkeypatch.setattr(utils, "_NUMPY_MOD", None)
    for reference, built, step, shifts in cases:
        assert data_shift_scores(reference, built, step=step, shifts=shifts) == _scalar(
            reference, built, step, shifts
        )

    np = pytest.importorskip("numpy")
    monkeypatch.setattr(utils, "_NUMPY_MOD", np)
    for reference, built, step, shifts in cases:
        want = _scalar(reference, built, step, shifts)
        got = data_shift_scores(reference, built, step=step, shifts=shifts)
        assert got == want
        if len(want) > 1:
            assert got != want[1:]


def _project(tmp_path: Path) -> Path:
    """A project whose active target's build output is ``build/server``."""
    root = tmp_path
    (root / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
    (root / "build").mkdir()
    (root / "build" / "server").write_bytes(make_pe(b"\xc3"))
    (root / "src").mkdir()
    write_store_fixture(root / "rebrew-data.toml", "", encoding="utf-8")
    return root


def _patch_layout(
    monkeypatch: pytest.MonkeyPatch,
    *,
    objects: list[tuple[int, dict[str, int]]] | None = None,
    expected: dict[str, int] | None = None,
    fail: Exception | None = None,
) -> None:
    import rebrew.data.layout as dl
    import rebrew.verify.placement as vp

    monkeypatch.setattr(vp, "built_data_va", lambda _dll: FAKE_DATA_VA)
    if expected is None:
        expected = {"sym_a": 0x3000, "sym_b": 0x3020}
    monkeypatch.setattr(dl, "data_symbols", lambda _metadata, **_kwargs: expected)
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
    monkeypatch.setattr(dl, "obj_data_symbol_offsets", _offsets)


class TestVerifyPlacement:
    def test_missing_metadata_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.placement import app

        root = _project(tmp_path)
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["--data-metadata", "src/nope.toml"])
        assert result.exit_code == 2
        assert "data metadata not found" in result.output

    def test_missing_dll_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
        (tmp_path / "src").mkdir()
        write_store_fixture(tmp_path / "rebrew-data.toml", "", encoding="utf-8")
        # Wide terminal: Rich wraps at terminal width, which varies by
        # environment (e.g. under pytest-xdist) and can split filenames
        # mid-word with a space no normalization can rejoin.
        monkeypatch.setenv("COLUMNS", "200")
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 2
        assert "build/server" in result.output
        assert "not found — build the project first" in result.output

    def test_outside_a_project_reports_the_config_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """No guessed binary name: an unreadable project must say so."""
        from rebrew.verify.placement import app

        monkeypatch.chdir(tmp_path)
        (tmp_path / "src").mkdir()
        write_store_fixture(tmp_path / "src" / "rebrew-data.toml", "", encoding="utf-8")
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 2
        assert "rebrew-project.toml" in result.output

    def test_custom_built_path_honored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """--built must point the tool at a differently-named build output
        (e.g. notepad's np_recompiled.exe) instead of hardcoded
        build/server.dll — regression: the tool errored 'build/server.dll not
        found' on any project whose built binary had another name."""
        import rebrew.verify.placement as vp
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        (tmp_path / "build" / "other.dll").write_bytes(b"MZ")
        _patch_layout(monkeypatch, objects=[(16, {"sym_a": 0})])
        seen: list[Path] = []

        def _capture(dll: Path) -> int:
            seen.append(dll)
            return FAKE_DATA_VA

        monkeypatch.setattr(vp, "built_data_va", _capture)
        result = CliRunner().invoke(app, ["--built", "build/other.dll", "--json"])
        assert result.exit_code == 0
        assert seen == [tmp_path / "build" / "other.dll"]

    def test_custom_built_missing_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        result = CliRunner().invoke(app, ["--built", "build/nope.dll"])
        assert result.exit_code == 2
        assert "nope.dll" in result.output
        # Rich wraps the message at 80 columns; the path length varies with
        # the pytest tmp dir, so normalize whitespace before the substring
        # check (the "not found" can land on a wrapped line).
        assert "not found" in " ".join(result.output.split())

    def test_object_inventory_failure_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        _patch_layout(monkeypatch, fail=RuntimeError("objdump exploded"))
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 2
        assert "cannot inventory build objects" in result.output

    def test_misplaced_symbol_detected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        # sym_a lands exactly where the metadata says; sym_b drifts by -8.
        _patch_layout(monkeypatch, objects=[(16, {"sym_a": 0}), (16, {"sym_b": 8})])
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 1
        assert result.stderr == ""
        payload = cli_payload(result)
        assert payload["symbols"] == 2
        assert payload["matched"] == 2
        assert payload["correct"] == 1
        assert payload["misplaced"] == 1
        assert payload["misplaced_list"] == [
            {"symbol": "sym_b", "expected": "0x3020", "actual": "0x3018", "delta": -8}
        ]
        assert payload["offset"] == 0
        assert payload["truncated"] is False

    def test_json_limit_reports_truncation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A page of misplaced symbols names the remainder instead of dropping it."""
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        _patch_layout(
            monkeypatch,
            objects=[(16, {"sym_a": 0}), (16, {"sym_b": 8}), (16, {"sym_c": 8})],
            expected={"sym_a": 0x3000, "sym_b": 0x3020, "sym_c": 0x3040},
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

    def test_all_correct_reports_zero_misplaced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        # sym_b is at offset 16 of TU #2 → base + 0x10 (TU#1 size) + 0x10.
        _patch_layout(
            monkeypatch,
            objects=[(16, {"sym_a": 0}), (16, {"sym_b": 16})],
            expected={"sym_a": 0x3000, "sym_b": 0x3020},
        )
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["correct"] == 2
        assert payload["misplaced"] == 0
        assert payload["misplaced_list"] == []

    def test_two_targets_of_one_build_directory_keep_their_objects(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.data.layout as dl
        from rebrew.verify.placement import app

        root = _project(tmp_path)
        monkeypatch.chdir(root)
        _patch_layout(monkeypatch)
        # The helper target sorts first and has no symbol of interest.
        for name, output in (("a_helper", "helper"), ("b_server", "server")):
            directory = root / "build" / "CMakeFiles" / f"{name}.dir"
            directory.mkdir(parents=True)
            (directory / "objects1.rsp").write_text(f"{name}.obj\n", encoding="utf-8")
            (directory / "link.txt").write_text(f"link /out:{output} @objects1.rsp\n")
        monkeypatch.setattr(
            dl,
            "obj_data_symbol_offsets",
            lambda obj: (16, {"sym_a": 0} if obj.name == "b_server.obj" else {"other": 0}),
        )
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert (payload["symbols"], payload["correct"]) == (1, 1)

    def test_link_map_gives_the_addresses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.data.layout as dl
        from rebrew.formats.binary_model import SectionInfo
        from rebrew.verify.placement import app

        root = _project(tmp_path)
        monkeypatch.chdir(root)
        _patch_layout(monkeypatch, fail=RuntimeError("objects are not read"))
        data = SectionInfo(".data", 0x403000, 0x100, 0x200, 0x100)
        image = SimpleNamespace(initialized_data_section=lambda: data)
        monkeypatch.setattr(dl, "load_binary", lambda _path: image)
        monkeypatch.setattr(
            dl,
            "data_symbols",
            lambda _metadata, **_kwargs: {"sym_a": 0x403000, "sym_b": 0x403020, "twin": 0x403030},
        )
        (root / "build" / "server.map").write_text(
            "  Address         Publics by Value              Rva+Base     Lib:Object\n"
            " 0001:00000000       _sym_b                     00401000 f   a.obj\n"
            " 0002:00000000       _sym_a                     00403000     a.obj\n"
            " 0002:00000028       _sym_b                     00403028     b.obj\n"
            " 0002:00000030       _twin                      00403030     a.obj\n"
            " 0002:00000040       _twin                      00403040     b.obj\n"
        )
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 1, result.output
        payload = cli_payload(result)
        assert payload["symbols"] == 2
        assert payload["misplaced_list"] == [
            {"symbol": "sym_b", "expected": "0x403020", "actual": "0x403028", "delta": 8}
        ]
        assert [row["object"] for row in payload["per_object"]] == ["b.obj"]

    def test_nothing_to_compare_is_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        _patch_layout(monkeypatch, objects=[(16, {})])
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 2
        assert "nothing to compare" in result.output

    def test_terminal_output_lists_misplaced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        _patch_layout(monkeypatch, objects=[(16, {"sym_a": 0}), (16, {"sym_b": 8})])
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 1
        assert result.stdout == ""
        assert "correct-VA: 1" in result.stderr
        assert "misplaced: 1" in result.output
        assert "sym_b" in result.output
        assert "exp 0x00003020" in result.output
        assert "our 0x00003018" in result.output

    def test_negative_drift_mean_delta(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        # TU#0: sym_a misplaced by +1, sym_b misplaced by -2 -> delta_sum = -1, misplaced = 2
        # The mean keeps its fraction: round(-1 / 2) with no digits returned the
        # int 0, so an object whose symbols sit half a byte off read as no drift.
        _patch_layout(
            monkeypatch,
            objects=[(32, {"sym_a": 1, "sym_b": 14})],
            expected={"sym_a": 0x3000, "sym_b": 0x3010},
        )
        result = CliRunner().invoke(app, [])
        assert result.exit_code == 1
        assert "mean delta -0.50B" in result.output

    def test_huge_expected_va_saturates_mean_delta(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        # Hand-edited metadata VA past float range: delta_sum / misplaced
        # OverflowErrors; the report must saturate, not abort.
        _patch_layout(
            monkeypatch,
            objects=[(16, {"sym_a": 0})],
            expected={"sym_a": 10**400, "sym_b": 0x3020},
        )
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 1, result.output
        payload = cli_payload(result)
        import math as _math
        import sys as _sys

        # Overflow of float(huge_int) saturates at -float max; ``< 0`` also
        # passes a wrong-sign saturation or a truncated near-zero mean.
        assert payload["per_object"][0]["mean_delta"] == -_sys.float_info.max
        assert _math.isfinite(payload["per_object"][0]["mean_delta"])

    def test_json_fields_selects_row_keys(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        _patch_layout(monkeypatch, objects=[(16, {"sym_a": 0}), (16, {"sym_b": 8})])
        result = CliRunner().invoke(app, ["--json", "--fields", "symbol,delta"])
        assert result.exit_code == 1, result.output
        payload = cli_payload(result)
        assert payload["misplaced_list"] == [{"symbol": "sym_b", "delta": -8}]
        assert payload["offset"] == 0
        assert payload["truncated"] is False

    def test_fields_requires_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        result = CliRunner().invoke(app, ["--fields", "symbol"])
        assert result.exit_code == 2
        assert "--fields requires JSON" in result.output

    def test_fields_unknown_value_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        monkeypatch.chdir(_project(tmp_path))
        result = CliRunner().invoke(app, ["--json", "--fields", "bogus"])
        assert result.exit_code == 2
        assert "Unknown --fields value" in result.output


def test_data_symbols_keeps_only_the_requested_module(tmp_path: Path) -> None:
    """A project with several binaries stores one address per name per target."""
    from rebrew.data.layout import data_symbols

    toml = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        toml,
        'format = 2\n["GOLDTL.0x00677918"]\nname = "g_table"\nsection = ".data"\n\n["SERVER.0x10027078"]\nname = "g_table"\nsection = ".data"\n',
        encoding="utf-8",
    )

    assert data_symbols(toml, module="SERVER") == {"g_table": 0x10027078}
    assert data_symbols(toml, module="GOLDTL") == {"g_table": 0x677918}


class TestMetadataPathSelection:
    @pytest.mark.parametrize("from_subdirectory", [False, True])
    @pytest.mark.parametrize("metadata_subdirectory", [".", "src"])
    def test_default_uses_configured_metadata_directory(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        from_subdirectory: bool,
        metadata_subdirectory: str,
    ) -> None:
        import rebrew.data.layout as dl
        from rebrew.verify.placement import app

        root = _project(tmp_path)
        metadata_dir = root / metadata_subdirectory
        metadata = metadata_dir / "rebrew-data.toml"
        write_store_fixture(metadata_dir / "rebrew-functions.toml", "format = 3\n")
        write_store_fixture(root / "rebrew-data.toml", "format = 2\n")
        write_store_fixture(root / "src" / "rebrew-data.toml", "format = 2\n")
        current = root / "src" if from_subdirectory else root
        monkeypatch.chdir(current)
        _patch_layout(monkeypatch, objects=[], expected={})
        seen: list[Path] = []

        def _symbols(path: Path, **kwargs: object) -> dict[str, int]:
            seen.append(path)
            return {}

        monkeypatch.setattr(dl, "data_symbols", _symbols)
        result = CliRunner().invoke(app, ["--json"])
        assert result.exit_code == 0, result.output
        assert seen == [metadata]

    @pytest.mark.parametrize("absolute", [False, True])
    def test_explicit_metadata_path_is_honored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, absolute: bool
    ) -> None:
        import rebrew.data.layout as dl
        from rebrew.verify.placement import app

        root = _project(tmp_path)
        write_store_fixture(root / "rebrew-data.toml", "format = 2\n")
        custom = root / "src" / "rebrew-data.toml"
        write_store_fixture(custom, "format = 2\n")
        monkeypatch.chdir(root)
        _patch_layout(monkeypatch, objects=[], expected={})
        seen: list[Path] = []

        def _symbols(path: Path, **kwargs: object) -> dict[str, int]:
            seen.append(path)
            return {}

        monkeypatch.setattr(dl, "data_symbols", _symbols)
        selected = custom if absolute else custom.relative_to(root)
        result = CliRunner().invoke(app, ["--data-metadata", str(selected), "--json"])
        assert result.exit_code == 0, result.output
        assert seen == [custom]

    def test_missing_explicit_path_does_not_fall_back_to_existing_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.verify.placement import app

        root = _project(tmp_path)
        write_store_fixture(root / "rebrew-data.toml", "format = 2\n")
        monkeypatch.chdir(root)
        result = CliRunner().invoke(app, ["--data-metadata", "missing.toml", "--json"])
        assert result.exit_code == 2, result.output
        assert "missing.toml" in cli_payload(result)["error"]


class TestBorlandDataSection:
    def test_built_data_va_accepts_borland_pe_section(self, tmp_path: Path) -> None:
        from bin_util import append_pe_section, make_pe

        from rebrew.data.layout import built_data_va

        built = tmp_path / "borland.exe"
        built.write_bytes(append_pe_section(make_pe(b"\xc3"), "DATA", b"\x01" * 512))
        assert built_data_va(built) == 0x402000

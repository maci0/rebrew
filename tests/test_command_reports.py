"""Text reports of the commands that print more than a table."""

from __future__ import annotations

import itertools
import re
from io import StringIO
from types import SimpleNamespace
from typing import Any
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from rich.console import Console
from rich.style import Style


def _screen(monkeypatch: pytest.MonkeyPatch, *modules: Any) -> StringIO:
    """A terminal of 120 columns as the console of *modules*."""
    buffer = StringIO()
    screen = Console(
        file=buffer, width=120, force_terminal=True, color_system=None, highlight=False
    )
    for module in modules:
        monkeypatch.setattr(module, "console", screen)
    return buffer


class TestErrorText:
    @pytest.mark.parametrize(
        ("text", "shown"),
        [
            (
                "[Errno 2] No such file or directory: 'nope.map'",
                "nope.map: no such file or directory",
            ),
            (
                "Cannot read link map a.map: [Errno 2] No such file or directory: 'a.map'",
                "cannot read link map a.map: no such file or directory",
            ),
            (
                "invalid value for 'MODE': Value error, 'nope' is not one of 'cl', 'link'.",
                "invalid value for 'MODE': 'nope' is not one of 'cl', 'link'.",
            ),
            (
                "invalid value for '--param': Input should be a valid integer, unable to parse "
                "string as an integer",
                "invalid value for '--param': must be a valid integer",
            ),
            (
                "unreadable signature a.sig: No such file or directory",
                "unreadable signature a.sig: no such file or directory",
            ),
            ("skipping b: Is a directory: 'b'", "skipping b: is a directory: 'b'"),
            ("Single-target project; no sources", "single-target project; no sources"),
            ("Docker-built image not found", "Docker-built image not found"),
        ],
    )
    def test_system_and_validator_words(
        self, monkeypatch: pytest.MonkeyPatch, text: str, shown: str
    ) -> None:
        from rebrew import utils

        _screen(monkeypatch, utils)
        assert utils.error_text(text) == shown

    def test_a_pipe_keeps_the_text(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew import utils

        monkeypatch.setattr(utils, "console", Console(file=StringIO(), force_terminal=False))
        text = "[Errno 2] No such file or directory: 'nope.map'"
        assert utils.error_text(text) == text

    def test_a_destructor_is_not_a_home_directory(self) -> None:
        from rebrew.utils import redact_log_personal_data

        assert redact_log_personal_data("Actor::~Actor()") == "Actor::~Actor()"
        assert "maria" not in redact_log_personal_data("cannot read ~maria/game.exe")


def test_a_warning_prints_an_exception_in_plain_words() -> None:
    """Every ``warning:`` line passes the exception it prints through ``error_text``."""
    import ast

    import rebrew

    def statements(source: str) -> Iterator[tuple[int, ast.AST]]:
        """Each top-level definition that prints a warning, with the lines above it."""
        starts = [m.start() for m in re.finditer(r"(?<=\n\n)(?=@|def |class |async def )", source)]
        for start, end in itertools.pairwise([0, *starts, len(source)]):
            if "[yellow]warning:" in source[start:end]:
                yield source.count("\n", 0, start), ast.parse(source[start:end])

    raw = []
    for path in sorted(Path(rebrew.__file__).parent.rglob("*.py")):
        source = path.read_text(encoding="utf-8")
        if "[yellow]warning:" not in source:
            continue
        try:
            found = list(statements(source))
        except SyntaxError:  # a string's line looked like a definition
            found = [(0, ast.parse(source))]
        for above, text in ((above, node) for above, tree in found for node in ast.walk(tree)):
            if not isinstance(text, ast.JoinedStr) or not any(
                isinstance(node, ast.Constant) and "[yellow]warning:" in str(node.value)
                for node in ast.walk(text)
            ):
                continue
            for part in text.values:
                shown = ast.unparse(part.value) if isinstance(part, ast.FormattedValue) else ""
                names = {
                    node.id
                    for node in ast.walk(part)
                    if isinstance(node, ast.Name) and node.id in ("exc", "e", "reason")
                }
                if names and "error_text" not in shown and "__name__" not in shown:
                    raw.append(f"{path.name}:{above + part.lineno}: {shown}")
    assert raw == []


def test_counted_kinds_leaves_out_what_is_absent() -> None:
    from rebrew.utils import counted_kinds

    assert counted_kinds([(28, "function"), (0, "struct"), (1, "global")]) == (
        "28 functions, 1 global"
    )
    assert counted_kinds([(0, "function")]) == "nothing"


class TestElfCpp:
    def _class(self, name: str, bases: list[Any]) -> Any:
        slot = SimpleNamespace(index=0, target_va=0x1250, demangled=f"{name}::~{name}()")
        return SimpleNamespace(
            name=name,
            bases=bases,
            rtti_va=0x3D78,
            vtable_va=0x3D08,
            vtable_slots=[slot],
            methods=[slot],
        )

    def test_classes_show_their_bases_and_the_vtable_of_a_chosen_one(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        from rebrew.binary import elf_cpp

        buffer = _screen(monkeypatch, elf_cpp)
        base = SimpleNamespace(name="Entity", offset=8, is_virtual=True)
        found = [self._class("Actor", [base]), self._class("Mage", [])]
        monkeypatch.setattr(elf_cpp, "extract_classes", lambda *_a, **_k: found)
        monkeypatch.setattr(elf_cpp, "_open_elf", lambda *_a: None)
        monkeypatch.chdir(tmp_path)
        binary = tmp_path / "game"
        binary.write_bytes(b"")
        for chosen in (None, "Actor"):
            elf_cpp.classes_cmd(
                binary=str(binary),
                class_filter=chosen,
                top=1,
                emit_headers=None,
                json_output=False,
                target=None,
            )
        text = buffer.getvalue()
        assert "virtual Entity at 0x8" in text
        assert "… and 1 more class; --top 0 prints all" in text
        assert re.search(r"Vtable of Actor\n.*\n.*\n +0 +0x00001250 +Actor::~Actor\(\)", text)


class TestBindingReport:
    def test_retire_names_the_old_claim_and_the_lines_that_name_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.source import binding

        buffer = _screen(monkeypatch, binding)
        item: dict[str, Any] = {
            "action": "retire",
            "va": "0x401290",
            "module": "GAME",
            "dry_run": True,
            "previous": {"name": "hit", "file": "src/hit.c", "status": "EXACT"},
            "replacement": None,
            "reason": "wrong function",
            "source_references": [{"file": "src/hit.c", "lines": [3, 9]}],
        }
        binding._print_binding(item)
        assert buffer.getvalue().splitlines() == [
            "Dry run: would retire 0x00401290 in GAME",
            "  From      hit, src/hit.c, EXACT",
            "  To        no source",
            "  Reason    wrong function",
            "  Named in  src/hit.c, lines 3, 9",
        ]

    def test_the_status_of_a_claim_has_its_color(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.source import binding
        from rebrew.status_style import STATUS_COLORS

        buffer = StringIO()
        screen = Console(
            file=buffer, force_terminal=True, color_system="truecolor", no_color=False, width=120
        )
        monkeypatch.setattr(binding, "console", screen)
        previous = {"name": "hit", "file": "src/hit.c", "status": "NEAR_MATCHING"}
        binding._print_binding(
            {"action": "retire", "va": "0x401290", "module": "GAME", "previous": previous}
        )
        styled = Style.parse(STATUS_COLORS["NEAR_MATCHING"]).render("NEAR_MATCHING")
        assert f"hit, src/hit.c, {styled}" in buffer.getvalue()

    def test_refused_item_of_a_batch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.source import binding

        buffer = _screen(monkeypatch, binding)
        binding._print_binding({"va": "0x401290", "error": "two definitions"})
        assert buffer.getvalue() == "error: 0x00401290: two definitions\n"


@pytest.mark.parametrize("skipped", [0, 3])
def test_no_duplicate_group_is_one_line(monkeypatch: pytest.MonkeyPatch, skipped: int) -> None:
    from rebrew.compare import similar

    screen = _screen(monkeypatch, similar)
    similar._print_clusters(
        {"clusters": [], "total_functions": 28, "min_size": 4, "skipped": skipped}
    )
    assert screen.getvalue().splitlines() == [
        "No duplicate sequences of 4 B or more in 28 functions.",
        *(["3 functions beyond the scan limit"] if skipped else []),
    ]


class TestSmoke:
    def test_verdicts_have_the_color_and_line_up(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew import toolchain_cli

        results = {
            "gcc-12.3.0": "OK",
            "msvc-6.0-sp5-crt": "MISMATCH (ffca6b67c892…)",
            "msvc-7.0": "FAIL (compile exited 1: [cl] no input)",
            "gcc-2.95": "skip (withdrawn: license)",
        }
        plain = _screen(monkeypatch, toolchain_cli)
        toolchain_cli._print_smoke_results(results)
        assert plain.getvalue().splitlines() == [
            "  msvc-6.0-sp5-crt  MISMATCH (ffca6b67c892…)",
            "  msvc-7.0          FAIL (compile exited 1: [cl] no input)",
            "  gcc-12.3.0        OK",
            "  gcc-2.95          skip (withdrawn: license)",
        ]

    def test_a_full_run_names_what_differs_and_counts_the_rest(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew import toolchain_cli

        results = {
            "agbcc": "FAIL (image rebrew/agbcc:gba is not built)",
            "gcc-12.3.0": "MISMATCH (SHA-256 ffca6b67c892…, recorded b80235b3ec4b…)",
            "gcc-13.2.0": "OK",
            "gcc-2.95": "skip (withdrawn: license)",
            "mwcc": "skip (no image, no vendored host tree)",
            "msvc-6.0": "FAIL (image rebrew/msvc:6.0-win32 is not built)",
        }
        screen = _screen(monkeypatch, toolchain_cli)
        toolchain_cli._print_smoke_results(results, every=False)
        toolchain_cli._print_smoke_tally(results, every=False)
        first, rest = screen.getvalue().split("\n", 1)
        assert first == "  gcc-12.3.0  MISMATCH (SHA-256 ffca6b67c892…, recorded b80235b3ec4b…)"
        assert " ".join(rest.split()) == (
            "Of 6 toolchains, 1 compiled a different object, 1 reproduced the recorded object, "
            "2 have no built image, 2 skipped (1 withdrawn, 1 without an image or a host tree) "
            "hint: 'rebrew toolchain build NAME' builds the image; --verbose lists every toolchain"
        )

    @pytest.mark.parametrize("verbose", [False, True])
    def test_verbose_lists_every_toolchain(
        self, monkeypatch: pytest.MonkeyPatch, verbose: bool
    ) -> None:
        from typer.testing import CliRunner

        from rebrew import cli, toolchain_cli
        from rebrew.app.main import app

        recipes = toolchain_cli.smoke.SMOKE_GOLDEN
        monkeypatch.setattr(
            toolchain_cli.smoke,
            "SMOKE_GOLDEN",
            {name: recipes[name] for name in ("msvc-6.0", "msvc-7.0")},
        )
        monkeypatch.setattr(
            toolchain_cli.smoke,
            "run_smoke_container",
            lambda *_a, **_k: SimpleNamespace(
                returncode=125, stdout="", stderr="No such image: rebrew/msvc"
            ),
        )
        cli.reset_verbosity()
        try:
            flags = ["--verbose"] if verbose else []
            result = CliRunner().invoke(app, ["toolchain", "smoke", *flags])
        finally:
            cli.reset_verbosity()
        assert result.exit_code == 2
        assert "Of 2 toolchains, 2 have no built image" in result.stderr
        assert ("msvc-7.0" in result.stderr) is verbose
        assert ("--verbose" in result.stderr) is not verbose

    @pytest.mark.parametrize(
        ("code", "stderr", "said"),
        [
            (
                125,
                "docker: Error response from daemon: No such image: rebrew/msvc:6.0\n\nRun help",
                "FAIL (image rebrew/msvc:6.0-win32 is not built)",
            ),
            (1, "a " * 90 + "\n\nlast words", "compile exited 1: …a a "),
        ],
    )
    def test_a_failure_is_one_line(
        self, monkeypatch: pytest.MonkeyPatch, code: int, stderr: str, said: str
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        monkeypatch.setattr(
            "rebrew.toolchain_cli.smoke.run_smoke_container",
            lambda *_a, **_k: SimpleNamespace(returncode=code, stdout="", stderr=stderr),
        )
        result = CliRunner().invoke(app, ["toolchain", "smoke", "msvc-6.0", "--json"])
        assert result.exit_code == 2
        text = cli_payload(result)["results"]["msvc-6.0"]
        assert said in text
        assert "\n" not in text and "  " not in text


@pytest.mark.parametrize(
    ("area", "part", "lines"),
    [
        ("file", {"first_diff": 872}, ["first difference at offset 0x368"]),
        (
            "sections",
            {
                "diffs": [
                    {"section": ".strtab", "expected": 1731, "actual": 732},
                    {"section": ".rsrc", "expected": 16, "actual": None},
                ]
            },
            [".strtab is 732 B, the reference 1,731 B", ".rsrc is absent, the reference 16 B"],
        ),
        (
            "exports",
            {"missing": [f"f{i:02}" for i in range(12)], "added": ["g"]},
            [
                "12 missing: f00, f01, f02, f03, f04, f05, f06, f07, f08, f09, and 2 more",
                "1 extra: g",
            ],
        ),
        ("rsrc", {"first_diff": None}, ["only one of the two images has resources"]),
        (
            "headers",
            {"expected": {"image_base": 0x400000}, "actual": {"image_base": 0x10000000}},
            ["image base 0x10000000, the reference 0x00400000"],
        ),
    ],
)
def test_whole_binary_drift_is_in_sentences(
    area: str, part: dict[str, Any], lines: list[str]
) -> None:
    from rebrew.verify.cli import _drift

    assert list(_drift(area, part)) == lines


class TestLintAndDoctor:
    def test_a_finding_starts_in_lower_case(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew import utils
        from rebrew.lint.metadata_rules import LintResult

        _screen(monkeypatch, utils)
        result = LintResult(Path("a.c"))
        result.error(1, "E001", "Missing function metadata binding")
        result.error(2, "E002", "[GAME 0x00401000] Invalid VA format: x")
        result.warning(3, "W031", "TOML store unreadable")
        lines = [re.sub(r"\[/?(?:bold|red|yellow)\]", "", line) for line in result.display_lines()]
        assert [line.partition(": ")[2] for line in lines] == [
            "E001: missing function metadata binding",
            "E002: [GAME 0x00401000] invalid VA format: x",
            "W031: TOML store unreadable",
        ]

    def test_a_check_starts_in_lower_case(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew import utils
        from rebrew.doctor import integrations
        from rebrew.doctor.checks import OK, CheckResult, DoctorReport

        buffer = _screen(monkeypatch, utils, integrations)
        checks = [CheckResult(name="Source files", status=OK, message="Parsed successfully")]
        integrations.render_doctor(DoctorReport(checks=checks, target="game"))
        assert "Source files  parsed successfully" in buffer.getvalue()


class TestBinSync:
    def test_state_issues_are_sentences(self) -> None:
        from rebrew.binsync import state

        lines = "\n".join(
            state.sync_health_messages(
                {"issues": ["local_changed_since_export"], "stale_verification": ["f"] * 28}
            )
        )
        assert lines == (
            "The project changed since the last export.\n28 verification records out of date"
        )

    def test_diff_does_not_point_to_itself(self) -> None:
        from rebrew.binsync import state

        health = {"pending": {"push": 1}}
        assert state.sync_health_messages(health) == [
            "Pending: 1 push. 'rebrew binsync diff' lists them."
        ]
        assert state.sync_health_messages(health, in_diff=True) == ["Pending: 1 push"]

    def test_overlay_without_a_match_prints_no_empty_table(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.binsync import overlay

        buffer = _screen(monkeypatch, overlay)
        result = {key: 0 for key, _ in overlay._APPLIED_KINDS} | {
            "target": "net",
            "from_target": "game",
            "matches": 0,
            "conflicts": [],
            "dry_run": True,
        }
        overlay._print_result(result, resolved=False)
        assert buffer.getvalue() == (
            "No unmatched function of net has the same code as one of game\n"
        )


def test_status_table_lists_failures_in_the_legend_order(monkeypatch: pytest.MonkeyPatch) -> None:
    from rebrew.status import StatusReport, render, render_terminal

    buffer = _screen(monkeypatch, render)
    counts = {"UNHEARD_OF": 1, "COMPILE_ERROR": 1, "SIZE_MISMATCH": 1, "EXACT": 1}
    render_terminal(StatusReport(target="game", total_functions=4, status_counts=counts))
    shown = re.findall(r"^\W*([A-Z_]{5,})", buffer.getvalue(), re.MULTILINE)
    assert [s for s in shown if s in counts] == [
        "EXACT",
        "SIZE_MISMATCH",
        "COMPILE_ERROR",
        "UNHEARD_OF",
    ]


def test_unknown_toolchain_names_the_command_that_lists_them() -> None:
    from rebrew.toolchain_cli import _no_pinned_source

    assert _no_pinned_source("nope-1") == (
        "unknown toolchain 'nope-1'. Run 'rebrew toolchain list' to see all."
    )


def test_missing_layout_package_names_the_command_that_writes_it(tmp_path: Path) -> None:
    from rebrew.buildsys.layout_meta import read_layout_geometry

    with pytest.raises(ValueError, match="no layout package at .*; run 'rebrew build layout'"):
        read_layout_geometry(tmp_path, "game")


def test_extract_writes_addresses_with_their_prefix() -> None:
    from rebrew.binary.extract import _shown

    assert _shown("  00401610  4883ec08  sub    rsp, 8") == (
        "  0x00401610:  4883ec08  sub    rsp, 8"
    )
    assert _shown("  00401618  c3  ret    ") == "  0x00401618:  c3  ret"


class TestResidue:
    def _summary(self, **extra: Any) -> dict[str, Any]:
        sections = {
            ".text": {"ref_raw": 29696, "built_raw": 29696, "differing": 300, "span": 29696},
            ".debug": {"status": "missing-on-one-side"},
        }
        return {
            "stage": "input",
            "measurements": {"input": {"whole_file_equal": False, "sections": sections}},
            "text_differing": 300,
            "text_size": 29572,
            "text_percent": 1.01,
            "sections": sections,
            "functions": [
                {"name": "hit", "bytes": 292, "first_diff_va": "0x401f88"},
                {"name": "miss", "bytes": 8, "first_diff_va": "0x402000"},
            ],
        } | extra

    def test_sizes_have_units_and_small_functions_are_counted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.buildsys import residue

        buffer = _screen(monkeypatch, residue)
        residue._print_residue(self._summary())
        text = buffer.getvalue()
        assert text.startswith("The two files are different\n.text: 300 of 29,572 B differ (1.01%)")
        assert re.search(r"^\.text +29,696 B +29,696 B +300 B$", text, re.MULTILINE)
        assert re.search(r"^\.debug +- +- +in one file only$", text, re.MULTILINE)
        assert re.search(r"^0x00401f88 +292 B +hit$", text, re.MULTILINE)
        assert "miss" not in text
        assert text.endswith("1 function with 8 B or less: --json\n")

    def test_change_since_the_baseline(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.buildsys import residue

        buffer = _screen(monkeypatch, residue)
        delta = {
            "baseline_stage": None,
            "text_before": 400,
            "text_after": 300,
            "text_delta": -100,
            "functions": [{"name": "hit", "before": 392, "after": 292, "delta": -100}],
        }
        residue._print_residue(self._summary(delta_vs_baseline=delta))
        text = buffer.getvalue()
        assert "The baseline does not say if it was measured before or after the fixes." in text
        assert re.search(r"^hit +392 B +292 B +-100 B$", text, re.MULTILINE)
        assert re.search(r"^\.text +400 B +300 B +-100 B$", text, re.MULTILINE)


def test_contract_report_counts_its_inputs() -> None:
    from rebrew.c_syntax.types_cli import _contract_report

    report = {"input_hashes": {"a.c": "0" * 64}, "source_units": ["a.c", "b.c"], "sites": []}
    assert list(_contract_report(report).items()) == [
        ("sites", []),
        ("source_units", "2 (--json lists them)"),
        ("input_hashes", "1 (--json lists them)"),
    ]


def test_stub_generator_does_not_wait_at_a_terminal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from typer.testing import CliRunner

    from rebrew.buildsys import gen_stubs

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(gen_stubs, "stdin_is_tty", lambda: True)
    result = CliRunner().invoke(gen_stubs.app, ["--dry-run"])
    assert result.exit_code == 2, result.output
    assert "no linker output; pass --log FILE or --build-cmd" in result.output


def test_check_updates_counts_every_state(monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from rebrew import toolchain_cli
    from rebrew.compiler import toolchain_data
    from rebrew.toolchain_cli import updates

    old, new = "a" * 40, "b" * 40
    archive = "https://codeload.github.com/o/{}/tar.gz/refs/heads/main"
    sources = {
        "alpha": SimpleNamespace(url=archive.format("alpha"), sha256="1" * 64, commit=old),
        "beta": SimpleNamespace(url=archive.format("beta"), sha256="2" * 64, commit=old),
        "gamma": SimpleNamespace(url="https://example.org/g-1.0.tar.gz", sha256="3", commit=""),
    }
    monkeypatch.setattr(toolchain_data, "manifest_sources", lambda: sources)
    monkeypatch.setattr(
        updates,
        "live_commit_sha",
        lambda _owner, repo, _branch, **_kwargs: old if repo == "alpha" else new,
    )
    result = CliRunner().invoke(toolchain_cli.app, ["check-updates"])
    assert result.exit_code == 1, result.output
    assert re.search(r"^beta +DRIFTED a{12} -> b{12}$", result.output, re.MULTILINE)
    assert "3 toolchains: 1 current, 1 static, 1 drifted, 0 not checked" in result.output


def test_field_labels_are_words() -> None:
    from rebrew.present import field_label

    assert [
        field_label(key) for key in ("sha3_224", "nx", "image_base", "dll_characteristics")
    ] == [
        "SHA3-224",
        "DEP",
        "Image base",
        "DLL characteristics",
    ]


@pytest.mark.parametrize(
    ("family", "hint", "named"),
    [
        ("msvc", "MSVC (dynamic CRT)", "MSVC (dynamic CRT)"),
        ("mingw", "GCC 13-win32", "GCC 13-win32"),
        ("gcc", "13.3.0", "GCC 13.3.0"),
        ("delphi", "Borland Delphi 1.0", "Borland Delphi 1.0"),
        ("borlandc", "Borland C/C++ 5.5", "Borland C/C++ 5.5"),
        ("mingw", "pre-8 GCC style", "MinGW GCC, pre-8 GCC style"),
        ("watcom", "", "Watcom C/C++"),
        ("acme", "2.0", "acme 2.0"),
    ],
)
def test_a_compiler_is_named_once(family: str, hint: str, named: str) -> None:
    from rebrew.toolchain_detect import compiler_name

    assert compiler_name(family, hint) == named


@pytest.mark.parametrize("dry_run", [True, False])
def test_a_report_says_first_that_it_is_a_preview(
    capsys: pytest.CaptureFixture[str], dry_run: bool
) -> None:
    from rebrew.cli import print_report

    print_report({"files": 2, "dry_run": dry_run}, json_output=False)
    preview = "Dry run: nothing was written\n" if dry_run else ""
    assert capsys.readouterr().err == f"{preview}files: 2\n"


@pytest.mark.parametrize(
    ("options", "planned", "text"),
    [
        (["--dry-run"], ([{}, {}], [{}]), "Dry run: would register 2 functions and 1 global\n"),
        ([], ([], []), "Nothing to register: no source names an address\n"),
        (
            ["--support", "shim", "--dry-run", "a.c"],
            None,
            "Dry run: would record a.c as a support file\n",
        ),
    ],
)
def test_register_says_what_it_records(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    options: list[str],
    planned: Any,
    text: str,
) -> None:
    from typer.testing import CliRunner

    from rebrew.source import register

    source = tmp_path / "a.c"
    source.write_text("int a;\n")
    cfg = SimpleNamespace(
        root=tmp_path, metadata_dir=tmp_path, reversed_dir=tmp_path, module="GAME"
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(register, "require_config", lambda **_kwargs: cfg)
    monkeypatch.setattr(register, "plan_registration", lambda *_args: planned)
    result = CliRunner().invoke(register.app, options)
    assert (result.exit_code, result.output) == (0, text)


def test_rehome_prints_the_rows_that_change(monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from rebrew.source import rehome

    row = {"va": "0x401290", "name": "hit", "old_file": "src/hit.c", "file": "src/actor.c"}
    rows = [row, row | {"file": "src/hit.c"}]
    monkeypatch.setattr(rehome, "require_config", lambda **_kwargs: None)
    monkeypatch.setattr(rehome, "rehome_functions", lambda *_args, **_kwargs: rows)
    shown = CliRunner().invoke(rehome.app, ["--dry-run", "0x401290=src/actor.c"]).output
    assert shown == "Dry run: would update 1 row\n0x00401290 hit: src/hit.c → src/actor.c\n"
    del rows[0]
    shown = CliRunner().invoke(rehome.app, ["0x401290=src/hit.c"]).output
    assert shown == "Nothing to update: every row names its new file already\n"


@pytest.mark.parametrize(
    ("item", "words"),
    [
        ({"state": "padding"}, "only padding behind the match"),
        ({"state": "unverified"}, "no stored match of these bytes"),
        ({"state": "review-unreadable-tail"}, "the bytes behind the match cannot be read"),
        (
            {
                "state": "review-trailing-code",
                "trailing_start": "0x401003",
                "trailing_end": "0x401005",
            },
            "code behind the match, 0x00401003 to 0x00401005",
        ),
        (
            {"state": "repair", "add_missing": True, "updates": [{}], "retire": []},
            "not in the inventory",
        ),
        (
            {"state": "repair", "add_missing": False, "updates": [{}, {}], "retire": ["0x401002"]},
            "1 row before it reaches into it, 1 row inside it",
        ),
        (
            {"state": "repair", "add_missing": False, "updates": [{}], "retire": []},
            "shorter than the match",
        ),
    ],
)
def test_an_extent_finding_is_in_words(item: dict[str, Any], words: str) -> None:
    from rebrew.binary.inventory_repair import _extent_finding

    assert _extent_finding(item) == words


def test_the_cost_of_a_seed_has_units_and_separators() -> None:
    from rebrew.matching.llm_seed import SeedUsage

    usage = SeedUsage(
        model="m-2026-01-01",
        prompt_version="v1",
        prompt_tokens=1200,
        completion_tokens=34,
        total_tokens=1234,
        duration_s=1.25,
        seeds=1,
    )
    assert usage.describe() == (
        "m-2026-01-01, prompt v1, 1,234 tokens (prompt 1,200, completion 34), 1.2 s, 1 seed kept"
    )


def test_a_section_line_has_the_size_and_the_digest() -> None:
    from rebrew.binary.resource import _section_line

    assert _section_line(None, {}) == "no .rsrc section"
    assert _section_line(b"\0" * 1391, {"sha256": "ab" * 32}) == "1,391 B, SHA-256 abababababab…"


def test_a_cluster_names_four_addresses() -> None:
    from rebrew.source.merge_sweep import _va_list

    assert _va_list([0x401000]) == "0x00401000"
    assert _va_list([0x401000 + 16 * i for i in range(6)]) == (
        "0x00401000, 0x00401010, 0x00401020, 0x00401030 and 2 more"
    )

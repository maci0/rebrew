"""clispec 0.3 contract for the rebrew umbrella entry point."""

from __future__ import annotations

import json
import subprocess
import sys
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from session_cache import build_once
from typer_command_cache import cached_command, fresh_runner

from rebrew.app.main import app

_REQUIRED = ("clispec", "name", "version", "output", "global_args", "commands", "errors")


def _invoke(argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.chdir(tmp_path)
    return fresh_runner().invoke(cached_command(app), argv)


def test_schema_is_json_without_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _invoke(["schema"], tmp_path, monkeypatch)
    assert result.exit_code == 0, result.output
    document = cli_payload(result)
    assert document["clispec"] == "0.3"
    assert document["name"] == "rebrew"
    assert document["version"]
    assert document["output"] == {
        "tty": "text",
        "piped": "text",
        "streams": "text reports to stderr; JSON and data exports to stdout",
    }
    for key in _REQUIRED:
        assert key in document
    assert document["commands"]
    assert document["errors"]
    names = [command["name"] for command in document["commands"]]
    assert names == sorted(names)
    assert "schema" in names
    assert "skills list" in names
    listed = {command["name"] for command in document["commands"]}
    assert "skills" not in listed
    skills = next(command for command in document["commands"] if command["name"] == "skills list")
    assert skills["effects"] == "read_only"
    assert skills["cardinality"] == "unbounded"
    assert skills["pagination"] == {
        "style": "offset",
        "offset_arg": "--offset",
        "limit_arg": "--limit",
    }
    assert skills["fields_arg"] == "--fields"
    assert {field["name"] for field in skills["output_fields"]} == {"name", "description", "origin"}
    flags = {arg["name"]: arg for arg in document["global_args"]}
    assert flags["--output"]["enum"] == ["auto", "text", "json"]
    assert flags["--output"]["default"] == "auto"
    assert flags["--no-input"]["type"] == "boolean"
    assert flags["--no-input"]["default"] is False
    assert "--json" not in flags
    kinds = {error["kind"]: error["exit_code"] for error in document["errors"]}
    assert kinds["usage"] == 2
    assert kinds["failure"] == 2
    assert kinds["conflict"] == 2
    assert document["outcomes"][0]["code"] == 1


def test_schema_declares_passthrough_output_kinds(schema_document: dict) -> None:
    commands = _commands(schema_document)
    assert commands["build driver"]["output_kind"] == "opaque"
    assert commands["build driver"]["media_type"] == "text/plain"
    assert commands["ops call"]["output_kind"] == "opaque"
    assert commands["ops call"]["media_type"] == "application/json"
    assert commands["coverage progress-svg"]["media_type"] == "image/svg+xml"
    for path in (
        "build driver",
        "build warm-sessions",
        "coverage progress-svg",
        "ops call",
        "ops serve",
        "sync watch",
        "toolchain execute-action",
    ):
        assert commands[path]["output_kind"] == "opaque"
        assert commands[path]["cardinality"] == "stream"
        assert "stdout_schema" not in commands[path]
        assert "output_fields" not in commands[path]


def test_schema_declares_every_runtime_error_kind(schema_document: dict) -> None:
    document = schema_document
    kinds = {error["kind"]: error["exit_code"] for error in document["errors"]}
    assert {
        "binding_conflict": 2,
        "compiler_not_offered": 2,
        "decompiler_not_available": 2,
        "tty_required": 2,
    }.items() <= kinds.items()
    verbose = next(arg for arg in document["global_args"] if arg["name"] == "--verbose")
    assert verbose["type"] == "count"
    quiet = next(arg for arg in document["global_args"] if arg["name"] == "--quiet")
    assert quiet["description"] == "Cancel --verbose; leave logs at warning."


def test_schema_declares_terminal_and_prompt_behavior(schema_document: dict) -> None:
    commands = _commands(schema_document)
    assert commands["sync watch"]["requires_tty"] is True
    for path in ("test", "verify", "diff", "prove", "match run"):
        assert commands[path]["x-rebrew-watch-tty"] == {
            "arg": "--watch",
            "tty": "run",
            "non_tty": "refuse",
            "error_kind": "tty_required",
        }, path
    assert commands["init"]["x-rebrew-interaction"] == {
        "tty": "prompt",
        "non_tty": "proceed",
        "bypass_arg": "--no-wizard",
    }


def test_target_list_is_a_bounded_collection(schema_document: dict) -> None:
    command = _commands(schema_document)["cfg target list"]
    assert command["cardinality"] == "bounded"
    assert {field["name"] for field in command["output_fields"]} == {
        "name",
        "binary",
        "arch",
        "default",
    }


def test_cache_stats_declares_field_selection(schema_document: dict) -> None:
    command = _commands(schema_document)["cache stats"]
    assert command["cardinality"] == "single"
    assert command["fields_arg"] == "--fields"
    assert "--fields" in {arg["name"] for arg in command["args"]}


def test_status_schema_describes_single_and_all_targets(schema_document: dict) -> None:
    from rebrew.status.collect import StatusReport

    command = _commands(schema_document)["status"]
    single, multiple, listing = command["stdout_schema"]["anyOf"]
    report = StatusReport(total_text_bytes=1, unattributed_ranges=[(0x10, 1)]).to_dict()
    assert set(single["required"]) <= report.keys()
    assert report["padding_bytes"] is None
    ranges = single["properties"]["unattributed_ranges"]["items"]
    assert set(ranges["required"]) == report["unattributed_ranges"][0].keys()
    assert multiple["properties"]["targets"]["additionalProperties"]["anyOf"][0] == single
    assert listing["required"] == ["items", "total", "default_target"]


def test_schema_argument_types_match_typer_annotations(schema_document: dict) -> None:
    commands = _commands(schema_document)
    todo_args = {arg["name"]: arg for arg in commands["todo"]["args"]}
    assert todo_args["--offset"]["type"] == "integer"
    assert todo_args["--limit"]["type"] == "integer"
    assert todo_args["--fields"]["type"] == "string"
    asm_args = {arg["name"]: arg for arg in commands["binary asm show"]["args"]}
    assert asm_args["--size"]["type"] == "integer"
    assert asm_args["--output"]["type"] == "path"
    match_args = {arg["name"]: arg for arg in commands["match run"]["args"]}
    assert match_args["--mutation-focus"]["enum"] == [
        "auto",
        "register",
        "equivalent",
        "structural",
    ]


def test_todo_declares_offset_pagination_and_field_selection(schema_document: dict) -> None:
    command = _commands(schema_document)["todo"]
    assert command["effects"] == "read_only"
    assert command["cardinality"] == "unbounded"
    assert command["pagination"] == {
        "style": "offset",
        "offset_arg": "--offset",
        "limit_arg": "--limit",
    }
    assert command["fields_arg"] == "--fields"
    args = {arg["name"]: arg for arg in command["args"]}
    assert args["--offset"]["type"] == "integer"
    assert args["--limit"]["type"] == "integer"
    assert args["--fields"]["type"] == "string"
    assert {"category", "va", "command", "mutations"} <= {
        field["name"] for field in command["output_fields"]
    }
    functions = _commands(schema_document)["binary functions"]
    assert functions["cardinality"] == "unbounded"
    assert functions["pagination"] == command["pagination"]
    assert functions["fields_arg"] == "--fields"
    assert {field["name"] for field in functions["output_fields"]} == {"va", "size", "name"}
    strings = _commands(schema_document)["binary strings"]
    assert strings["cardinality"] == "unbounded"
    assert strings["pagination"] == command["pagination"]
    assert strings["fields_arg"] == "--fields"
    assert {field["name"]: field["type"] for field in strings["output_fields"]} == {
        "va": "integer",
        "section": "string",
        "kind": "string",
        "size": "integer",
        "text": "string",
        "xrefs": "array",
    }
    extract_list = _commands(schema_document)["binary extract list"]
    assert extract_list["cardinality"] == "unbounded"
    assert extract_list["pagination"] == command["pagination"]
    assert {field["name"] for field in extract_list["output_fields"]} == {"va", "size", "name"}
    imports_list = _commands(schema_document)["binary imports list"]
    assert imports_list["cardinality"] == "unbounded"
    assert imports_list["pagination"] == command["pagination"]
    assert {field["name"] for field in imports_list["output_fields"]} == {
        "dll",
        "name",
        "iat_va",
        "ordinal",
        "hint_name_rva",
    }
    xrefs = _commands(schema_document)["binary xrefs"]
    assert xrefs["cardinality"] == "unbounded"
    assert xrefs["pagination"] == command["pagination"]
    assert {field["name"] for field in xrefs["output_fields"]} == {
        "kind",
        "from_va",
        "instruction",
    }
    security = _commands(schema_document)["source security"]
    assert security["cardinality"] == "unbounded"
    assert security["pagination"] == command["pagination"]
    assert {field["name"] for field in security["output_fields"]} == {
        "rule",
        "cwe",
        "severity",
        "confidence",
        "file",
        "line",
        "function",
        "snippet",
        "message",
    }
    data_list = _commands(schema_document)["data list"]
    assert data_list["cardinality"] == "unbounded"
    assert data_list["pagination"] == command["pagination"]
    assert {field["name"] for field in data_list["output_fields"]} == {
        "name",
        "va",
        "type",
        "section",
    }
    orphans_list = _commands(schema_document)["orphans list"]
    assert orphans_list["cardinality"] == "unbounded"
    assert orphans_list["pagination"] == command["pagination"]
    assert {field["name"] for field in orphans_list["output_fields"]} == {
        "module",
        "va",
        "store",
        "status",
    }
    solutions = _commands(schema_document)["match solutions"]
    assert solutions["cardinality"] == "unbounded"
    assert solutions["pagination"] == command["pagination"]
    assert {field["name"] for field in solutions["output_fields"]} >= {
        "generations",
        "source_file",
    }
    findings = _commands(schema_document)["source findings"]
    assert findings["cardinality"] == "unbounded"
    assert findings["pagination"] == command["pagination"]
    recommend = _commands(schema_document)["recommend"]
    assert recommend["cardinality"] == "unbounded"
    assert recommend["pagination"] == command["pagination"]
    switches = _commands(schema_document)["binary switches"]
    assert switches["cardinality"] == "unbounded"
    assert switches["pagination"] == command["pagination"]


def test_schema_filters_a_command_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _invoke(["schema", "skills", "list"], tmp_path, monkeypatch)
    assert result.exit_code == 0, result.output
    document = cli_payload(result)
    assert [command["name"] for command in document["commands"]] == ["skills list"]
    assert document["clispec"] == "0.3"


def test_schema_filters_several_complete_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _invoke(["schema", "test", "verify"], tmp_path, monkeypatch)
    assert result.exit_code == 0, result.output
    document = cli_payload(result)
    assert [command["name"] for command in document["commands"]] == ["test", "verify"]


@pytest.mark.parametrize("argv", [["schema", "test", "badcmd"], ["schema", "badcmd"]])
def test_schema_unknown_path_still_fails(
    argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _invoke(argv, tmp_path, monkeypatch)
    assert result.exit_code == 2
    assert not result.stdout
    assert "no command matches" in result.stderr


def test_help_help_shows_root_help(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _invoke(["help", "help"], tmp_path, monkeypatch)
    assert result.exit_code == 0, result.output
    assert "Usage:" in result.stdout


@pytest.mark.parametrize(
    "argv",
    [["--", "status"], ["-o", "json", "--", "status"], ["--"], ["-o", "json", "--"]],
)
def test_leading_double_dash_is_a_usage_error(
    argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _invoke(argv, tmp_path, monkeypatch)
    assert result.exit_code == 2, result.output
    assert not result.stdout
    assert "Unexpected argument '--'" in result.stderr


@pytest.mark.parametrize("argv", [["skeleton", "--json"], ["binary", "switches", "--json"]])
def test_missing_selector_is_a_usage_error(
    argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "test"\n\n[targets.test]\nbinary = "dummy.bin"\nreversed_dir = "src"\n',
        encoding="utf-8",
    )
    result = _invoke(argv, tmp_path, monkeypatch)
    assert result.exit_code == 2, result.output
    assert not result.stdout
    error = json.loads(result.stderr.splitlines()[-1])["error"]
    assert error["kind"] == "usage"


def test_root_help_mentions_schema(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _invoke(["--help"], tmp_path, monkeypatch)
    assert result.exit_code == 0
    assert "schema" in result.stdout
    assert "--no-input" in result.stdout


def test_no_input_refuses_watch_even_with_a_terminal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
    result = _invoke(["-o", "json", "--no-input", "sync", "watch"], tmp_path, monkeypatch)
    assert result.exit_code == 2
    assert not result.stdout
    error = json.loads(result.stderr.splitlines()[-1])["error"]
    assert error["kind"] == "tty_required"
    assert "Remove --no-input" in error["hint"]


def test_console_help_takes_priority_over_invalid_arguments(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from rebrew.app.main import main as app_main

    cases = [
        (["--bad", "-h"], "Usage:"),
        (["--bad", "status", "--target", "--help"], "status"),
        (["binary", "ne-compare", "--bad", "--help"], "ne-compare"),
        (["-ojson", "help", "skills", "list"], "skills list"),
    ]
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.setenv("_TYPER_FORCE_DISABLE_TERMINAL", "1")
    for args, usage in cases:
        monkeypatch.setattr(sys, "argv", ["rebrew", *args])
        with pytest.raises(SystemExit) as exited:
            app_main()
        captured = capsys.readouterr()
        assert exited.value.code == 0, (args, captured.err)
        assert usage in captured.out, (args, captured.out)
        assert "\x1b[" not in captured.out, args
        assert not captured.err, (args, captured.err)

    # Real subprocess smoke check for `python -m rebrew.app.main` entry point.
    result = subprocess.run(
        [sys.executable, "-m", "rebrew.app.main", "--bad", "-h"],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "Usage:" in result.stdout
    assert "\x1b[" not in result.stdout
    assert not result.stderr


@pytest.mark.parametrize(
    ("route", "module"),
    [
        (["coverage", "progress-svg"], "coverage.progress_svg"),
        (["ops", "call", "rebrew.release"], "ops"),
    ],
)
def test_commands_that_read_stdin_refuse_a_terminal(
    route: list[str], module: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(f"rebrew.{module}.stdin_is_tty", lambda: True)
    result = _invoke(["-o", "json", *route], tmp_path, monkeypatch)
    assert result.exit_code == 2
    assert not result.stdout
    error = json.loads(result.stderr.splitlines()[-1])["error"]
    assert error["kind"] == "usage"
    assert "pipe" in error["hint"].lower()


def test_read_collection_json_uses_items_envelope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _invoke(["-o", "json", "skills", "list"], tmp_path, monkeypatch)
    assert result.exit_code == 0, result.output
    document = cli_payload(result)
    assert isinstance(document["items"], list)
    assert document["total"] == len(document["items"])
    assert document["items"]
    assert {"name", "description", "origin"} <= set(document["items"][0])


def test_skills_pagination_and_fields(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    all_skills = cli_payload(_invoke(["skills", "list", "--json"], tmp_path, monkeypatch))
    result = _invoke(
        ["-o", "json", "skills", "list", "--offset", "1", "--limit", "1", "--fields", "name"],
        tmp_path,
        monkeypatch,
    )
    assert result.exit_code == 0, result.stderr
    payload = cli_payload(result)
    assert payload["items"] == [{"name": all_skills["items"][1]["name"]}]
    assert payload["total"] == all_skills["total"]
    assert payload["offset"] == 1
    assert payload["limit"] == 1
    assert payload["truncated"] is True
    invalid = _invoke(
        ["-o", "json", "skills", "list", "--fields", "missing"], tmp_path, monkeypatch
    )
    assert invalid.exit_code == 2
    assert json.loads(invalid.stderr.splitlines()[-1])["error"]["kind"] == "usage"


def test_placement_checks_declare_pagination(schema_document: dict) -> None:
    commands = _commands(schema_document)
    for path in ("build check-text-placement", "build check-data-placement"):
        command = commands[path]
        assert command["cardinality"] == "unbounded", path
        assert command["pagination"] == {
            "style": "offset",
            "offset_arg": "--offset",
            "limit_arg": "--limit",
        }, path


def test_toolchain_and_library_lists_declare_pagination(schema_document: dict) -> None:
    commands = _commands(schema_document)
    for path, fields in (
        (
            "toolchain list",
            {
                "binary",
                "description",
                "docker",
                "flags_style",
                "host_path",
                "image",
                "name",
                "obj_ext",
                "origin",
                "runtime",
                "withdrawn",
            },
        ),
        ("library list", {"cflags", "file", "library", "presets", "toolchain"}),
    ):
        command = commands[path]
        assert command["effects"] == "read_only", path
        assert command["cardinality"] == "unbounded", path
        assert command["pagination"] == {
            "style": "offset",
            "offset_arg": "--offset",
            "limit_arg": "--limit",
        }, path
        assert command["fields_arg"] == "--fields", path
        assert {field["name"] for field in command["output_fields"]} == fields, path
        args = {arg["name"]: arg for arg in command["args"]}
        assert args["--offset"]["type"] == "integer", path
        assert args["--limit"]["type"] == "integer", path
        assert args["--fields"]["type"] == "string", path


def test_every_unbounded_collection_declares_a_field_selector(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """clispec v0.3: an unbounded collection declares pagination AND a field selector."""
    document = cli_payload(_invoke(["schema"], tmp_path, monkeypatch))
    missing = [
        command["name"]
        for command in document["commands"]
        if command.get("cardinality") == "unbounded"
        and (not command.get("fields_arg") or not command.get("pagination"))
    ]
    assert missing == []

    # The selector is real on a representative newly-wired command: an
    # unknown field is a usage error naming the declared choices.
    result = _invoke(
        ["binary", "xrefs", "0x401000", "--json", "--fields", "bogus"], tmp_path, monkeypatch
    )
    assert result.exit_code == 2, result.output
    assert "Unknown --fields value: 'bogus'" in result.stderr


def test_toolchain_list_paginates_and_projects_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    full = cli_payload(_invoke(["toolchain", "list", "--json"], tmp_path, monkeypatch))
    assert full["items"] == full["toolchains"]
    assert full["total"] == len(full["toolchains"]) > 3
    assert full["truncated"] is False
    page = cli_payload(
        _invoke(
            [
                "-o",
                "json",
                "toolchain",
                "list",
                "--offset",
                "1",
                "--limit",
                "2",
                "--fields",
                "name",
            ],
            tmp_path,
            monkeypatch,
        )
    )
    assert page["items"] == page["toolchains"]
    assert [row["name"] for row in page["items"]] == [
        row["name"] for row in full["toolchains"][1:3]
    ]
    assert all(set(row) == {"name"} for row in page["items"])
    assert page["total"] == full["total"]
    assert (page["offset"], page["limit"], page["truncated"]) == (1, 2, True)
    invalid = _invoke(["toolchain", "list", "--json", "--fields", "missing"], tmp_path, monkeypatch)
    assert invalid.exit_code == 2
    assert json.loads(invalid.stderr.splitlines()[-1])["error"]["kind"] == "usage"


def test_library_list_paginates_and_projects_fields(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "proj"
    (root / "a").mkdir(parents=True)
    (root / "b").mkdir(parents=True)
    (root / "a" / "rebrew-libraries.toml").write_text('library = "a"\n', encoding="utf-8")
    (root / "b" / "rebrew-libraries.toml").write_text(
        'library = "b"\ntoolchain = "gcc-14.2.0"\n', encoding="utf-8"
    )
    full = cli_payload(_invoke(["library", "list", str(root), "--json"], tmp_path, monkeypatch))
    assert full["total"] >= 2
    page = cli_payload(
        _invoke(
            ["library", "list", str(root), "--json", "--limit", "1", "--fields", "file"],
            tmp_path,
            monkeypatch,
        )
    )
    assert len(page["items"]) == 1
    assert set(page["items"][0]) == {"file"}
    assert page["items"][0]["file"] == full["items"][0]["file"]
    assert page["total"] == full["total"]
    assert (page["offset"], page["limit"], page["truncated"]) == (0, 1, True)
    invalid = _invoke(
        ["library", "list", str(root), "--json", "--limit", "-1"], tmp_path, monkeypatch
    )
    assert invalid.exit_code == 2
    assert json.loads(invalid.stderr.splitlines()[-1])["error"]["kind"] == "usage"


def test_fields_hint_respects_explicit_text(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    forced = _invoke(
        ["-o", "text", "todo", "--json", "--fields", "category"], tmp_path, monkeypatch
    )
    assert forced.exit_code == 2
    assert "Remove -o text" in forced.stderr
    assert "Pass --json" not in forced.stderr
    plain = _invoke(["todo", "--fields", "category"], tmp_path, monkeypatch)
    assert plain.exit_code == 2
    assert "Pass --json" in plain.stderr


def test_explicit_text_is_not_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    result = _invoke(["-o", "text", "skills", "list"], tmp_path, monkeypatch)
    assert result.exit_code == 0, result.output
    # Text mode renders the table on stdout as command data; an
    # empty-stdout regression must not pass via the JSONDecodeError alone.
    assert "rebrew-data-analysis" in result.stdout
    with pytest.raises(json.JSONDecodeError):
        cli_payload(result)


def _commands(document: dict) -> dict[str, dict]:
    return {command["name"]: command for command in document["commands"]}


@pytest.fixture(scope="module")
def _schema_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    def build(directory: Path) -> None:
        with pytest.MonkeyPatch.context() as mp:
            result = _invoke(["schema"], directory, mp)
        assert result.exit_code == 0, result.output
        (directory / "schema.json").write_text(result.stdout, encoding="utf-8")

    directory, _ = build_once(tmp_path_factory, "clispec-document", build)
    return directory / "schema.json"


@pytest.fixture
def schema_document(_schema_path: Path) -> dict:
    return json.loads(_schema_path.read_bytes())


_WRITING = (
    "lint",
    "diff",
    "binary extract show",
    "binary asm show",
    "binary forms",
    "match solutions",
    "binsync summary",  # seeds the per-peer baselines and adds and removes git worktrees
)
_SAME_LEAF_READERS = ("binsync diff", "skills show", "blocker show", "binary extract list")
_NEGATIVES = (
    ("init", "--wizard", "--no-wizard"),
    ("cfg target add", "--copy", "--no-copy"),
    ("binary asm show", "--annotate", "--no-annotate"),
    ("match run", "--compare-obj", "--no-compare-obj"),
    ("match batch", "--seed-solved", "--no-seed-solved"),
)
_HELP_WITHOUT_EM_DASH = (
    ["verify", "--help"],
    ["source", "document-unmatched", "--help"],
    ["source", "import-related", "--help"],
    ["build", "postlink", "--help"],
    ["build", "round-trip", "--help"],
    ["toolchain", "vendor", "--help"],
    ["toolchain", "smoke", "--help"],
    ["toolchain", "check-updates", "--help"],
    ["binsync", "export", "--help"],
    ["diagnose", "stack", "--help"],
    ["coverage", "report", "--help"],
    ["todo", "--help"],
)


def test_writers_are_classified_by_full_path(schema_document: dict) -> None:
    commands = _commands(schema_document)
    for path in _WRITING:
        assert commands[path]["effects"] != "read_only", path
    for path in _SAME_LEAF_READERS:
        assert commands[path]["effects"] == "read_only", path
    lint_flags = {arg["name"] for arg in commands["lint"]["args"]}
    diff_flags = {arg["name"] for arg in commands["diff"]["args"]}
    asm_flags = {arg["name"] for arg in commands["binary asm show"]["args"]}
    assert "--fix" in lint_flags
    assert "--fix-blocker" in diff_flags
    assert {"--format", "--inline-c", "--output"} <= asm_flags
    assert commands["build sweep-link-flags"]["effects"] == "non_idempotent"
    assert commands["types apply"]["effects"] == "idempotent"


def test_negative_spellings_stay_on_the_same_parameter(schema_document: dict) -> None:
    commands = _commands(schema_document)
    for path, positive, negative in _NEGATIVES:
        args = commands[path]["args"]
        owned = [
            arg
            for arg in args
            if arg["name"] in {positive, negative} or arg.get("negative") == negative
        ]
        assert len(owned) == 1, (path, [arg["name"] for arg in args])
        arg = owned[0]
        assert arg["name"] == positive
        assert arg["negative"] == negative
        assert arg["type"] == "boolean"
        assert arg.get("default") is True
        assert not any(item["name"] == negative for item in args)


def test_json_is_a_command_argument(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, schema_document: dict
) -> None:
    document = schema_document
    assert "--json" not in {arg["name"] for arg in document["global_args"]}
    commands = _commands(document)
    skills = {arg["name"]: arg for arg in commands["skills list"]["args"]}
    assert skills["--json"]["type"] == "boolean"
    assert skills["--json"]["description"] == "Output results as JSON"
    assert "--quiet" not in skills
    assert "--verbose" not in skills
    assert "--version" not in skills
    schema_args = {arg["name"] for arg in commands["schema"].get("args", [])}
    # The document is already JSON. A --json flag would be a no-op, and
    # -o text must not turn it into prose.
    assert "--json" not in schema_args
    asm = {arg["name"]: arg for arg in commands["binary asm show"]["args"]}
    assert "file" in asm["--output"]["description"].lower()
    assert asm["--json"]["type"] == "boolean"

    before = _invoke(["--json", "skills", "list"], tmp_path, monkeypatch)
    assert before.exit_code == 2
    after = _invoke(["skills", "list", "--json"], tmp_path, monkeypatch)
    assert after.exit_code == 0, after.output
    assert isinstance(cli_payload(after)["items"], list)
    rejected = _invoke(["schema", "--json"], tmp_path, monkeypatch)
    assert rejected.exit_code == 2
    forced = _invoke(["-o", "text", "schema"], tmp_path, monkeypatch)
    assert forced.exit_code == 0, forced.output
    assert cli_payload(forced)["clispec"] == "0.3"
    selected = _invoke(["-o", "json", "schema", "skills", "list"], tmp_path, monkeypatch)
    assert selected.exit_code == 0, selected.output
    assert list(_commands(cli_payload(selected))) == ["skills list"]


def test_lint_quiet_suppresses_warnings(schema_document: dict) -> None:
    document = schema_document
    global_quiet = next(arg for arg in document["global_args"] if arg["name"] == "--quiet")
    quiet = next(arg for arg in _commands(document)["lint"]["args"] if arg["name"] == "--quiet")
    assert quiet["short"] == "-q"
    assert quiet["type"] == "boolean"
    assert quiet["description"] == "Only show errors, suppress warnings"
    assert quiet["description"] != global_quiet["description"]


@pytest.mark.parametrize("argv", _HELP_WITHOUT_EM_DASH, ids=lambda argv: " ".join(argv[:-1]))
def test_listed_help_has_no_em_dash(
    argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _invoke(argv, tmp_path, monkeypatch)
    assert result.exit_code == 0, result.output
    assert "\u2014" not in result.stdout
    assert "\u2014" not in result.stderr


def test_json_failure_envelope_is_last_stderr_line(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _invoke(["-o", "json", "skills", "show", "no-such-skill"], tmp_path, monkeypatch)
    assert result.exit_code == 2
    envelope = json.loads(result.stderr.strip().splitlines()[-1])
    error = envelope["error"]
    assert error["kind"] == "failure"
    assert "no-such-skill" in error["message"]
    assert "hint" in error
    assert result.stdout.strip() == ""


def test_filtered_schema_skips_sibling_commands() -> None:
    from unittest.mock import patch

    import typer

    from rebrew.clispec import build_schema

    root = typer.Typer()

    @root.callback()
    def group() -> None:
        pass

    @root.command("sibling")
    def sibling() -> None:
        pass

    @root.command()
    def inferred_name() -> None:
        pass

    full = build_schema(root)
    expected = _commands(full)["inferred-name"]
    with patch.object(
        typer.main, "get_command_from_info", wraps=typer.main.get_command_from_info
    ) as build:
        assert build_schema(root, path="inferred-name")["commands"] == [expected]
    reflected = [call.kwargs["command_info"].callback for call in build.call_args_list]
    assert reflected == [inferred_name]


def test_schema_multiple_paths_and_unknown_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`rebrew schema <a b> <c d>` segments words into known commands.

    The fallback in ``schema_cmd`` exists because a single joined path
    (``test verify skills list``) matches nothing; a regression that
    dropped it would error on every multi-path invocation, and one that
    mistook the longest match would silently return the wrong subtree.
    """
    multi = _invoke(["schema", "test", "verify", "skills", "list"], tmp_path, monkeypatch)
    assert multi.exit_code == 0, multi.output
    # `paths=` keeps each matched command plus its group parent row.
    assert sorted(_commands(cli_payload(multi))) == ["skills list", "test", "verify"]

    nested = _invoke(["schema", "binary", "functions"], tmp_path, monkeypatch)
    assert nested.exit_code == 0, nested.output
    assert list(_commands(cli_payload(nested))) == ["binary functions"]

    unknown = _invoke(["schema", "no-such-command-xyz"], tmp_path, monkeypatch)
    assert unknown.exit_code == 2
    assert "no command matches 'no-such-command-xyz'" in unknown.output
    assert unknown.stdout.strip() == ""

    half_known = _invoke(["schema", "test", "no-such-leaf"], tmp_path, monkeypatch)
    assert half_known.exit_code == 2
    assert "no command matches 'test no-such-leaf'" in half_known.output


def test_schema_unknown_path_suggests_close_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _invoke(["schema", "statsu"], tmp_path, monkeypatch)
    assert result.exit_code == 2
    assert not result.stdout
    assert "Did you mean 'status'?" in result.stderr

    nested = _invoke(["schema", "test", "verfy"], tmp_path, monkeypatch)
    assert nested.exit_code == 2
    assert "Did you mean 'test verify'?" in nested.stderr


def test_help_unknown_route_suggests_close_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _invoke(["help", "statsu"], tmp_path, monkeypatch)
    assert result.exit_code == 2
    assert "Did you mean 'status'?" in result.stderr

    nested = _invoke(["help", "binary", "functionz"], tmp_path, monkeypatch)
    assert nested.exit_code == 2
    assert "Did you mean 'binary function'" in nested.stderr


def test_fast_dispatch_warnings_once_and_force_color_off(tmp_path: Path) -> None:
    """Fast `status --json` matches run_cli: config warning once, no ANSI.

    Regression: the fast path skipped ``run_cli``'s ``ConfigWarning``
    suppression and ``FORCE_COLOR=0`` handling, duplicating the warning
    (once as a Python warning display) and leaking ANSI into pipes.
    """
    import os

    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game"\n\n'
        '[targets.game]\nbinary = "game.exe"\nmodule = "GAME"\n'
        'reversed_dir = "src"\narch = "x86_32"\n',
        encoding="utf-8",
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")

    def _run(extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        env = {**os.environ, **extra_env}
        return subprocess.run(
            [sys.executable, "-m", "rebrew.app.main", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=tmp_path,
            env=env,
            check=False,
        )

    result = _run({})
    assert result.returncode == 0, result.stderr
    json.loads(result.stdout)
    assert result.stderr.count("target binary not found") == 1, result.stderr
    assert "ConfigWarning:" not in result.stderr

    forced_off = _run({"FORCE_COLOR": "0"})
    assert forced_off.returncode == 0, forced_off.stderr
    assert "\x1b[" not in forced_off.stderr
    assert "\x1b[" not in forced_off.stdout


def test_fast_callable_generic_failure_and_interrupt_envelopes(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Fast failures mirror run_cli: exit 2 envelope, Ctrl+C exit 130."""
    import rebrew.app.main as app_main

    def _raise_value() -> None:
        raise ValueError("boom")

    with pytest.raises(SystemExit) as exited:
        app_main._run_fast_callable(_raise_value, json_mode=True)
    assert exited.value.code == 2
    error = json.loads(capsys.readouterr().err.splitlines()[-1])["error"]
    assert error == {"kind": "failure", "message": "boom", "hint": ""}

    def _raise_personal() -> None:
        raise ValueError("/home/alice/x.c bob@example.com https://u:p@h/p?q=s")

    with pytest.raises(SystemExit):
        app_main._run_fast_callable(_raise_personal, json_mode=True)
    error = json.loads(capsys.readouterr().err.splitlines()[-1])["error"]
    assert error["message"] == "/x.c [redacted-email] https://h/p"

    def _raise_interrupt() -> None:
        raise KeyboardInterrupt

    with pytest.raises(SystemExit) as exited:
        app_main._run_fast_callable(_raise_interrupt, json_mode=True)
    assert exited.value.code == 130
    error = json.loads(capsys.readouterr().err.splitlines()[-1])["error"]
    assert error["kind"] == "interrupted"


def test_plugin_leaf_names_do_not_grant_read_only_effects() -> None:
    import typer

    from rebrew.clispec import build_schema

    root = typer.Typer()
    plugin = typer.Typer()
    root.add_typer(plugin, name="plugin")

    @plugin.command()
    def show() -> None:
        """Plugin-defined command."""

    assert _commands(build_schema(root))["plugin show"]["effects"] == "non_idempotent"


def test_pure_reports_are_read_only_in_schema(schema_document: dict) -> None:
    commands = _commands(schema_document)
    assert commands["build compare-objects"]["effects"] == "read_only"
    assert commands["build link-providers"]["effects"] == "read_only"
    assert commands["source check-symbol-rewrites"]["effects"] == "read_only"
    # cmake-sources writes the include by default; only --dry-run is read-only.
    assert commands["build cmake-sources"]["effects"] == "non_idempotent"
    # source graph writes with --output and has no output --fields selector.
    assert commands["source graph"]["effects"] == "non_idempotent"


def test_schema_unknown_path_error_follows_declared_format(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``schema`` prints JSON, so its errors are JSON unless ``-o text``.

    The bare ``error:`` prose named neither the invocation nor where help
    lives; text keeps the usage lines every other text usage error has.
    """
    clean = _invoke(["schema", "no-such-command-xyz"], tmp_path, monkeypatch)
    assert clean.exit_code == 2
    assert not clean.stdout
    assert clean.stderr.strip().startswith('{"error":')
    assert '"kind":"usage"' in clean.stderr

    text = _invoke(["-o", "text", "schema", "no-such-command-xyz"], tmp_path, monkeypatch)
    assert text.exit_code == 2
    assert not text.stdout
    assert "\nUsage: rebrew schema" in text.stderr
    assert "Try 'rebrew schema --help' for help." in text.stderr
    assert "no command matches 'no-such-command-xyz'" in text.stderr


def test_subgroup_help_verb_mirrors_root_help(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``rebrew binary help functions`` shows the leaf help, like the root verb."""
    leaf = _invoke(["binary", "help", "functions"], tmp_path, monkeypatch)
    assert leaf.exit_code == 0, leaf.output
    assert "binary functions [OPTIONS]" in " ".join(leaf.stdout.split())

    group = _invoke(["binary", "help"], tmp_path, monkeypatch)
    assert group.exit_code == 0, group.output
    assert "binary [OPTIONS] COMMAND" in " ".join(group.stdout.split())

    unknown = _invoke(["binary", "help", "nosuch"], tmp_path, monkeypatch)
    assert unknown.exit_code == 2
    assert "No such command 'nosuch'" in unknown.stderr

    json_unknown = _invoke(["-o", "json", "binary", "help", "nosuch"], tmp_path, monkeypatch)
    assert json_unknown.exit_code == 2
    assert json_unknown.stderr.strip().startswith('{"error":')


def test_fast_dispatch_log_lines_use_cli_formatter(tmp_path: Path) -> None:
    """Fast-path log lines carry timestamp/level/logger name.

    Regression: ``status --json`` warned through logging's bare
    ``lastResort`` handler while ``-o json`` used the formatted handler
    from ``configure_logging``.
    """
    import os

    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game"\n\n'
        '[targets.game]\nbinary = "game.exe"\nmodule = "GAME"\n'
        'reversed_dir = "missing-src"\narch = "x86_32"\n',
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["REBREW_LOG_LEVEL"] = "DEBUG"
    result = subprocess.run(
        [sys.executable, "-m", "rebrew.app.main", "status", "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=tmp_path,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    json.loads(result.stdout)
    line = next(
        (text for text in result.stderr.splitlines() if "skipping source directory" in text),
        "",
    )
    assert " WARNING rebrew.source.discovery: " in line, result.stderr
    assert " UTC " in line, result.stderr

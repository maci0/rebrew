"""tests/test_json_purity.py: ``--json`` stdout must be pure JSON.

Every ``--json`` CLI invocation must emit ONLY the JSON payload on stdout;
human-facing progress and warnings belong on stderr.  A single preamble line
(LIEF log, "Scanning...", a warning banner) would break ``json.loads`` for
every scripted consumer, so this contract is pinned across the offline CLI
surface using the checked-in binary fixtures (``tests/fixtures/``): no wine,
no vendored toolchain, no network.

The fixture project is assembled in a temp dir per test: the project toml
points at ``original/mini_pe.exe`` (the fixture PE) with one STUB function.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest
from source_util import write_source
from typer.testing import CliRunner

from rebrew.app.main import app

FIXTURES = Path(__file__).parent / "fixtures"

# (argv, allowed exit codes) for commands that need no compiler/toolchain.
_JSON_COMMANDS: list[tuple[str, set[int]]] = [
    ("status --json", {0}),
    ("binary strings --json", {0}),
    ("binary imports list --json", {0}),
    ("binary asm show --json 0x401000", {0}),
    ("binary switches --json 0x401000", {0}),  # no dispatch in the fixture → empty result
    ("binary function --json 0x401000", {0}),
    ("binary xrefs original/mini_pe.exe 0x401000 --json", {0}),
    ("verify --dry-run --json", {1}),  # 1 = candidates awaiting verification
    ("binary analyze --json", {0}),
    ("todo --json", {0}),
    ("lint --json", {0}),
    ("data list --json", {0}),
    (
        "doctor --json",
        {0, 2},
    ),  # 2 = a check failed (e.g. compiler absent in CI); stdout stays pure JSON
    ("cache stats --json", {0}),
    ("cfg show --json", {0}),
    (
        "library scan-signatures --binary original/mini_pe.exe --json",
        {2},
    ),  # 2 = no signatures loaded
    # Session-era commands keep stdout JSON-pure even on error paths.
    ("binary pdb show original/mini_pe.exe --json", {2}),  # 2 = no sibling .pdb
    ("binary analyze --function 0x401000 --json", {0}),
    ("similarity function 0x401000 --json", {0}),
    ("library identify --dry-run --json", {0}),
    ("binary functions original/mini_pe.exe --json", {0, 2}),  # 2 = rizin absent
    ("binsync export bsx --dry-run --json", {0}),
    ("binsync import bsx --dry-run --json", {2}),  # 2 = no state dir yet
    ("binsync diff bsx --json", {2}),  # 2 = no state dir yet
    ("coverage report --json", {0}),
    (f"library signatures {FIXTURES}/mini.lib --json", {0}),
    ("source document-unmatched --json", {0}),
    ("coverage catalog --json", {0}),
    ("skeleton --json 0x401000", {0}),
    ("build check-data-placement --json", {2}),  # 2 = no rebrew-data.toml in the fixture
    ("build check-text-placement --json", {0, 2}),  # 2 = no built binary in the fixture
    ("build calibrate-bss --json", {2}),  # 2 = no link.txt / layout in the fixture
    ("build layout --json", {0, 2}),
    ("build link-stubs --json", {2}),  # 2 = no rebrew-data.toml in the fixture
    ("build sweep-link-flags --json", {2}),  # 2 = no link.txt in the fixture
    ("diff --json src/SERVER/fcn.c", {0, 2}),
    ("binary extract list --json", {0}),
    ("diagnose config --json src/SERVER/fcn.c", {0}),
    ("binary pe --json", {0}),
    ("export context --json", {0}),
    ("source graph --json", {0}),
    ("binary crypto --json", {0}),
    ("binary fingerprints --json", {0}),
    ("source rename --json 0x401000 newname --dry-run", {0}),
    ("blocker show --json 0x401000", {0}),
    ("dev refactor --json", {0}),
    ("build layout-map --json", {0}),
    ("source inline-strings --json", {0, 2}),
    ("library match --json", {0, 2}),
    ("library crt-match --json", {0, 2}),
    ("library identify --json", {0}),
    ("binary switches --json", {0, 2}),
    ("match partitions --json", {0}),
    ("diagnose near --json src/SERVER/fcn.c", {0, 2}),
    ("orphans list --json", {0}),
    ("match solutions --json", {0}),
    ("export symbols --json", {0}),
    ("diagnose stack --json src/SERVER/fcn.c", {0, 2}),
    ("coverage export --output snapshots/ --json", {0, 2}),
    ("build postlink --json build/x.dll original/mini_pe.exe", {0, 2}),
    ("build round-trip --json", {0}),
    ("prove --json src/SERVER/fcn.c", {0, 2}),
    ("match run --json src/SERVER/fcn.c --dry-run", {0, 2}),
    ("decompile --json 0x401000", {0, 2}),
    ("source fix --json src/SERVER/fcn.c --dry-run", {0}),
    ("match climb --json src/SERVER/fcn.c --dry-run", {0, 2}),
    ("sync push --json", {0, 2}),
    ("build symbol-stubs --json", {0, 2}),
    ("build link-order --json", {0, 2}),
    ("build order-sources --json src/SERVER/fcn.c", {0}),
    ("similarity binary --json original/mini_pe.exe", {0, 2}),
    ("test --json", {0, 1, 2}),
    ("verify --json", {0, 1, 2}),
    ("types check --json", {0}),
    ("source split src/SERVER/fcn.c --dry-run --json", {0, 2}),
    ("skills list --json", {0}),
    ("source security --json", {0}),
    ("types recover --json", {0, 2}),
    ("diagnose drift --json src/SERVER/fcn.c", {0, 2}),
]

_PROJECT_TOML = """\
[project]
name = "jsonprobe"
default_target = "SERVER"
jobs = 1

[targets."SERVER"]
binary = "original/mini_pe.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/SERVER"
bin_dir = "bin/SERVER"
source_ext = ".c"
module = "SERVER"

[compiler]
profile = "mingw-16.2.0"
runner = ""
command = "i686-w64-mingw32-gcc"
includes = ""
libs = ""
cflags = "-O2"
base_cflags = ""
timeout = 60
"""


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Assemble a minimal rebrew project around the fixture PE."""
    root = tmp_path / "project"
    (root / "original").mkdir(parents=True)
    (root / "src" / "SERVER").mkdir(parents=True)
    (root / "bin" / "SERVER").mkdir(parents=True)
    shutil.copy(FIXTURES / "mini_pe.exe", root / "original" / "mini_pe.exe")
    (root / "rebrew-project.toml").write_text(_PROJECT_TOML, encoding="utf-8")
    (root / "src" / "SERVER" / "function_structure.json").write_text(
        json.dumps(
            [
                {"va": 0x00401000, "size": 11, "name": "_func1"},
                {"va": 0x00401010, "size": 10, "name": "_func2"},
            ]
        ),
        encoding="utf-8",
    )
    write_source(
        root / "src" / "SERVER" / "fcn.c",
        "/* ADDRESS: SERVER 0x00401000 */\nint __cdecl _func1(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x00401000": {"kind": "FUNCTION"}},
    )
    # Hermetic FLIRT scan: a sibling recondb checkout on the host
    # would otherwise load standard sigs and flip flirt's exit code.
    empty_sigs = tmp_path / "no-flirt-sigs"
    empty_sigs.mkdir()
    monkeypatch.setenv("REBREW_FLIRT_SIGS_DIR", str(empty_sigs))
    monkeypatch.chdir(root)
    return root


@pytest.mark.parametrize(
    ("argv", "exit_codes"),
    _JSON_COMMANDS,
    ids=[argv.replace(" ", "_") for argv, _ in _JSON_COMMANDS],
)
def test_json_stdout_is_pure_json(project: Path, argv: str, exit_codes: set[int]) -> None:
    """stdout is exactly one JSON document: json.loads succeeds on it."""
    # ``binsync export`` gates on the optional ``binsync`` extra (declib)
    # before it can emit the success payload this file pins; without the
    # extra a bare ``uv sync`` venv exits 2 naming the fix instead. The
    # sibling import/diff cases already expect 2 for a missing state dir,
    # so they still pin the JSON error envelope. Skip only the export-success
    # row when declib is absent, matching the declib-gated binsync test files.
    if argv.startswith("binsync export") and importlib.util.find_spec("declib") is None:
        pytest.skip("binsync extra (declib) not installed; run 'make setup'")
    if argv == "match partitions --json":
        source = project / "src" / "SERVER" / "fcn.c"
        write_source(
            source,
            source.read_text(encoding="utf-8"),
            encoding="utf-8",
            metadata_fields={"SERVER.0x00401000": {"kind": "FUNCTION", "size": 11}},
        )
    result = CliRunner().invoke(app, argv.split())
    assert result.exit_code in exit_codes, (
        f"rebrew {argv} exited {result.exit_code}, want {sorted(exit_codes)}:\n{result.output}"
    )
    if result.stdout.strip():
        payload = json.loads(result.stdout)
        assert isinstance(payload, (dict, list))
        return
    assert result.exit_code != 0, f"rebrew {argv} --json produced empty stdout on success"
    envelope = json.loads(result.stderr.strip().splitlines()[-1])
    assert set(envelope["error"]) >= {"kind", "message", "hint"}


@pytest.mark.parametrize(
    ("option", "key"),
    [("--link-config", "link_toml"), ("--layout-config", "layout_toml")],
)
def test_gen_layout_config_json(
    project: Path, monkeypatch: pytest.MonkeyPatch, option: str, key: str
) -> None:
    import tomllib

    from test_layout_meta import _make_pe

    (project / "original" / "mini_pe.exe").write_bytes(_make_pe([b".text", b".data", b".rdata"]))
    monkeypatch.setattr(
        "rebrew.buildsys.gen_layout._import_lib_symbols_from_image", lambda _stem: set()
    )
    runner = CliRunner()
    plain = runner.invoke(app, ["build", "layout", option])
    assert plain.exit_code == 0, plain.output
    assert tomllib.loads(plain.stdout)
    result = runner.invoke(app, ["build", "layout", option, "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.stdout)
    assert payload[key] + "\n" == plain.stdout


def test_gen_layout_asks_for_libraries_in_import_order(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The failure of the lookup lists the stems; a set changed their order from run to run."""
    from rebrew.buildsys import gen_layout
    from rebrew.formats.pe_image import PeImport

    stems = ["USER32", "msvcrt", "KERNEL32", "GDI32", "ADVAPI32", "ole32"]
    asked: list[list[str]] = []
    sections, exports, _, pe = gen_layout.parse_pe(
        (project / "original" / "mini_pe.exe").read_bytes()
    )
    imports = [PeImport(f"{stem}.dll", f"f{n}", None) for stem in stems for n in range(2)]
    monkeypatch.setattr(gen_layout, "parse_pe", lambda _data: (sections, exports, imports, pe))
    monkeypatch.setattr(
        gen_layout,
        "_import_lib_symbols_from_image_batch",
        lambda names: asked.append(names) or set(),
    )
    result = CliRunner().invoke(app, ["build", "layout", "--dry-run"])
    assert result.exit_code == 0, result.output
    assert asked == [stems]


def test_verify_chatter_goes_to_stderr(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Human progress lines (verify's "Scanning...") must never reach stdout."""
    result = CliRunner().invoke(app, ["verify", "--dry-run", "--json"])
    assert "Scanning" in result.stderr  # on stderr, where consumers can ignore it
    json.loads(result.stdout)  # and stdout stays pure

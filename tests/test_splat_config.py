"""Tests for rebrew.buildsys.splat_config: reading a splat config and `rebrew source import-splat`.

The fixture under ``fixtures/splat_config/`` is a hand-written splat config for
a minimal PE built here (``_build_pe``), so these tests exercise the real path:
parse the YAML, plan against a real project directory, and write through the
same writers the project's other tools use.
"""

from __future__ import annotations

import os
import shutil
import struct
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from cli_json import cli_payload
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st
from source_util import write_source
from typer.testing import CliRunner

import rebrew.buildsys.splat_config as splat_config
from rebrew.buildsys.splat_config import (
    UNKNOWN_OPTION_REASON,
    ImportPlan,
    SplatConfig,
    load_symbols,
    parse_splat_config,
    parse_splat_text,
    parse_yaml_subset,
)

runner = CliRunner()

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "splat_config"
_WIN32_APP_YAML = FIXTURE_DIR / "win32_app.yaml"
#: Fixture text read once at import; hypothesis draws and ``_stage_splat``
#: reuse it instead of re-reading the same 1.25 KiB file per call.
_WIN32_APP_TEXT = _WIN32_APP_YAML.read_text(encoding="utf-8")
SYMBOL_FILES = ("symbol_addrs.txt", "undefined_funcs_auto.txt", "undefined_syms_auto.txt")

IMAGE_BASE = 0x400000
FILE_ALIGN = 0x200
SEC_ALIGN = 0x1000
TEXT_RVA = 0x1000
DATA_RVA = 0x2000
BSS_RVA = 0x3000
BSS_SIZE = 0x100
#: Spans the fixture config's segments declare (rom 0x200..0x400, 0x400..0x600).
SEGMENT_SPAN = 0x200

TEXT_BYTES = bytes([0x55, 0x89, 0xE5, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x5D, 0xC3]) + b"\x90" * 9
DATA_BYTES = b"fixture data\x00\x00\x00\x00"

PROJECT_TOML = """\
[project]
name = "fixture"
default_target = "fixture.exe"

[targets."fixture.exe"]
binary = "original/fixture.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/fixture.exe"
bin_dir = "bin/fixture.exe"
source_ext = ".c"
module = "FIXTURE"

[compiler]
profile = "msvc-6.0"
# A non-empty host command keeps config loading off the toolchain registry
# (an image-backed profile with an empty command resolves through it).
command = "wine CL.EXE"
runner = "wine"
"""

#: A config with only the fields the parser requires, for the error paths.
MINIMAL_YAML = """\
options:
  basename: fixture.exe
  target_path: "fixture.exe"
  platform: win32
  compiler: MSVC6
  symbol_addrs_path: symbol_addrs.txt
segments:
  - name: text
    type: code
    start: 0x200
    vram: 0x00401000
    subsegments:
      - [0x200, text, main_text]
  - [0x400]
"""


def _section_header(
    name: bytes, vsize: int, vaddr: int, rsize: int, rptr: int, chars: int
) -> bytes:
    return struct.pack(
        "<8sIIIIIIHHI", name.ljust(8, b"\x00")[:8], vsize, vaddr, rsize, rptr, 0, 0, 0, 0, chars
    )


@cache
def _build_pe() -> bytes:
    """A minimal PE32 with .text/.data/.bss at the VAs the fixture config claims.

    Built once per process; staging and byte-equality checks reuse it.
    """
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x14C, 3, 0, 0, 0, 0xE0, 0x010F)
    size_of_image = BSS_RVA + BSS_SIZE
    opt = struct.pack("<H", 0x10B)
    opt += struct.pack("<BB", 6, 0)
    opt += struct.pack("<I", SEGMENT_SPAN)  # SizeOfCode
    opt += struct.pack("<I", SEGMENT_SPAN)  # SizeOfInitializedData
    opt += struct.pack("<I", BSS_SIZE)  # SizeOfUninitializedData
    opt += struct.pack("<I", TEXT_RVA)  # AddressOfEntryPoint
    opt += struct.pack("<I", TEXT_RVA)  # BaseOfCode
    opt += struct.pack("<I", DATA_RVA)  # BaseOfData
    opt += struct.pack("<I", IMAGE_BASE)
    opt += struct.pack("<I", SEC_ALIGN)
    opt += struct.pack("<I", FILE_ALIGN)
    opt += struct.pack("<HH", 4, 0)
    opt += struct.pack("<HH", 0, 0)
    opt += struct.pack("<HH", 4, 0)
    opt += struct.pack("<I", 0)  # Win32VersionValue
    opt += struct.pack("<I", size_of_image)
    opt += struct.pack("<I", FILE_ALIGN)  # SizeOfHeaders
    opt += struct.pack("<I", 0)  # CheckSum
    opt += struct.pack("<H", 3)  # Subsystem (console)
    opt += struct.pack("<H", 0)
    opt += struct.pack("<I", 0x100000)
    opt += struct.pack("<I", 0x1000)
    opt += struct.pack("<I", 0x100000)
    opt += struct.pack("<I", 0x1000)
    opt += struct.pack("<I", 0)  # LoaderFlags
    opt += struct.pack("<I", 16)  # NumberOfRvaAndSizes
    opt += b"\x00" * (16 * 8)  # data directories
    assert len(opt) == 0xE0

    sections = b""
    sections += _section_header(
        b".text", len(TEXT_BYTES), TEXT_RVA, SEGMENT_SPAN, FILE_ALIGN, 0x60000020
    )
    sections += _section_header(
        b".data", len(DATA_BYTES), DATA_RVA, SEGMENT_SPAN, FILE_ALIGN * 2, 0xC0000040
    )
    sections += _section_header(b".bss", BSS_SIZE, BSS_RVA, 0, 0, 0xC0000080)

    header = bytes(dos) + b"PE\x00\x00" + coff + opt + sections
    header = header.ljust(FILE_ALIGN, b"\x00")
    text = TEXT_BYTES.ljust(SEGMENT_SPAN, b"\x00")
    data = DATA_BYTES.ljust(SEGMENT_SPAN, b"\x00")
    return header + text + data


def _stage_splat(tmp_path: Path) -> Path:
    """Write the committed fixture plus its PE into *tmp_path*, return the YAML."""
    cfg_dir = tmp_path / "splat"
    cfg_dir.mkdir()
    for name in SYMBOL_FILES:
        shutil.copy2(FIXTURE_DIR / name, cfg_dir / name)
    yaml_path = cfg_dir / "win32_app.yaml"
    yaml_path.write_text(_WIN32_APP_TEXT)
    (cfg_dir / "fixture.exe").write_bytes(_build_pe())
    return yaml_path


def _write_minimal_config(tmp_path: Path, **replacements: str) -> Path:
    """MINIMAL_YAML written into *tmp_path*, with ``old`` -> ``new`` substitutions."""
    cfg_dir = tmp_path / "minimal"
    cfg_dir.mkdir(exist_ok=True)
    text = MINIMAL_YAML
    for old, new in replacements.items():
        assert old in text, f"MINIMAL_YAML has no {old!r}"
        text = text.replace(old, new)
    yaml_path = cfg_dir / "minimal.yaml"
    yaml_path.write_text(text, encoding="utf-8")
    return yaml_path


def _invoke(args: list[str]) -> Any:
    """Invoke the CLI callback without composing the umbrella app.

    ``splat_config.main`` is registered as a plain command on a fresh app, the
    same shape direct module execution uses, so the
    tests exercise the CLI function without composing the umbrella app (and
    without depending on the toolchain registry that the umbrella's other
    components resolve at import time).
    """
    import typer

    standalone = typer.Typer()
    standalone.command()(splat_config.main)
    return runner.invoke(standalone, args)


def _make_project(root: Path) -> None:
    """A minimal project with the fixture PE already in ``original/``."""
    (root / "src" / "fixture.exe").mkdir(parents=True, exist_ok=True)
    (root / "original").mkdir(parents=True, exist_ok=True)
    (root / "original" / "fixture.exe").write_bytes(_build_pe())
    (root / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")


class TestYamlSubset:
    def test_block_mapping_sequence_and_flow(self) -> None:
        doc = parse_yaml_subset(
            "# leading comment\n"
            "options:\n"
            "  basename: 'quoted value'\n"
            "  flag: True\n"
            "  order: ['.text', \".data\"]\n"
            "  ptr: 0x00401000\n"
            "segments:\n"
            "  - name: text\n"
            "    type: code\n"
            "    start: 0x200\n"
            "    subsegments:\n"
            "      - [0x200, text, main_text]\n"
            "  - { name: bss, type: bss, bss_size: 0x100 }\n"
            "  - [0x600]\n"
        )
        assert doc["options"]["basename"] == "quoted value"
        assert doc["options"]["flag"] is True
        assert doc["options"]["order"] == [".text", ".data"]
        assert doc["options"]["ptr"] == 0x00401000
        seg = doc["segments"]
        assert seg[0]["name"] == "text"
        assert seg[0]["subsegments"] == [[0x200, "text", "main_text"]]
        assert seg[1] == {"name": "bss", "type": "bss", "bss_size": 0x100}
        assert seg[2] == [0x600]

    @pytest.mark.parametrize(
        ("text", "needle"),
        [
            ("options:\n\tbasename: x\n", "tab indentation"),
            ("options:\n  note: |\n    text\n", "block scalar"),
            ("options:\n  x: &anchor 1\n", "anchors"),
            ("options:\n  x: 1\n  x: 2\n", "duplicate key"),
            ("options:\n  x: [1, 2\n", "unterminated flow sequence"),
            ("---\n...\n", "multiple documents"),
        ],
    )
    def test_refuses_constructs_outside_the_subset(self, text: str, needle: str) -> None:
        with pytest.raises(ValueError) as exc:
            parse_yaml_subset(text)
        assert needle in str(exc.value)

    def test_refusal_names_the_line(self) -> None:
        with pytest.raises(ValueError) as exc:
            parse_yaml_subset("options:\n  x: 1\n  y:\n\tz: 2\n")
        assert "line 4" in str(exc.value)


def _assert_yaml_subset_value(val: Any) -> None:
    """``parse_yaml_subset`` returns {} for an empty document, else a mapping
    or sequence at the root; nested values are YAML scalars/containers only,
    with None only as a nested value (a root null is refused, see parser)."""
    assert type(val) in (dict, list), f"root must be dict/list, got {type(val).__name__}: {val!r}"
    _assert_yaml_subset_tree(val)


def _assert_yaml_subset_tree(val: Any) -> None:
    if isinstance(val, dict):
        for k, v in val.items():
            assert isinstance(k, str), f"non-str key {k!r}"
            _assert_yaml_subset_tree(v)
    elif isinstance(val, list):
        for item in val:
            _assert_yaml_subset_tree(item)
    else:
        assert val is None or type(val) in (str, int, float, bool), f"bad scalar {val!r}"


class TestYamlSubsetFuzz:
    @settings(max_examples=200, deadline=None)
    @given(st.text())
    @example("options:\n  x: 1\n")
    def test_parse_yaml_subset_adversarial_text_clean_exception(self, text: str) -> None:  # type: ignore[misc]
        """Arbitrary strings into parse_yaml_subset must return a valid parsed
        structure or cleanly raise ValueError (never unhandled crash).

        The ``@example`` pins the accepted arm: arbitrary text almost
        always raises, so an always-refusing parser would pass vacuously.
        """
        try:
            val = parse_yaml_subset(text)
        except ValueError:
            return
        _assert_yaml_subset_value(val)

    @settings(max_examples=200, deadline=None)
    @given(
        st.text(
            alphabet=" \t\n:-[]{}\"'\\0123456789abcdefABCDEFxX,#\r",
            max_size=300,
        )
    )
    @example("options:\n  x: 1\n")
    def test_parse_yaml_subset_syntax_chars_fuzz(self, text: str) -> None:  # type: ignore[misc]
        """Adversarial sequences of YAML syntax and delimiter tokens must raise
        ValueError or parse cleanly into a structure."""
        try:
            val = parse_yaml_subset(text)
        except ValueError:
            return
        _assert_yaml_subset_value(val)

    @settings(max_examples=100, deadline=None)
    @given(
        st.dictionaries(
            keys=st.from_regex(r"[a-z][a-z0-9_]{0,10}", fullmatch=True),
            values=st.one_of(
                st.integers(min_value=-10000, max_value=100000),
                st.booleans(),
                st.from_regex(r"[a-zA-Z0-9_\.]{1,20}", fullmatch=True),
                st.lists(
                    st.from_regex(r"[a-zA-Z0-9_\.]{1,15}", fullmatch=True),
                    max_size=5,
                ),
            ),
            max_size=8,
        )
    )
    def test_parse_yaml_subset_structured_roundtrip(self, mapping: dict[str, Any]) -> None:  # type: ignore[misc]
        """Structure-aware fuzzing: valid YAML subset mappings render and
        parse back preserving all keys and values."""
        lines: list[str] = []
        for key, val in mapping.items():
            if isinstance(val, bool):
                lines.append(f"{key}: {'true' if val else 'false'}")
            elif isinstance(val, int):
                lines.append(f"{key}: {val}")
            elif isinstance(val, str):
                lines.append(f"{key}: '{val}'")
            elif isinstance(val, list):
                flow_items = ", ".join(f"'{x}'" for x in val)
                lines.append(f"{key}: [{flow_items}]")
        yaml_text = "\n".join(lines) + "\n"
        parsed = parse_yaml_subset(yaml_text)
        assert isinstance(parsed, dict)
        assert parsed == mapping

    @settings(
        max_examples=150,
        deadline=None,
        suppress_health_check=[HealthCheck.function_scoped_fixture],
    )
    @given(
        st.binary(min_size=1, max_size=64),
        st.integers(min_value=1, max_value=10),
    )
    def test_parse_splat_config_fixture_mutation_clean_rejection(  # type: ignore[misc]
        self, tmp_path: Path, noise: bytes, n_flips: int
    ) -> None:
        """Mutations of the production splat fixture must parse into SplatConfig
        or raise ValueError — never an unhandled exception."""
        fixture_path = _WIN32_APP_YAML
        if not fixture_path.is_file():
            pytest.skip("win32_app.yaml fixture not found")
        content = bytearray(_WIN32_APP_TEXT.encode("utf-8"))
        for i, b in enumerate(noise[:n_flips]):
            idx = (b + i * 13) % len(content)
            content[idx] ^= 0xFF if b & 1 else (b or 1)
        if len(noise) >= 2 and noise[0] & 0x80:
            cut = (noise[1] % max(1, len(content) // 4)) + 1
            mid = len(content) // 3
            del content[mid : mid + cut]

        # tmp_path (auto-cleaned), not NamedTemporaryFile(delete=False): a failure between
        # write and unlink leaked mutated splat files into /tmp.
        # Non-ValueError still fails.
        tmp_yaml = tmp_path / "mutated.yaml"
        tmp_yaml.write_bytes(bytes(content))
        try:
            cfg = parse_splat_config(tmp_yaml)
        except ValueError:
            return
        assert isinstance(cfg, SplatConfig)
        assert cfg.platform == "win32"


class TestParseSplatText:
    """The text seam gives exactly what the file parser gives, without opening a file."""

    def test_equals_the_file_parser_on_the_fixture(self, tmp_path: Path) -> None:
        yaml_path = _stage_splat(tmp_path)
        resolved = yaml_path.resolve()
        assert parse_splat_text(resolved.read_text(encoding="utf-8"), resolved) == (
            parse_splat_config(yaml_path)
        )

    def test_opens_nothing_at_the_anchor(self, tmp_path: Path) -> None:
        yaml_path = _stage_splat(tmp_path)
        anchor = tmp_path / "never-created" / "splat.yaml"
        cfg = parse_splat_text(yaml_path.read_text(encoding="utf-8"), anchor)
        assert not anchor.parent.exists()
        assert cfg.path == anchor and cfg.base_path == anchor.parent
        from_file = parse_splat_config(yaml_path)
        assert cfg.target_path is not None and from_file.target_path is not None
        assert cfg.target_path.relative_to(anchor.parent) == from_file.target_path.relative_to(
            yaml_path.resolve().parent
        )

    def test_reads_an_anonymous_buffer_the_path_parser_cannot_resolve(self) -> None:
        text = _WIN32_APP_TEXT
        descriptor = os.memfd_create("splat-text", os.MFD_CLOEXEC)
        try:
            os.write(descriptor, text.encode())
            buffer = Path(f"/proc/self/fd/{descriptor}")
            # Negative control: resolve() turns the memfd into a name nothing can open.
            with pytest.raises(FileNotFoundError):
                parse_splat_config(buffer)
            with open(descriptor, encoding="utf-8", closefd=False) as handle:
                handle.seek(0)
                assert parse_splat_text(handle.read(), Path("/virtual/splat.yaml")).platform == (
                    "win32"
                )
        finally:
            os.close(descriptor)

    def test_refuses_a_relative_anchor(self) -> None:
        with pytest.raises(ValueError, match="absolute"):
            parse_splat_text("options: {}\n", Path("splat.yaml"))

    def test_errors_name_the_anchor_like_the_file_parser(self, tmp_path: Path) -> None:
        yaml_path = _write_minimal_config(tmp_path, **{"platform: win32": "platform: n64"})
        resolved = yaml_path.resolve()
        with pytest.raises(ValueError) as from_file:
            parse_splat_config(yaml_path)
        with pytest.raises(ValueError) as from_text:
            parse_splat_text(resolved.read_text(encoding="utf-8"), resolved)
        assert str(from_text.value) == str(from_file.value)
        with pytest.raises(ValueError, match="top-level value must be a mapping"):
            parse_splat_text("- a\n- b\n", Path("/virtual/splat.yaml"))

    def test_syntax_error_names_the_virtual_path(self) -> None:
        with pytest.raises(ValueError, match=r"^/virtual/splat\.yaml: line 3"):
            parse_splat_text("options:\n  x: 1\n  x: 2\n", Path("/virtual/splat.yaml"))

    @pytest.mark.parametrize(
        "text",
        [
            "options: " + "[" * 1000 + "0" + "]" * 1000,
            "\n".join("  " * i + "key:" for i in range(1000)),
        ],
    )
    def test_deep_yaml_is_a_path_named_value_error(self, text: str) -> None:
        with pytest.raises(ValueError, match=r"^/virtual/splat\.yaml: line .*nesting"):
            parse_splat_text(text, Path("/virtual/splat.yaml"))

    def test_the_file_parser_still_refuses_non_utf8_bytes(self, tmp_path: Path) -> None:
        yaml_path = tmp_path / "bad.yaml"
        yaml_path.write_bytes(b"options:\n  basename: \xff\xfe\n")
        with pytest.raises(ValueError, match="not readable as UTF-8"):
            parse_splat_config(yaml_path)
        with pytest.raises(ValueError, match="splat config not found"):
            parse_splat_config(tmp_path / "missing.yaml")

    @settings(max_examples=60, deadline=None)
    @given(st.text(max_size=400))
    @example(text=_WIN32_APP_TEXT)
    def test_arbitrary_text_is_a_model_or_a_value_error(self, text: str) -> None:  # type: ignore[misc]
        """Non-vacuity: random text never satisfies the required-field gate
        (0 accepted in 1000 draws), so without the fixture ``@example`` a
        parser rejecting every text passed on the ``except`` path alone."""
        message = ""
        try:
            cfg = parse_splat_text(text, Path("/virtual/splat.yaml"))
        except ValueError as exc:
            message = str(exc)
        if message:
            return
        assert isinstance(cfg, SplatConfig)
        # isinstance alone passes for a half-populated model: a successful
        # parse must carry the required fields consumers dereference.
        assert cfg.platform and cfg.compiler and cfg.basename
        assert cfg.target_path is not None
        assert cfg.segments
        assert cfg.path == Path("/virtual/splat.yaml")


class TestParseSplatConfig:
    def test_reads_the_fixture_surface(self, tmp_path: Path) -> None:
        cfg = parse_splat_config(_stage_splat(tmp_path))
        assert cfg.platform == "win32"
        assert cfg.compiler == "MSVC6"
        assert cfg.basename == "fixture.exe"
        assert cfg.target_path == tmp_path / "splat" / "fixture.exe"
        assert cfg.rom_end == 0x600
        assert [s.name for s in cfg.segments] == ["header", "text", "data", "bss"]
        text = cfg.segments[1]
        assert (text.kind, text.rom_start, text.rom_end, text.vram) == (
            "code",
            0x200,
            0x400,
            0x00401000,
        )
        assert text.rom_size == 0x200
        assert text.subsegments[0].kind == "text"
        assert cfg.segments[3].bss_size == 0x100
        assert [p.name for p in cfg.symbol_addrs_paths] == ["symbol_addrs.txt"]
        assert cfg.undefined_funcs_auto_path is not None
        assert cfg.undefined_syms_auto_path is not None

    def test_reports_ignored_keys_with_reasons(self, tmp_path: Path) -> None:
        cfg = parse_splat_config(_stage_splat(tmp_path))
        ignored = {item.key: item.reason for item in cfg.ignored}
        assert "GNU ld directive" in ignored["options.subalign"]
        assert "linker script" in ignored["options.ld_script_path"]
        assert "section order" in ignored["options.section_order"]
        assert ignored["options.unknown_knob"] == UNKNOWN_OPTION_REASON
        assert "sha1" in ignored

    def test_reports_unknown_segment_key_and_subsegment_type(self, tmp_path: Path) -> None:
        yaml_path = _stage_splat(tmp_path)
        yaml_path.write_text(
            yaml_path.read_text(encoding="utf-8")
            .replace("    vram: 0x00401000\n", "    vram: 0x00401000\n    align: 16\n")
            .replace("[0x200, text, main_text]", "[0x200, vtx, main_text]"),
            encoding="utf-8",
        )
        cfg = parse_splat_config(yaml_path)
        ignored = {item.key: item.reason for item in cfg.ignored}
        assert "segments[].align" in ignored
        assert "subsegment type 'vtx'" in ignored

    @pytest.mark.parametrize(
        ("replacements", "message"),
        [
            ({"platform: win32": "platform: n64"}, "platform 'n64'"),
            ({'  target_path: "fixture.exe"\n': ""}, "target_path"),
            ({"  compiler: MSVC6\n": ""}, "compiler"),
        ],
    )
    def test_refuses_invalid_minimal_config(
        self, tmp_path: Path, replacements: dict[str, str], message: str
    ) -> None:
        yaml_path = _write_minimal_config(tmp_path, **replacements)
        with pytest.raises(ValueError) as exc:
            parse_splat_config(yaml_path)
        assert message in str(exc.value)

    def test_refuses_an_oversized_config_before_parsing(self, tmp_path: Path) -> None:
        yaml_path = _write_minimal_config(tmp_path)
        pad = "# " + "x" * (splat_config.SPLAT_MAX_CONFIG_BYTES + 1) + "\n"
        yaml_path.write_text(pad + yaml_path.read_text(encoding="utf-8"), encoding="utf-8")
        with pytest.raises(ValueError) as exc:
            parse_splat_config(yaml_path)
        assert "exceeds" in str(exc.value)


class TestSymbols:
    def test_reads_defined_and_undefined_rows(self, tmp_path: Path) -> None:
        cfg = parse_splat_config(_stage_splat(tmp_path))
        symbols = load_symbols(cfg)
        by_name = {row.name: row for row in symbols.defined}
        assert by_name["entrypoint"].kind == "func"
        assert by_name["entrypoint"].size == 0x13
        assert by_name["g_table"].kind == "u32"
        assert by_name["g_table"].size == 0x10
        assert by_name["imp_KERNEL32_dll_GetTickCount"].detail == "import from KERNEL32.dll"
        assert [row.name for row in symbols.undefined] == ["_printf", "g_outside_image"]
        assert symbols.missing == ()
        # The shared reader drops ``//`` lines, so the fixture's three comment
        # lines (including its forwarded-export note) show up as a count.
        assert symbols.note_lines == 3

    def test_non_utf8_symbol_file_fails_loudly(self, tmp_path: Path) -> None:
        """A stray non-UTF-8 byte must not silently become U+FFFD in a name."""
        cfg = parse_splat_config(_stage_splat(tmp_path))
        sym = cfg.symbol_addrs_paths[0]
        sym.write_bytes(sym.read_bytes() + b"caf\xe9 = 0x401000;\n")
        with pytest.raises(UnicodeDecodeError):
            load_symbols(cfg)

    def test_missing_symbol_file_is_reported(self, tmp_path: Path) -> None:
        yaml_path = _stage_splat(tmp_path)
        (yaml_path.parent / "undefined_funcs_auto.txt").unlink()
        cfg = parse_splat_config(yaml_path)
        symbols = load_symbols(cfg)
        assert [p.name for p in symbols.missing] == ["undefined_funcs_auto.txt"]


class TestPlan:
    def _plan(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ImportPlan:
        yaml_path = _stage_splat(tmp_path)
        project = tmp_path / "project"
        _make_project(project)
        monkeypatch.chdir(project)
        return splat_config.build_plan(parse_splat_config(yaml_path))

    def test_classifies_every_symbol_row(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        plan = self._plan(tmp_path, monkeypatch)
        by_va = {a.va: a for a in plan.annotations}
        assert by_va[0x00401000].kind == "FUNCTION"
        assert by_va[0x00401000].path == "entrypoint.c"
        assert by_va[0x00401020].kind == "LIBRARY"
        assert by_va[0x00401020].module == "OTHER"
        assert by_va[0x00401020].path == "library_other.h"
        assert by_va[0x00402000].kind == "DATA"
        assert by_va[0x00402000].section == ".data"
        assert by_va[0x00402010].declaration == (
            "/* ADDRESS: FIXTURE 0x00402010 */\nextern unsigned int imp_KERNEL32_dll_GetTickCount;\n"
        )
        # The undefined_* function lands inside .text: the config says that code
        # is a library's, so it is a LIBRARY entry with the inferred module.
        assert by_va[0x00401030].kind == "LIBRARY"
        assert by_va[0x00401030].module == "MSVCRT"

        reasons = dict(plan.skipped)
        assert "no rebrew annotation" in reasons["odd_label"]
        assert "outside every code segment" in reasons["outside_segments"]
        assert "lies outside the image" in reasons["g_outside_image"]

    def test_layout_sections_come_from_the_binary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        plan = self._plan(tmp_path, monkeypatch)
        sections = {s.name: s for s in plan.sections}
        assert set(sections) == {".text", ".data"}
        assert sections[".text"].va == TEXT_RVA
        assert sections[".text"].raw == SEGMENT_SPAN
        assert sections[".text"].raw_ptr == FILE_ALIGN
        assert sections[".data"].va == DATA_RVA

    def test_target_metadata(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        plan = self._plan(tmp_path, monkeypatch)
        assert plan.target == "fixture.exe"
        assert plan.module == "FIXTURE"
        assert plan.profile == "msvc-6.0"
        assert (plan.format, plan.arch) == ("pe", "x86_32")
        assert plan.image_base == IMAGE_BASE
        assert plan.copy_binary is True
        assert plan.binary_dest == "original/fixture.exe"

    def test_plan_notes_an_unmapped_splat_compiler(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        yaml_path = _stage_splat(tmp_path)
        yaml_path.write_text(
            yaml_path.read_text(encoding="utf-8").replace("compiler: MSVC6", "compiler: MSVC14"),
            encoding="utf-8",
        )
        project = tmp_path / "project"
        _make_project(project)
        monkeypatch.chdir(project)
        plan = splat_config.build_plan(parse_splat_config(yaml_path))
        assert plan.profile == "msvc-6.0"  # the project's profile, unchanged
        assert any("no rebrew profile" in note for note in plan.notes)

    def test_negative_symbol_size_is_not_a_negative_array_bound(self) -> None:
        # ``-8 % 4 == 0`` in Python, so a negative splat size used to emit
        # ``extern unsigned int g_table[-2];`` into generated source.
        assert splat_config.data_declaration("g_table", "u32", -8) == "extern unsigned int g_table;"
        assert (
            splat_config.data_declaration("g_table", "u32", 16) == "extern unsigned int g_table[4];"
        )


class TestApply:
    def _project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
        yaml_path = _stage_splat(tmp_path)
        project = tmp_path / "project"
        _make_project(project)
        monkeypatch.chdir(project)
        return project, yaml_path

    def test_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        project, yaml_path = self._project(tmp_path, monkeypatch)
        before = sorted(p.name for p in project.rglob("*"))
        result = _invoke([str(yaml_path)])
        assert result.exit_code == 0, result.output
        assert "Dry run: " in result.output
        assert "// FUNCTION:" not in result.output
        assert "// DATA:" not in result.output
        assert "0x00401000" in result.output
        assert "extern unsigned int imp_KERNEL32_dll_GetTickCount;" in result.output
        assert sorted(p.name for p in project.rglob("*")) == before

    def test_write_creates_the_annotations(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project, yaml_path = self._project(tmp_path, monkeypatch)
        result = _invoke([str(yaml_path), "--apply"])
        assert result.exit_code == 0, result.output

        reversed_dir = project / "src" / "fixture.exe"
        function = (reversed_dir / "entrypoint.c").read_text(encoding="utf-8")
        assert function.startswith(
            "/* ADDRESS: FIXTURE 0x00401000 */\nint __cdecl entrypoint(void)\n"
        )
        assert "// FUNCTION:" not in function
        assert "entrypoint(void)" in function

        banner = "/* Library function identities live in rebrew-functions.toml. */\n"
        library = (reversed_dir / "library_other.h").read_text(encoding="utf-8")
        assert library == banner
        crt = (reversed_dir / "library_msvcrt.h").read_text(encoding="utf-8")
        assert crt == banner

        data = (reversed_dir / "data_g_table.c").read_text(encoding="utf-8")
        assert data.startswith("/* ADDRESS: FIXTURE 0x00402000 */\nextern unsigned int g_table[4];")
        assert "// DATA:" not in data

        assert (project / "original" / "fixture.exe").is_file()
        config = (project / "rebrew-project.toml").read_text(encoding="utf-8")
        assert '[targets."fixture.exe".compiler]' in config
        lay = (project / "layout" / "fixture.exe" / "rebrew-layout.toml").read_text(
            encoding="utf-8"
        )
        assert 'source = "splat:win32_app.yaml"' in lay
        assert 'name = ".text"' in lay and "va = 4096" in lay

        from rebrew.metadata.data import get_data_entry
        from rebrew.metadata.functions import get_entry

        functions = (project / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert 'status = "STUB"' in functions
        assert "size = 19" in functions
        assert "seeded from a splat config" in functions
        fn = get_entry(project, 0x00401000, "FIXTURE")
        assert fn["kind"] == "FUNCTION"
        assert fn["symbol"] == "_entrypoint"
        assert fn["name"] == "entrypoint"
        assert fn["file"] == "src/fixture.exe/entrypoint.c"
        assert fn["status"] == "STUB"
        assert fn["size"] == 19
        other = get_entry(project, 0x00401020, "OTHER")
        assert other["kind"] == "LIBRARY"
        assert other["symbol"] == "imp_OTHER_dll_FarProc"
        assert other["name"] == "imp_OTHER_dll_FarProc"
        assert other["file"] == "src/fixture.exe/library_other.h"
        crt_row = get_entry(project, 0x00401030, "MSVCRT")
        assert crt_row["kind"] == "LIBRARY"
        assert crt_row["symbol"] == "printf"
        assert crt_row["name"] == "printf"
        assert crt_row["file"] == "src/fixture.exe/library_msvcrt.h"

        data_meta = (project / "rebrew-data.toml").read_text(encoding="utf-8")
        assert 'section = ".data"' in data_meta
        assert "size = 16" in data_meta
        table = get_data_entry(project, 0x00402000, "FIXTURE")
        assert table["kind"] == "DATA"
        assert table["name"] == "g_table"
        assert table["section"] == ".data"
        assert table["size"] == 16
        assert table["file"] == "src/fixture.exe/data_g_table.c"
        imported = get_data_entry(project / "src", 0x00402010, "FIXTURE")
        assert imported["kind"] == "DATA"
        assert imported["name"] == "imp_KERNEL32_dll_GetTickCount"

    def test_write_copies_the_binary_into_the_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project, yaml_path = self._project(tmp_path, monkeypatch)
        (project / "original" / "fixture.exe").unlink()
        result = _invoke([str(yaml_path), "--apply"])
        assert result.exit_code == 0, result.output
        assert (project / "original" / "fixture.exe").read_bytes() == _build_pe()

    def test_rerun_is_idempotent(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        project, yaml_path = self._project(tmp_path, monkeypatch)
        assert _invoke([str(yaml_path), "--apply"]).exit_code == 0
        reversed_dir = project / "src" / "fixture.exe"
        before = {p: p.stat().st_mtime_ns for p in reversed_dir.iterdir()}
        result = _invoke([str(yaml_path), "--apply", "--json"])
        assert result.exit_code == 0, result.output
        assert {p: p.stat().st_mtime_ns for p in reversed_dir.iterdir()} == before

    def test_conflict_is_refused_and_named(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project, yaml_path = self._project(tmp_path, monkeypatch)
        foreign = project / "src" / "fixture.exe" / "entrypoint.c"
        write_source(
            foreign,
            "/* ADDRESS: FIXTURE 0xdeadbeef */\nint other(void) { return 0; }\n",
            metadata_fields={"FIXTURE.0xdeadbeef": {"kind": "FUNCTION"}},
        )
        before = foreign.read_text(encoding="utf-8")

        result = _invoke([str(yaml_path), "--apply"])
        assert result.exit_code == 2
        assert "entrypoint.c already exists and does not annotate 0x00401000" in result.output
        assert foreign.read_text(encoding="utf-8") == before
        assert not (project / "src" / "fixture.exe" / "data_g_table.c").exists()

        forced = _invoke([str(yaml_path), "--apply", "--force"])
        assert forced.exit_code == 0, forced.output
        forced_text = foreign.read_text(encoding="utf-8")
        assert forced_text.startswith(
            "/* ADDRESS: FIXTURE 0x00401000 */\nint __cdecl entrypoint(void)\n"
        )
        assert "// FUNCTION:" not in forced_text

    def test_json_payload_lists_the_plan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, yaml_path = self._project(tmp_path, monkeypatch)
        result = _invoke([str(yaml_path), "--json"])
        assert result.exit_code == 0, result.output

        payload = cli_payload(result)
        assert payload["dry_run"] is True
        assert payload["project"]["profile"] == "msvc-6.0"
        assert [s["name"] for s in payload["layout"]["sections"]] == [".text", ".data"]
        kinds = {a["kind"] for a in payload["annotations"]}
        assert kinds == {"FUNCTION", "LIBRARY", "DATA"}
        assert payload["ignored_keys"]
        assert payload["conflicts"] == []

    def test_requires_a_project(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        yaml_path = _stage_splat(tmp_path)
        empty = tmp_path / "empty"
        empty.mkdir()
        monkeypatch.chdir(empty)
        result = _invoke([str(yaml_path), "--apply"])
        assert result.exit_code == 2
        assert "rebrew-project.toml" in result.output

    def test_corrupt_project_config_is_refused_not_replaced(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        project, yaml_path = self._project(tmp_path, monkeypatch)
        corrupt = b'[targets."other.exe"]\nbinary = "other.exe"\nbroken = [\n'
        (project / "rebrew-project.toml").write_bytes(corrupt)
        result = _invoke([str(yaml_path), "--apply"])
        assert result.exit_code != 0
        assert "rebrew-project.toml" in result.output
        assert (project / "rebrew-project.toml").read_bytes() == corrupt

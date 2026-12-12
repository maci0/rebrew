"""Drive-through for the Atheris harnesses with no Hypothesis twin.

Twenty-three ``tests/fuzz_*.py`` harnesses named a claimed
``test_property_*`` twin (or none) in their headers, but no collected
test loaded them: the twins re-implement the parsers' contracts
independently, so harness drift (``fuzz_flirt_pat`` asserted a token
shape ``bytes_to_pat_line`` never emits) passed every gate. A libFuzzer
run would have failed on the stored seed corpus first.

Each harness is driven here exactly as the twin-backed ones are: the
committed seeds through its ``TestOneInput``, plus arbitrary bytes under
Hypothesis. ``test_every_fuzz_harness_has_a_collected_driver`` keeps the
set closed: a new harness without a loader fails named, instead of
collecting zero tests by vanishing (``fuzz_*.py`` matches neither
``test_*.py`` nor ``*_test.py``, so pytest never visits them unaided).
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING
lazy from collections.abc import Callable

from fuzz_harness import load_harness
from hypothesis import given, settings
from hypothesis import strategies as st
from parse_util import read_test_file

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_arch_coff import TestOneInput as _ArchCoff
    from fuzz_binary_imports import TestOneInput as _BinaryImports
    from fuzz_binsync_serial import TestOneInput as _BinsyncSerial
    from fuzz_build_check import TestOneInput as _BuildCheck
    from fuzz_c_ast import TestOneInput as _CAst
    from fuzz_checkpoint import TestOneInput as _Checkpoint
    from fuzz_coverage_toml import TestOneInput as _CoverageToml
    from fuzz_discover_eh import TestOneInput as _DiscoverEh
    from fuzz_flirt_pat import TestOneInput as _FlirtPat
    from fuzz_image_headers import TestOneInput as _ImageHeaders
    from fuzz_link_map import TestOneInput as _LinkMap
    from fuzz_lzexe_dfm import TestOneInput as _LzexeDfm
    from fuzz_metadata_doc import TestOneInput as _MetadataDoc
    from fuzz_mz import TestOneInput as _Mz
    from fuzz_ne_omf import TestOneInput as _NeOmf
    from fuzz_obj_symbol import TestOneInput as _ObjSymbol
    from fuzz_ops import TestOneInput as _Ops
    from fuzz_pe_headers import TestOneInput as _PeHeaders
    from fuzz_project_archive import TestOneInput as _ProjectArchive
    from fuzz_project_config import TestOneInput as _ProjectConfig
    from fuzz_resource import TestOneInput as _Resource
    from fuzz_signature_parser import TestOneInput as _SignatureParser
    from fuzz_skills_frontmatter import TestOneInput as _SkillsFrontmatter
    from fuzz_splat_config import TestOneInput as _SplatConfig
    from fuzz_verify_cache import TestOneInput as _VerifyCache
    from fuzz_xtensa import TestOneInput as _Xtensa
else:
    _ArchCoff = load_harness("fuzz_arch_coff").TestOneInput
    _BinaryImports = load_harness("fuzz_binary_imports").TestOneInput
    _BinsyncSerial = load_harness("fuzz_binsync_serial").TestOneInput
    _BuildCheck = load_harness("fuzz_build_check").TestOneInput
    _CAst = load_harness("fuzz_c_ast").TestOneInput
    _CoverageToml = load_harness("fuzz_coverage_toml").TestOneInput
    _DiscoverEh = load_harness("fuzz_discover_eh").TestOneInput
    _FlirtPat = load_harness("fuzz_flirt_pat").TestOneInput
    _ImageHeaders = load_harness("fuzz_image_headers").TestOneInput
    _LinkMap = load_harness("fuzz_link_map").TestOneInput
    _LzexeDfm = load_harness("fuzz_lzexe_dfm").TestOneInput
    _MetadataDoc = load_harness("fuzz_metadata_doc").TestOneInput
    _Mz = load_harness("fuzz_mz").TestOneInput
    _NeOmf = load_harness("fuzz_ne_omf").TestOneInput
    _ObjSymbol = load_harness("fuzz_obj_symbol").TestOneInput
    _Ops = load_harness("fuzz_ops").TestOneInput
    _PeHeaders = load_harness("fuzz_pe_headers").TestOneInput
    _ProjectArchive = load_harness("fuzz_project_archive").TestOneInput
    _ProjectConfig = load_harness("fuzz_project_config").TestOneInput
    _Resource = load_harness("fuzz_resource").TestOneInput
    _SignatureParser = load_harness("fuzz_signature_parser").TestOneInput
    _SkillsFrontmatter = load_harness("fuzz_skills_frontmatter").TestOneInput
    _SplatConfig = load_harness("fuzz_splat_config").TestOneInput
    _VerifyCache = load_harness("fuzz_verify_cache").TestOneInput
    _Checkpoint = load_harness("fuzz_checkpoint").TestOneInput
    _Xtensa = load_harness("fuzz_xtensa").TestOneInput

_FIXTURES = Path(__file__).parent / "fixtures"
_SEEDS: tuple[tuple[str, Callable[[bytes], object], tuple[str, ...]], ...] = (
    ("arch_coff", _ArchCoff, ("mini.lib", "mini.obj")),
    ("binary_imports", _BinaryImports, ("mini_pe.exe", "mini.elf", "mini_ne.exe")),
    ("coverage_toml", _CoverageToml, ("coverage_toml/coverage-server.dll.toml",)),
    ("discover_eh", _DiscoverEh, ("eh_frame/x86_64.eh_frame",)),
    ("flirt_pat", _FlirtPat, ("mini.obj", "mini.lib", "thumb_arm.o", "tg_watcom.o")),
    (
        "image_headers",
        _ImageHeaders,
        tuple(
            f"image_headers/{n}"
            for n in sorted(p.name for p in (_FIXTURES / "image_headers").glob("*.tar"))
        ),
    ),
    ("link_map", _LinkMap, ("link_map/server.txt",)),
    ("lzexe_dfm", _LzexeDfm, ("tc16_hello_lzexe.exe", "mini_ne.exe")),
    (
        "metadata_doc",
        _MetadataDoc,
        (
            "metadata_doc/rebrew-functions.toml",
            "metadata_doc/rebrew-data.toml",
            "metadata_doc/truncated.toml",
        ),
    ),
    ("mz", _Mz, ("tc16_hello.exe",)),
    ("ne_omf", _NeOmf, ("mini_ne.exe", "tg_msvc16.obj", "tg_msvc16_o1.obj")),
    (
        "binsync_serial",
        _BinsyncSerial,
        tuple(
            f"binsync_serial/{n}"
            for n in sorted(p.name for p in (_FIXTURES / "binsync_serial").glob("*.toml"))
        ),
    ),
    (
        "build_check",
        _BuildCheck,
        (
            "build_check/compile_commands.json",
            "build_check/codemodel-v2-1.json",
            "build_check/target-1.json",
            "build_check/flags.make",
        ),
    ),
    (
        "c_ast",
        _CAst,
        tuple(f"c_ast/{n}" for n in sorted(p.name for p in (_FIXTURES / "c_ast").glob("*.c"))),
    ),
    ("obj_symbol", _ObjSymbol, ("mini.obj", "thumb_arm.o", "tg_msvc16.obj", "tg_watcom.o")),
    (
        "ops",
        _Ops,
        tuple(
            f"ops_wire/{n}" for n in sorted(p.name for p in (_FIXTURES / "ops_wire").glob("*.json"))
        ),
    ),
    (
        "pe_headers",
        _PeHeaders,
        ("mini_pe.exe",),
    ),
    (
        "project_archive",
        _ProjectArchive,
        (
            "project_archive/project.tar",
            "project_archive/project.tar.gz",
            "project_archive/project.zip",
        ),
    ),
    (
        "project_config",
        _ProjectConfig,
        tuple(
            f"project_config/{n}"
            for n in sorted(p.name for p in (_FIXTURES / "project_config").glob("*.toml"))
        ),
    ),
    ("resource", _Resource, ("mini_pe.exe",)),
    ("signature_parser", _SignatureParser, ("signature_parser/minimal.c",)),
    (
        "skills_frontmatter",
        _SkillsFrontmatter,
        tuple(f"skills/{n}" for n in sorted(p.name for p in (_FIXTURES / "skills").glob("*.md"))),
    ),
    ("splat_config", _SplatConfig, ("splat_config/win32_app.yaml",)),
    (
        "verify_cache",
        _VerifyCache,
        tuple(
            f"verify_cache/{n}"
            for n in sorted(p.name for p in (_FIXTURES / "verify_cache").glob("*.toml"))
        ),
    ),
    (
        "checkpoint",
        _Checkpoint,
        tuple(
            f"checkpoint/{n}" for n in sorted(p.name for p in (_FIXTURES / "checkpoint").glob("*"))
        ),
    ),
    # xtensa drives structured RELA records through mocks, not a seed
    # file (its header names no corpus file); arbitrary bytes below are
    # its corpus.
    ("xtensa", _Xtensa, ()),
)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through its harness."""
    assert _SEEDS, "fuzz harness seed corpus must not be empty"
    ran = 0
    for stem, entry, seeds in _SEEDS:
        for seed in seeds:
            ran += 1
            path = _FIXTURES / seed
            assert path.is_file(), f"{stem} seed corpus has no file: {seed}"
            entry(path.read_bytes())
    assert ran, "fuzz harness seed corpus must contain at least one seed file"


@settings(max_examples=25, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: documented errors only, never a wrong-type raise."""
    for _stem, entry, _seeds in _SEEDS:
        entry(data)


def test_every_fuzz_harness_has_a_collected_driver() -> None:
    """No ``fuzz_*.py`` harness collects zero runs by vanishing.

    ``fuzz_harness``/``fuzz_seeds`` are support modules the twins import,
    not harnesses. Every other ``fuzz_<stem>.py`` must be named by a
    collected ``test_*.py`` loader (this file, a ``test_fuzz_*`` twin, or
    a ``test_property_*`` twin driving ``run_one_input``).
    """
    here = Path(__file__).parent
    harnesses = {
        path.stem
        for path in here.glob("fuzz_*.py")
        if path.stem not in {"fuzz_harness", "fuzz_seeds"}
    }
    from tools.coverage_shards import discover_test_files

    driven: set[str] = set()
    for path in discover_test_files(here):
        text = read_test_file(path)
        # One pass per file over the remaining stems: the quoted-name and
        # import forms are matched against the text once, not per stem.
        remaining = harnesses - driven
        if not remaining:
            break
        driven.update(
            stem for stem in remaining if f'"{stem}"' in text or f"from {stem} import" in text
        )
    missing = sorted(harnesses - driven)
    assert not missing, f"fuzz harnesses no collected test drives: {missing}"

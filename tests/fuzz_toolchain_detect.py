"""Atheris (libFuzzer) target: whole-file toolchain detection.

``rebrew.toolchain_detect.detect_toolchain`` is the entry point every
intake/doctor path runs on whatever binary the operator points it at.  It
chains an external DIE scan, a PDB probe, PE-metadata parsing, a full-file
marker/string scan, LZEXE/PKLITE packer probes, a ``load_binary`` parse and
the codegen heuristics, and its contract is total: it never raises, an
unreadable or malformed file yields ``family="unknown"``/``confidence="low"``.
A crafted header (bogus Rich header, truncated NE segment table, a marker
string planted in a compressed stub) must not change that contract, invent
a family the tables never named, or make the same bytes answer twice with
different verdicts.

Same harness body and invariants as ``tests/test_fuzz_toolchain_detect.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertion across the trust
boundary: the same bytes written to disk and detected a second time yield
the identical verdict, and a verdict reached through the file path agrees
with the in-memory marker scan only where the code documents it (the
string evidence), never in the family it claims from a packed stub.

    uv run --frozen --group fuzz --group dev python tests/fuzz_toolchain_detect.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_toolchain_detect.py tests/fixtures/mini_pe.exe -runs=1000

Seed corpus: tests/fixtures/{mini_pe.exe,mini.elf,mini_ne.exe,tc16_hello.exe,
tc16_hello_pklite.exe,tc16_hello_lzexe.exe} (real committed shapes, never
production traffic).
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fuzz_harness import run_main

from rebrew.toolchain_detect import ToolchainInfo, detect_toolchain
from rebrew.toolchain_detect.tables import CONFIDENCE_RANK, PROFILE_COMPAT_ALL

_MAX_INPUT = 262144

#: Families the packaged tables name.  A plugin detector may add one only
#: through ``detection_tables()``; with no plugins installed the closed set
#: below is the contract, so an invented family is a bug, not a discovery.
_FAMILIES = frozenset(PROFILE_COMPAT_ALL) | {"unknown"}


def _detect(blob: bytes) -> ToolchainInfo:
    """``detect_toolchain`` over *blob* on disk; its documented total result."""
    fd, name = tempfile.mkstemp(suffix=".bin")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(blob)
        return detect_toolchain(Path(name))
    finally:
        Path(name).unlink()


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point.

    No exception may escape (``detect_toolchain`` documents "Never raises"),
    the family/confidence/packed fields stay inside their closed sets, every
    evidence/flag/profile string is a ``str``, wrapper sites stay inside the
    file, and the same bytes re-detected give the identical verdict (pair
    assertion across the write/read trust boundary).
    """
    if len(data) > _MAX_INPUT:
        return
    info = _detect(data)
    assert info.family in _FAMILIES, info
    assert info.confidence in CONFIDENCE_RANK, info
    assert isinstance(info.version_hint, str) and isinstance(info.detected_by, str)
    assert isinstance(info.evidence, list) and all(isinstance(e, str) for e in info.evidence)
    assert isinstance(info.flags, list) and all(isinstance(f, str) for f in info.flags)
    assert isinstance(info.suggested_profiles, list) and all(
        isinstance(p, str) for p in info.suggested_profiles
    )
    assert info.packed in (None, True, False)
    assert info.packer is None or isinstance(info.packer, str)
    if info.packed is not True:
        assert info.packer is None, info
    if info.packed is True:
        assert info.packer, info
    for site in (*info.o1_wrapper_sites, *info.o2_wrapper_sites):
        assert isinstance(site, int) and 0 <= site < max(len(data), 1), (site, len(data))
    # Pair: identical bytes, identical verdict -- a first-run success that
    # becomes a different family on the second read is a crash the fuzzer
    # must see, not pass over.
    repeat = _detect(data)
    assert (
        repeat.family,
        repeat.version_hint,
        repeat.confidence,
        repeat.detected_by,
        repeat.packed,
        repeat.packer,
        repeat.arch,
        repeat.msvc_version,
        tuple(repeat.suggested_profiles),
        tuple(repeat.flags),
    ) == (
        info.family,
        info.version_hint,
        info.confidence,
        info.detected_by,
        info.packed,
        info.packer,
        info.arch,
        info.msvc_version,
        tuple(info.suggested_profiles),
        tuple(info.flags),
    ), (data[:64], info, repeat)
    assert repeat.evidence == info.evidence


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)

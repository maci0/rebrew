"""Atheris (libFuzzer) target: unified binary loader and format detection.

``rebrew.formats.binary_loader.load_binary`` is the front door every
binary-analysis command walks through: it sniffs MZ/NE natively, then hands
PE/ELF/Mach-O bytes to LIEF, and normalizes the winner into one
``BinaryInfo`` section map.  The per-format harnesses
(``fuzz_pe_headers``, ``fuzz_pe_image``, ``fuzz_mz``, ``fuzz_ne_slice``,
``fuzz_binary_imports``) exercise single loaders through their own entry
points; only this target drives the sniff-and-dispatch surface itself, so a
file whose magic routes it to the wrong loader -- or whose forged header
fields make the normalized model disagree with the bytes it was parsed
from -- is what the fuzzer must see.  Arbitrary bytes must surface only as
the documented failures (``UnsupportedBinaryFormat``/``ValueError`` from
``load_binary``, ``UnsupportedBinaryFormat``/``FileNotFoundError`` from
``detect_format_and_arch``) -- never ``struct.error``, ``IndexError``,
``OverflowError`` or a third type -- and an accepted load must keep its
geometry: ``detect_format_and_arch`` agrees on the format, section keys are
their names, the ``.text`` shortcut fields mirror the ``.text`` section,
and bytes read back at a section's VA are the file's own bytes at its
``file_offset``.

Same harness body and invariants as ``tests/test_property_binary_loader.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_binary_loader.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_binary_loader.py tests/fixtures -runs=1000

Seed corpus: ``tests/fixtures/{mini_pe.exe,mini.elf,mini_ne.exe,
tc16_hello.exe,mini_mips32.elf,thumb_arm.o}`` (real committed shapes --
PE32, ELF32 x86/MIPS/ARM, NE and plain MZ never production traffic).
"""

from __future__ import annotations

import sys
import tempfile
import warnings
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    import atheris  # type: ignore[import-untyped]
except ImportError:  # Hypothesis twin import in a fuzz-less env (bare pytest)

    class _MissingAtheris:
        @staticmethod
        def Setup(*_args: object) -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

        @staticmethod
        def Fuzz() -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

    atheris = _MissingAtheris()

from rebrew.formats.binary_loader import (
    UnsupportedBinaryFormat,
    clear_binary_cache,
    detect_format_and_arch,
    extract_bytes_at_va,
    is_mz,
    is_ne,
    load_binary,
    object_arch,
)
from rebrew.formats.binary_model import section_at_va

_MAX_BYTES = 65536
_FORMATS = ("pe", "elf", "macho", "ne", "mz")
_ARCHES = (
    "",
    "x86_32",
    "x86_64",
    "x86_16",
    "arm32",
    "arm64",
    "mips32",
    "ppc32",
    "ppc64",
    "alpha",
    "alpha64",
    "ia64",
    "sh2",
    "xtensa",
)


def _load_quiet(path: Path) -> Any | None:
    """``load_binary`` over *path*; ``None`` when it rejects the image."""
    with warnings.catch_warnings():
        # LIEF logs/ warns on forged headers; the walk must still surface
        # only ValueError.
        warnings.simplefilter("ignore")
        try:
            return load_binary(path)
        except ValueError as exc:
            assert str(exc)
            return None


def _detect_quiet(path: Path) -> tuple[str, str | None] | None:
    """``detect_format_and_arch`` over *path*; ``None`` when it declines."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return detect_format_and_arch(path)
        except UnsupportedBinaryFormat, FileNotFoundError, OSError:
            return None


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "target.bin"
        path.write_bytes(data)
        # The sniff predicates are total: a bool on every input, and a
        # file cannot be both NE and plain MZ.
        ne = is_ne(path)
        mz = is_mz(path)
        assert isinstance(ne, bool) and isinstance(mz, bool)
        assert not (ne and mz), "one file snapped as both NE and plain MZ"

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            arch_probe = object_arch(data)
        assert arch_probe is None or (
            isinstance(arch_probe, tuple)
            and len(arch_probe) == 2
            and isinstance(arch_probe[0], str)
            and arch_probe[0]
            and arch_probe[1] in ("little", "big")
        )

        # load_binary memoizes by stat identity: a fresh temp path per
        # iteration would be enough, but clear anyway so a reused tmp
        # name with a rewritten file can never serve a stale parse.
        clear_binary_cache()
        info = _load_quiet(path)
        detected = _detect_quiet(path)
        if info is None:
            # detect may decline too, or name a format the loader then
            # rejects as malformed; it must never name a format the
            # predicates contradict.
            if detected is not None:
                fmt, _arch = detected
                assert fmt in _FORMATS
                if fmt == "ne":
                    assert ne
                elif fmt == "mz":
                    assert mz and not ne
            return

        # Pair assertion across the sniff boundary: the format the
        # loader settled on is the format the detector names for the
        # same bytes, and the NE/MZ predicates agree with it.
        assert info.format in _FORMATS
        assert isinstance(info.arch, str)
        assert info.pointer_size in (0, 4, 8)
        assert info.endian in ("", "little", "big")
        assert info.image_base >= 0
        assert detected is not None, "load_binary parsed bytes detect_format_and_arch declined"
        detected_fmt, detected_arch = detected
        assert detected_fmt == info.format
        if detected_fmt == "ne":
            assert ne and info.arch == "x86_16"
        elif detected_fmt == "mz":
            assert mz and not ne and info.arch == "x86_16"
        if detected_arch is not None:
            assert detected_arch in (info.arch, "")

        # Section map shape: keys are the sections' (NUL-stripped)
        # names, geometry is never negative, and a section that carries
        # file bytes ranges over file bytes.
        for key, section in info.sections.items():
            assert isinstance(section.name, str) and section.name
            assert key == section.name
            assert section.va >= 0
            assert section.size >= 0
            assert section.file_offset >= 0
            assert section.raw_size >= 0
            assert section.is_code is None or isinstance(section.is_code, bool)
        for directory in info.data_directories:
            assert isinstance(directory.kind, str) and directory.kind
            assert directory.va >= 0
            assert directory.size > 0

        # The .text shortcut fields mirror the .text section when one
        # exists (the loaders synthesize it from CODE/__text/exec
        # sections, so a consumer reading .text by name and a consumer
        # reading the shortcuts must see the same region).
        text = info.sections.get(".text")
        if text is not None:
            assert info.text_va == text.va
            assert info.text_size == text.size
            assert info.text_raw_offset == text.file_offset
        else:
            assert info.text_size == 0

        # Pair assertion across the read boundary: bytes handed back
        # for a section's VA are the file's own bytes at its file
        # offset, never bytes invented from a forged raw size.  The
        # probe goes through the section ``section_at_va`` resolves
        # for that VA -- in a relocatable object every section sits at
        # VA 0, so ``.text``'s own offset is not the one the resolver
        # answers from.  Only a section whose declared raw span fits
        # the file is probed; a span claiming past EOF is a
        # loader-fidelity question above, not a slice the file can
        # answer.
        if text is not None and text.raw_size > 0 and text.file_offset + text.raw_size <= len(data):
            resolved = section_at_va(info, text.va)
            assert resolved is not None
            if resolved.raw_size > 0 and resolved.file_offset + resolved.raw_size <= len(data):
                probe_len = min(4, resolved.raw_size)
                expected = data[resolved.file_offset : resolved.file_offset + probe_len]
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    got = extract_bytes_at_va(info, text.va, probe_len, trim_padding=False)
                assert got == expected

        # Pair assertion across a re-read: parsing identical bytes
        # twice yields the identical model.
        clear_binary_cache()
        again = _load_quiet(path)
        assert again is not None, "second parse rejected bytes the first accepted"
        assert again.format == info.format
        assert again.arch == info.arch
        assert again.image_base == info.image_base
        assert again.text_va == info.text_va
        assert again.text_size == info.text_size
        assert again.text_raw_offset == info.text_raw_offset
        assert list(again.sections) == list(info.sections)
        for key, section in info.sections.items():
            other = again.sections[key]
            assert (
                other.va,
                other.size,
                other.file_offset,
                other.raw_size,
            ) == (
                section.va,
                section.size,
                section.file_offset,
                section.raw_size,
            )
        assert again.data_directories == info.data_directories


def TestOneInput(data: bytes) -> None:
    """Accepted loads are self-consistent; rejected ones fail only with
    the documented ``ValueError`` (or its ``UnsupportedBinaryFormat``
    subclass)."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()

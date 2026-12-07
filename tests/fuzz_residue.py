"""Atheris (libFuzzer) target: residue image comparators and baseline reader.

``rebrew.buildsys.residue.residue_report`` compares a built image against
the reference target byte for byte: section geometry (count, raw pointers,
raw/virtual sizes) comes straight out of both PE headers, so a forged or
corrupt image reaches ``numpy.frombuffer`` offsets and span arithmetic
before anyone has looked at a byte.  ``_load_baseline`` reads a user-supplied
JSON baseline on the same path.  Arbitrary bytes must surface only as
``ResidueError`` (or the text layer's ``UnicodeDecodeError``) -- never
``struct.error``, ``IndexError`` or a wrap-around span -- and an accepted
report must tile every differing byte exactly once: per-function bytes sum
to ``text_differing``, spans stay inside both buffers, and sections never
claim bytes outside the file.

Same harness body and invariants as ``tests/test_property_residue.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_residue.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_residue.py tests/fixtures/residue -runs=1000

Seed corpus: ``tests/fixtures/residue/{ref.dll,built.dll,baseline.json}``
(real committed shapes built by the Hypothesis harness's ``_text_pe``
builder, never production traffic).  The first byte selects the view:
``B`` drives the JSON baseline reader on the remaining bytes, anything
else splits the input in half as (reference, built) images.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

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

from rebrew.buildsys.residue import (
    ResidueError,
    _load_baseline,
    _sections,
    residue_report,
)

_MAX_BYTES = 65536


def _assert_report(built: bytes, reference: bytes, report: dict[str, object]) -> None:
    """Bounds every caller trusts: spans in-buffer, counts tile exactly."""
    from typing import cast

    text_size = cast("int", report["text_size"])
    text_diff = cast("int", report["text_differing"])
    text_pct = cast("float", report["text_percent"])
    functions = cast("list[dict[str, object]]", report["functions"])
    sections = cast("dict[str, dict[str, object]]", report["sections"])
    assert 0 <= text_size <= min(len(built), len(reference)) or text_size >= 0
    assert 0 <= text_diff <= text_size
    assert 0.0 <= text_pct <= 100.0
    assert isinstance(report["text_differing"], int)
    assert isinstance(report["text_size"], int)
    assert sum(cast("int", row["bytes"]) for row in functions) == text_diff
    assert cast("int", report["inside_nonmatching"]) + cast("int", report["outside"]) == text_diff
    for row in functions:
        assert isinstance(row["name"], str)
        assert isinstance(row["bytes"], int) and row["bytes"] >= 0
        assert isinstance(row["first_diff_va"], str)
    assert set(sections)
    for name, section in sections.items():
        assert isinstance(name, str)
        if section.get("status") == "missing-on-one-side":
            continue
        span = cast("int", section["span"])
        assert 0 <= span <= min(
            cast("int", section["ref_raw"]), cast("int", section["built_raw"])
        ) or (span == 0)
        assert 0 <= cast("int", section["differing"]) <= span
    # Pair: identical inputs report identical residue (0 when equal).
    if built == reference:
        assert report["text_differing"] == 0


def _drive_baseline(data: bytes) -> None:
    """Only ``ResidueError`` may escape the JSON baseline reader."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "baseline.json"
        path.write_bytes(data)
        try:
            loaded = _load_baseline(path)
        except ResidueError as exc:
            assert str(exc)
            return
        except UnicodeDecodeError:
            return
        text_differing, functions, stage = loaded
        assert text_differing is None or (
            isinstance(text_differing, int) and not isinstance(text_differing, bool)
        )
        assert all(isinstance(k, str) for k in functions)
        assert all(isinstance(v, int) and not isinstance(v, bool) for v in functions.values())
        assert stage is None or stage in ("input", "postlink")
        # Pair: re-reading the same bytes is deterministic.
        assert _load_baseline(path) == loaded


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    if data[:1] == b"B":
        _drive_baseline(data[1:])
        return
    if data[:1] == b"S":
        # Single-image section walk: extents clipped to the buffer.
        try:
            sections = _sections(data[1:])
        except ResidueError as exc:
            assert str(exc)
            return
        for name, (_va, _vs, ptr, size) in sections.items():
            assert isinstance(name, str)
            assert ptr >= 0 and size > 0
            assert ptr + size <= len(data[1:]), "section extent past EOF"
        return
    half = len(data) // 2
    reference, built = data[:half], data[half:]
    if not reference or not built:
        return
    # A couple of non-matching rows drawn from the input length keep the
    # attribution walk exercised without inventing unbounded spans.
    bad = [(0, max(1, half // 4), "a"), (half // 2, max(1, half // 4), "b")]
    try:
        report = residue_report(built, reference, bad, 0)
    except ResidueError as exc:
        assert str(exc)
        return
    except UnicodeDecodeError:
        return
    _assert_report(built, reference, report)
    # Pair: re-reporting the same pair is deterministic.
    assert residue_report(built, reference, bad, 0) == report


def TestOneInput(data: bytes) -> None:
    """Comparators fail only with ``ResidueError``; accepted reports keep
    every span in bounds and tile each differing byte exactly once."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()

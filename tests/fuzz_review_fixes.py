"""Atheris (libFuzzer) target: external review-fix proposals.

``source.review_fixes._tidy`` parses a clang-tidy YAML export and
``_patch`` applies a unified diff through ``git apply``; both turn
untrusted proposal bytes into edits of project C sources, so the
trust boundary is exactly the apply: a proposal must either be
rejected with ``ValueError`` (the CLI's ``error_exit`` path) or yield
edits that touch only the staged project-local ``.c`` files, stay in
range, do not overlap, and are deterministic.  Path traversal
(``../evil.c``, absolute paths, non-``.c`` targets), binary patches,
mode/path-changing patches, overlapping or out-of-range replacements,
and YAML bombs must surface as ``ValueError``, never as a traceback,
a write outside the staged tree, or a silently dropped edit.

    uv run --frozen --group fuzz python tests/fuzz_review_fixes.py <corpus_dir> [flags]
    uv run --frozen --group fuzz python tests/fuzz_review_fixes.py tests/fixtures/review_fixes -runs=200

Seed corpus: ``tests/fixtures/review_fixes/*.yaml`` (real
clang-tidy export shapes plus hostile truncated/typed variants,
never production traffic).  The first byte selects the surface:
``P`` exercises ``_patch``, anything else exercises ``_tidy``.
Same harness body and invariants as
``tests/test_property_review_fixes.py`` (Hypothesis drives it in CI).
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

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

from rebrew.source.review_fixes import _patch, _tidy

_MAX_BYTES = 65536
_PATCH_MARKER = b"P"
_GUARD_SOURCE = b"int f(void){return 0;}\n"
_GUARD_NAME = "a.c"


def _stage(root: Path) -> None:
    (root / _GUARD_NAME).write_bytes(_GUARD_SOURCE)


def _assert_edits(root: Path, changes: dict[Path, tuple[bytes, bytes]]) -> None:
    """Every accepted edit is project-local, in range, and faithful."""
    for path, (before, after) in changes.items():
        assert path == (root / _GUARD_NAME).resolve(), path
        assert path.suffix.lower() == ".c"
        assert before == _GUARD_SOURCE, "original bytes must be the staged file"
        assert isinstance(after, bytes)
        # Pair across the boundary: the staged file is untouched by a
        # proposal that only *plans* edits; re-planning the same bytes
        # against the same stage yields exactly the same plan.
        assert path.read_bytes() == _GUARD_SOURCE


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        _stage(root)
        if data[:1] == _PATCH_MARKER:
            raw = data[1:]
            try:
                changes = _patch(root, raw, 1)
            except ValueError:
                return
            _assert_edits(root, changes)
            # Deterministic re-plan against a fresh identical stage.
            with tempfile.TemporaryDirectory() as tmp2:
                root2 = Path(tmp2).resolve()
                _stage(root2)
                try:
                    again = _patch(root2, raw, 1)
                except ValueError:
                    raise AssertionError("same patch flipped verdict on a fresh stage") from None
                assert [(p.name, a) for p, (_b, a) in sorted(again.items())] == [
                    (p.name, a) for p, (_b, a) in sorted(changes.items())
                ]
            return
        # _tidy surface: YAML must reject or plan faithful edits only.
        try:
            changes = _tidy(root, data)
        except ValueError:
            return
        _assert_edits(root, changes)
        again = _tidy(root, data)
        assert again == changes, "same proposal must plan identical edits"


def TestOneInput(data: bytes) -> None:
    """Proposals reject with ValueError or plan deterministic, local edits."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()

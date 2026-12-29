"""Bootstrap shared by the Atheris harnesses and their Hypothesis twins.

Importing this module puts ``src/`` and ``tests/`` on ``sys.path`` (script
runs of ``tests/fuzz_*.py`` have neither) and binds ``atheris`` to the real
module or to a shim whose entry points refuse: the Hypothesis twins load
harnesses by file location in a fuzz-less env, where the coverage-guided
entry point must stay unavailable rather than silently pass.
"""

from __future__ import annotations

import functools
import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any
lazy from collections.abc import Callable, Sequence

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _rel in ("src", "tests"):
    _entry = str(_ROOT / _rel)
    if _entry not in sys.path:
        sys.path.insert(0, _entry)

if TYPE_CHECKING:  # avoid importing atheris in the ordinary pytest run
    import atheris as _atheris  # type: ignore[import-untyped]
    from hypothesis.strategies import SearchStrategy
else:
    try:
        import atheris as _atheris  # type: ignore[import-untyped]
    except ImportError:

        class _MissingAtheris:
            @staticmethod
            def Setup(*_args: object) -> None:
                raise ImportError("atheris is required to fuzz; install --group fuzz")

            @staticmethod
            def Fuzz() -> None:
                raise ImportError("atheris is required to fuzz; install --group fuzz")

        _atheris = _MissingAtheris()  # type: ignore[assignment]


def run_main(test_one_input: Callable[[bytes], None]) -> None:
    """Coverage-guided entry point: ``atheris.Setup`` + ``Fuzz``."""
    _atheris.Setup(sys.argv, test_one_input)
    _atheris.Fuzz()


def apply_mutations(
    draw: Any,
    seed: bytes,
    *,
    span_limit: int | None,
    max_patches: int = 10,
    floor_one: bool = False,
) -> bytes:
    """*seed* with drawn byte patches in the span and optional truncation."""
    from hypothesis import strategies as st

    data = bytearray(seed)
    span = len(data) if span_limit is None else min(span_limit, len(data))
    if span == 0 and floor_one:
        span = 1
    patches = draw(
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=span - 1), st.binary(min_size=1, max_size=4)
            ),
            max_size=max_patches,
        )
    )
    for offset, chunk in patches:
        data[offset : offset + len(chunk)] = chunk
    if draw(st.booleans()):
        data = data[: draw(st.integers(min_value=0, max_value=len(data)))]
    return bytes(data)


@functools.cache
def _seed_bytes(seed: Path) -> bytes:
    """Committed seed files do not change during a run; read each one once."""
    return seed.read_bytes()


def mutated_seed(
    draw: Any,
    seeds: Any,
    *,
    span_limit: int | None = None,
    empty_span_fallback: bool = False,
) -> bytes:
    """Drawn seed (Path or bytes) with drawn patches/truncation applied."""
    from hypothesis import strategies as st

    seed = draw(st.sampled_from(seeds))
    raw = _seed_bytes(seed) if isinstance(seed, Path) else seed
    return apply_mutations(draw, raw, span_limit=span_limit, floor_one=empty_span_fallback)


def rich_stub_strategy() -> Any:
    """DOS-stub strategy shared by the Rich-header harness and its twin."""
    from hypothesis import strategies as st

    @st.composite
    def _stub(draw: Any) -> bytes:
        prefix: bytes = draw(st.binary(max_size=64))
        choice: int = draw(st.integers(min_value=0, max_value=2))
        if choice == 0:
            tail: bytes = draw(st.binary(max_size=128))
            return prefix + tail
        if choice == 1:
            tail = draw(st.binary(max_size=64))
            return prefix + b"DanS" + tail
        key: int = draw(st.integers(min_value=0, max_value=(1 << 32) - 1))
        entries = draw(
            st.lists(
                st.tuples(
                    st.integers(min_value=0, max_value=(1 << 32) - 1),
                    st.integers(0, (1 << 32) - 1),
                ),
                max_size=6,
            )
        )
        return prefix + on_disk_rich(key, entries, padding_bytes=12)

    stub: Any = _stub
    return stub


def tree_bytes(into: Path) -> dict[str, bytes | None]:
    """Every path under *into* as ``posix relpath -> bytes`` (None for a directory)."""
    out: dict[str, bytes | None] = {}
    for path in into.rglob("*"):
        rel = path.relative_to(into).as_posix()
        assert not path.is_symlink(), f"symlink written: {rel}"
        out[rel] = None if path.is_dir() else path.read_bytes()
    return out


def assert_project_tree_invariants(into: Path, root: Path) -> dict[str, bytes | None]:
    """Unpacked-tree invariants shared by the project-archive harness and its twin."""
    import stat as _stat
    import unicodedata as _unicodedata

    from rebrew.ops.core import ENGINE_STATE_DIRS
    from rebrew.project_archive import (
        ARCHIVE_MAX_BYTES,
        ARCHIVE_MAX_NAME_BYTES,
        ARCHIVE_MAX_NAME_PART_BYTES,
        PROJECT_CONFIG,
    )
    from rebrew.utils import portable_path_parts

    tree = tree_bytes(into)
    assert (root / PROJECT_CONFIG).is_file()
    total = 0
    for rel, data in tree.items():
        parts = portable_path_parts(_unicodedata.normalize("NFC", rel))
        assert parts, rel
        assert "/".join(parts) == rel
        assert not ENGINE_STATE_DIRS.intersection(parts), rel
        assert max(len(part.encode()) for part in parts) <= ARCHIVE_MAX_NAME_PART_BYTES
        assert len(rel.encode()) <= ARCHIVE_MAX_NAME_BYTES
        if data is not None:
            total += len(data)
            assert _stat.S_IMODE((into / rel).stat().st_mode) == 0o644, rel
    assert total <= ARCHIVE_MAX_BYTES
    return tree


def balanced_parens(text: str) -> bool:
    """True when *text*'s parentheses never dip below zero and end balanced."""
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def on_disk_rich(key: int, entries: list[tuple[int, int]], *, padding_bytes: int = 12) -> bytes:
    """A Rich header as the linker writes it: ``DanS`` and padding XORed with *key*."""
    from rebrew.binary.fingerprints import rich_header_bytes_from_parts

    canonical = rich_header_bytes_from_parts(key, entries)
    head = b"".join(
        (int.from_bytes(canonical[i : i + 4], "little") ^ key).to_bytes(4, "little")
        for i in range(0, 4 + padding_bytes, 4)
    )
    return head + canonical[4 + padding_bytes :]


@functools.cache
def load_harness(stem: str) -> Any:
    """Load ``tests/<stem>.py`` by file location; return its module.

    The twins execute the harness as a module so its top-level
    ``atheris`` binds the missing-shim, never a real atheris import in
    the ordinary pytest run.
    """
    spec = importlib.util.spec_from_file_location(stem, _HERE / f"{stem}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def load_run_one_input(stem: str) -> Callable[[bytes], None]:
    """The harness body ``run_one_input`` the Hypothesis twins drive."""
    return load_harness(stem).run_one_input  # type: ignore[no-any-return]


def mutated_strategy(
    seeds: Sequence[Path | bytes],
    span_limit: int,
    *,
    prefix: bytes = b"",
    max_patches: int = 10,
) -> Callable[[], SearchStrategy[bytes]]:
    """A seed with drawn byte patches in the first *span_limit* bytes.

    Seeds are ``Path`` objects (read after the draw, so an empty corpus
    fails at draw time) or ready ``bytes``.  An equally likely truncation
    follows the patches.  *prefix* is prepended to the result; callers
    whose harness takes a selector byte draw it themselves when the byte
    must stay random (see ``test_fuzz_binary_strings``).
    """
    from hypothesis import strategies as st

    @st.composite
    def _mutated(draw: st.DrawFn) -> bytes:
        seed = draw(st.sampled_from(seeds))
        data = bytearray(_seed_bytes(seed) if isinstance(seed, Path) else seed)
        span = min(span_limit, len(data))
        patches = draw(
            st.lists(
                st.tuples(
                    st.integers(min_value=0, max_value=span - 1),
                    st.binary(min_size=1, max_size=4),
                ),
                max_size=max_patches,
            )
        )
        for offset, chunk in patches:
            data[offset : offset + len(chunk)] = chunk
        if draw(st.booleans()):
            data = data[: draw(st.integers(min_value=0, max_value=len(data)))]
        return prefix + bytes(data)

    return _mutated


atheris = _atheris

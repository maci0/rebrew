"""Property drive-through for the wibo-metadata Atheris harness.

Same harness body as ``tests/fuzz_wibo_metadata.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes: the committed GitHub-release
seeds under drawn mutations (which land on the tag/asset/digest/URL
spellings the accept gates branch on), plus arbitrary small bytes, so
the shared ``run_one_input`` assertions (``WiboError`` only, accepted
dict re-encodes identically and carries the pinned tag with only
trusted-host assets, no fetch past the metadata URL, determinism)
execute over generated inputs.  Pinned seed examples keep the accepted
path exercised: pure random bytes essentially never parse, so without
them a harness that refused every body would pass unseen.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import example, given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_wibo_metadata import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_wibo_metadata")


_SEED_PATHS = tuple(sorted((Path(__file__).parent / "fixtures" / "wibo_metadata").glob("*")))
_SEEDS_BYTES: tuple[bytes, ...] = tuple(s.read_bytes() for s in _SEED_PATHS)
_MUTATE_SPAN = 1024
# Every seed is a release body; the reference accepted shape rides along
# so mutations start from a parseable envelope (random bytes are not).
_ACCEPTED_SEED: bytes = next(
    (s.read_bytes() for s in _SEED_PATHS if s.name == "release.json"),
    _SEEDS_BYTES[0] if _SEEDS_BYTES else b'{"tag_name": "1.2.0", "assets": []}',
)


@settings(max_examples=60, deadline=None)
@given(mutated_strategy(list(_SEEDS_BYTES), _MUTATE_SPAN)())
@example(_ACCEPTED_SEED)
def test_generated_release_bodies(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: only ``WiboError`` escapes; accepted dicts shaped."""
    _run_one_input(data)


@settings(max_examples=60, deadline=None)
@given(st.binary(max_size=1024))
@example(_ACCEPTED_SEED)
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise past the documented refusal."""
    _run_one_input(data)


@settings(max_examples=40, deadline=None)
@given(st.binary(max_size=4096))
def test_deeply_nested(data: bytes) -> None:  # type: ignore[misc]
    """Bracket floods: the stdlib decoder's recursion ceiling is a refusal."""
    _run_one_input(b"[" * 64 + data + b"]" * 64)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("wibo_metadata", _run_one_input)

"""Property drive-through for the reply-schema Atheris harness.

Same harness body as ``tests/fuzz_reply_schema.py`` (Hypothesis in CI,
libFuzzer locally). Generated shapes mirror the committed
``reply_schema`` seeds under drawn selector mutations (op selection),
plus arbitrary small bytes, so the shared ``run_one_input`` assertions
(no escape, stable verdicts, undecodable bytes never conform) execute
over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_reply_schema import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_reply_schema")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "reply_schema").glob("*")))
_MUTATE_SPAN = 256


@settings(max_examples=50, deadline=None)
@given(mutated_strategy(_SEEDS, _MUTATE_SPAN)())
def test_generated_replies(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: hostile replies never raise; verdicts are stable."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise past the ``str | None`` contract."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("reply_schema", _run_one_input)

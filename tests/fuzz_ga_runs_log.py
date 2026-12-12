"""Atheris (libFuzzer) target: GA run log loader.

``rebrew.matcher.solutions.load_solutions_file`` /
``load_solutions`` parse ``.rebrew/ga_runs.jsonl`` -- a log a user can
hand-edit, splice across projects with ``--seed-solutions-file``, or
leave torn by a crashed batch -- and derive the winning
``SolutionEntry`` per ``(target, symbol)`` that seeds later GA runs.
A malformed record must never break seeding for the whole batch or
crash the caller: ``_entry_from_record`` and ``_iter_run_records``
document "never raises" contracts downstream arithmetic relies on.

Same harness body and invariants as
``tests/test_property_ga_runs_log.py`` (Hypothesis drives the record
shaper in CI; this file is the coverage-guided libFuzzer entry point
for local / OSSFuzz runs).  Pair assertion across the trust boundary:
the same bytes loaded a second time yield the same wins, deduplicated
one per ``(target, symbol)`` key, every surviving entry fully typed.

    uv run --frozen --group fuzz --group dev python tests/fuzz_ga_runs_log.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_ga_runs_log.py tests/fixtures/ga_runs -runs=1000

Seed corpus: tests/fixtures/ga_runs/ga_runs.jsonl (real committed
shapes mirroring ``record_ga_run`` wins, never production traffic).
"""

from __future__ import annotations

import math
import tempfile
from pathlib import Path

from fuzz_harness import run_main

from rebrew.matcher.solutions import SolutionEntry, load_solutions_file

_MAX_INPUT = 65536


def _assert_well_typed(entry: SolutionEntry) -> None:
    assert isinstance(entry.symbol, str) and entry.symbol
    assert isinstance(entry.cflags, str)
    assert isinstance(entry.source_file, str)
    assert isinstance(entry.target, str)
    assert isinstance(entry.size, int) and not isinstance(entry.size, bool)
    assert isinstance(entry.score, (int, float)) and not isinstance(entry.score, bool)
    assert math.isfinite(entry.score)
    assert isinstance(entry.generations, int) and not isinstance(entry.generations, bool)
    assert isinstance(entry.solved_at, str)
    assert isinstance(entry.source_sha, str)
    assert isinstance(entry.mutations, tuple)
    assert all(isinstance(m, str) for m in entry.mutations)


def run_one_input(data: bytes) -> None:
    """Arbitrary log bytes only ever yield well-typed deduped wins.

    The loader documents "never raises" for missing or malformed
    files, so any exception escaping ``load_solutions_file`` is the
    crash the fuzzer must see.
    """
    if len(data) > _MAX_INPUT:
        return
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ga_runs.jsonl"
        path.write_bytes(data)
        wins = load_solutions_file(path)
        assert isinstance(wins, list)
        keys = [(entry.target, entry.symbol) for entry in wins]
        assert keys == sorted(set(keys)), f"wins not deduped/sorted: {keys!r}"
        for entry in wins:
            _assert_well_typed(entry)
        # Pair: the same bytes re-read yield the same wins.
        assert load_solutions_file(path) == wins


def TestOneInput(data: bytes) -> None:
    """Atheris entry point: same body as the Hypothesis twin's loader half."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)

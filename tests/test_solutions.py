"""Tests for rebrew.matcher.solutions, cross-function solution transfer database."""

import errno
import hashlib
import json
from pathlib import Path

import pytest

from rebrew.matcher import solutions as solutions_module
from rebrew.matcher.solutions import (
    SolutionEntry,
    _normalize_cflags,
    find_similar,
    iter_ga_runs,
    load_ga_runs,
    load_solutions,
    load_solutions_file,
    record_ga_run,
    save_solution,
    save_solutions,
)


@pytest.fixture
def project_root(tmp_path: Path) -> Path:
    """Create a fake project root with .rebrew dir."""
    (tmp_path / ".rebrew").mkdir()
    return tmp_path


# -------------------------------------------------------------------------
# SolutionEntry
# -------------------------------------------------------------------------


class TestSolutionEntry:
    def test_save_stamps_an_unstamped_entry(self, project_root: Path) -> None:
        e = SolutionEntry(symbol="_f", cflags="/O2", size=10, source_file="f.c")
        save_solution(project_root, e)
        loaded = load_solutions(project_root)
        assert len(loaded) == 1
        assert loaded[0].solved_at
        assert e.solved_at == ""  # the caller's entry is not mutated

    def test_now_makes_an_unstamped_replay_byte_identical(self, tmp_path: Path) -> None:
        """``now=`` is the DST pin for the persist seam: the same instant
        twice leaves identical log bytes, ``ts`` and ``solved_at`` alike."""
        from datetime import UTC, datetime

        instant = datetime(2020, 1, 2, 3, 4, 5, tzinfo=UTC)
        logs = []
        for name in ("a", "b"):
            root = tmp_path / name
            (root / ".rebrew").mkdir(parents=True)
            entry = SolutionEntry(symbol="_f", cflags="/O2", size=10, source_file="f.c", target="T")
            save_solutions(root, [entry], now=instant)
            logs.append((root / ".rebrew" / "ga_runs.jsonl").read_text(encoding="utf-8"))
        assert logs[0] == logs[1]
        assert '"ts":"2020-01-02T03:04:05+00:00"' in logs[0]
        assert '"solved_at":"2020-01-02T03:04:05+00:00"' in logs[0]

    def test_save_preserves_a_supplied_stamp(self, project_root: Path) -> None:
        e = SolutionEntry(
            symbol="_f",
            cflags="/O2",
            size=10,
            source_file="f.c",
            solved_at="2020-01-02T03:04:05+00:00",
        )
        save_solution(project_root, e)
        loaded = load_solutions(project_root)
        assert loaded[0].solved_at == "2020-01-02T03:04:05+00:00"


# -------------------------------------------------------------------------
# load / save
# -------------------------------------------------------------------------


class TestLoadSave:
    def test_empty_returns_empty(self, project_root: Path) -> None:
        assert load_solutions(project_root) == []

    def test_save_and_load(self, project_root: Path) -> None:
        e = SolutionEntry(
            symbol="_func_a",
            cflags="/O2 /Gd",
            size=64,
            source_file="src/a.c",
            score=0.0,
        )
        save_solution(project_root, e)
        loaded = load_solutions(project_root)
        assert len(loaded) == 1
        assert loaded[0].symbol == "_func_a"
        assert loaded[0].cflags == "/O2 /Gd"

    def test_absolute_source_stored_root_relative(self, project_root: Path) -> None:
        abs_src = project_root / "src" / "a.c"
        abs_src.parent.mkdir(parents=True, exist_ok=True)
        abs_src.write_text("int f(void){return 0;}")
        save_solution(
            project_root,
            SolutionEntry(symbol="_f", cflags="/O2", size=8, source_file=str(abs_src)),
        )
        loaded = load_solutions(project_root)
        assert loaded[0].source_file == "src/a.c"
        # The reader resolves it as project_root / source_file.
        assert (project_root / loaded[0].source_file).exists()

    def test_source_outside_root_kept_absolute(self, tmp_path: Path, project_root: Path) -> None:
        outside = tmp_path.parent / "outside_b.c"  # sibling of the project root
        outside.write_text("int g(void){return 0;}")
        save_solution(
            project_root,
            SolutionEntry(symbol="_g", cflags="/O2", size=8, source_file=str(outside)),
        )
        assert Path(load_solutions(project_root)[0].source_file).is_absolute()

    def test_dedup_by_symbol(self, project_root: Path) -> None:
        e1 = SolutionEntry(
            symbol="_func_a",
            cflags="/O2 /Gd",
            size=64,
            source_file="src/a.c",
        )
        e2 = SolutionEntry(
            symbol="_func_a",
            cflags="/O1",
            size=64,
            source_file="src/a.c",
        )
        save_solution(project_root, e1)
        save_solution(project_root, e2)
        loaded = load_solutions(project_root)
        assert len(loaded) == 1
        assert loaded[0].cflags == "/O1"  # newer wins

    def test_multiple_symbols(self, project_root: Path) -> None:
        for sym in ["_a", "_b", "_c"]:
            save_solution(
                project_root,
                SolutionEntry(
                    symbol=sym,
                    cflags="/O2",
                    size=100,
                    source_file=f"{sym}.c",
                ),
            )
        loaded = load_solutions(project_root)
        assert len(loaded) == 3
        assert {e.symbol for e in loaded} == {"_a", "_b", "_c"}

    def test_batch_save_single_write(self, project_root: Path) -> None:
        """save_solutions merges into existing entries with one write."""
        save_solution(
            project_root,
            SolutionEntry(symbol="_a", cflags="/O2", size=64, source_file="a.c"),
        )
        save_solutions(
            project_root,
            [
                SolutionEntry(symbol="_b", cflags="/O2", size=128, source_file="b.c"),
                # Same (symbol, target) as an existing entry: newer wins.
                SolutionEntry(symbol="_a", cflags="/O1", size=64, source_file="a.c"),
            ],
        )
        loaded = load_solutions(project_root)
        assert len(loaded) == 2
        by_sym = {e.symbol: e for e in loaded}
        assert by_sym["_a"].cflags == "/O1"
        assert by_sym["_b"].size == 128

    def test_batch_save_order_independent_of_caller(self, project_root: Path) -> None:
        """Parallel batch workers fill the list in completion order; the log
        (whose order breaks find_similar ties) must not depend on it."""
        entries = [
            SolutionEntry(symbol=sym, cflags="/O2", size=64, source_file=f"{sym}.c")
            for sym in ("_c", "_a", "_b")
        ]
        save_solutions(project_root, entries)
        assert [e.symbol for e in load_solutions(project_root)] == ["_a", "_b", "_c"]
        assert [e.symbol for e in find_similar(project_root, size=64, top_k=1)] == ["_a"]

    def test_duplicate_symbol_order_is_entry_identity_not_caller(self, tmp_path: Path) -> None:
        """Two wins for one (target, symbol) must land the same way whichever
        order the batch workers finished in: load_solutions keeps the last one
        in the log, so a key that tied on (target, symbol) alone would let
        thread timing pick the survivor."""
        first = SolutionEntry(
            symbol="_a", cflags="/O2", size=64, source_file="mod_a/_a.c", score=12.5
        )
        second = SolutionEntry(
            symbol="_a", cflags="/O1", size=64, source_file="mod_b/_a.c", score=3.0
        )
        roots = []
        for name, entries in (("fwd", [first, second]), ("rev", [second, first])):
            root = tmp_path / name
            (root / ".rebrew").mkdir(parents=True)
            save_solutions(root, entries)
            roots.append(root)
        logs = [(r / ".rebrew" / "ga_runs.jsonl").read_text(encoding="utf-8") for r in roots]
        # "ts" and "solved_at" are wall-clock stamps on every line, so compare
        # the record bodies; the order of the two lines is what this pins.
        bodies = [
            [
                {k: v for k, v in json.loads(line).items() if k not in ("ts", "solved_at")}
                for line in log.splitlines()
            ]
            for log in logs
        ]
        assert bodies[0] == bodies[1]
        # load_solutions keeps the last record per (target, symbol): mod_b,
        # whichever order the two workers finished in.
        assert [e.source_file for e in load_solutions(roots[0])] == ["mod_b/_a.c"]
        assert [e.source_file for e in load_solutions(roots[1])] == ["mod_b/_a.c"]

    def test_batch_save_empty_noop(self, project_root: Path) -> None:
        save_solutions(project_root, [])
        assert load_solutions(project_root) == []

    def test_resaving_same_entries_replays_without_duplicating(self, project_root: Path) -> None:
        """A crash-retry re-saving the batch it already persisted must not
        append second wins: the log's consumer folds by (target, symbol)
        with last-wins, so a duplicate would churn the stored order and
        inflate ``match history`` counts even though the solution set
        reads the same."""
        entries = [
            SolutionEntry(symbol="_b", cflags="/O2", size=64, source_file="mod/_b.c"),
            SolutionEntry(symbol="_a", cflags="/O2", size=64, source_file="mod/_a.c"),
        ]
        save_solutions(project_root, entries)
        first_log = (project_root / ".rebrew" / "ga_runs.jsonl").read_text(encoding="utf-8")
        save_solutions(project_root, entries)
        save_solutions(project_root, entries)
        assert (project_root / ".rebrew" / "ga_runs.jsonl").read_text(encoding="utf-8") == first_log
        assert [e.symbol for e in load_solutions(project_root)] == ["_a", "_b"]

    def test_malformed_json_returns_empty(self, project_root: Path) -> None:
        p = project_root / ".rebrew" / "ga_runs.jsonl"
        p.write_text("not json!", encoding="utf-8")
        assert load_solutions(project_root) == []

    def test_non_dict_lines_ignored(self, project_root: Path) -> None:
        p = project_root / ".rebrew" / "ga_runs.jsonl"
        p.write_text('{"key": "value"}\n[1, 2]\n', encoding="utf-8")
        assert load_solutions(project_root) == []

    def test_extra_fields_ignored(self, project_root: Path) -> None:
        """Future-proofing: extra fields in JSON should be silently ignored."""
        p = project_root / ".rebrew" / "ga_runs.jsonl"
        p.write_text(
            json.dumps(
                {
                    "symbol": "_f",
                    "cflags": "/O2",
                    "origin": "GAME",
                    "size": 50,
                    "source_file": "f.c",
                    "score": 0.0,
                    "solved_at": "2026-01-01T00:00:00Z",
                    "generations": 10,
                    "matched": True,
                    "future_field": "should be ignored",
                }
            )
            + "\n",
            encoding="utf-8",
        )
        loaded = load_solutions(project_root)
        assert len(loaded) == 1
        assert loaded[0].symbol == "_f"

    def test_concurrent_saves_no_lost_entries(self, project_root: Path) -> None:
        """Parallel savers must not lose each other's entries.

        Appends run under a thread + flock lock (large win records exceed
        PIPE_BUF, so bare O_APPEND is not enough).  Interleaved savers each
        keep their own record, unlike the old whole-file read-modify-write.
        """
        import threading

        from thread_util import join_all

        n = 16
        barrier = threading.Barrier(n, timeout=30)

        def _saver(i: int) -> None:
            barrier.wait()
            save_solution(
                project_root,
                SolutionEntry(
                    symbol=f"_func_{i}",
                    cflags="/O2",
                    size=i,
                    source_file=f"f{i}.c",
                ),
            )

        threads = [threading.Thread(target=_saver, args=(i,), daemon=True) for i in range(n)]
        for t in threads:
            t.start()
        join_all(threads)
        loaded = load_solutions(project_root)
        assert {e.symbol for e in loaded} == {f"_func_{i}" for i in range(n)}

    def test_concurrent_large_records_remain_valid_jsonl(self, project_root: Path) -> None:
        """Parallel large appends must not splice JSON lines together."""
        import json
        import threading

        from thread_util import join_all

        from rebrew.matcher.solutions import record_ga_run

        n = 8
        barrier = threading.Barrier(n, timeout=30)
        # > PIPE_BUF so an unlocked O_APPEND write can interleave mid-record.
        bulky = "x" * 8192

        def _writer(i: int) -> None:
            barrier.wait()
            record_ga_run(
                project_root,
                target="T",
                va=f"0x{i:08x}",
                symbol=f"_big_{i}",
                matched=True,
                score=0.0,
                cflags=bulky,
                size=i,
                source_file=f"{bulky}.c",
                mutations=[bulky],
            )

        threads = [threading.Thread(target=_writer, args=(i,), daemon=True) for i in range(n)]
        for t in threads:
            t.start()
        join_all(threads)

        path = project_root / ".rebrew" / "ga_runs.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == n
        symbols = set()
        for line in lines:
            rec = json.loads(line)  # must be one complete JSON object
            symbols.add(rec["symbol"])
        assert symbols == {f"_big_{i}" for i in range(n)}


class TestAppendDurability:
    """The log is the only record of a run that cost hours; a win acknowledged
    at close but not fsynced is a win the host can take away."""

    def test_record_is_fsynced_before_the_call_returns(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os

        synced: list[str] = []
        real_fsync = os.fsync

        def _fsync(fd: int) -> None:
            try:
                synced.append(Path(f"/proc/self/fd/{fd}").readlink().as_posix())
            except OSError:
                synced.append(f"fd:{fd}")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fsync)
        record_ga_run(
            project_root,
            target="T",
            va="0x1000",
            symbol="_demo",
            matched=True,
            score=0.0,
            cflags="/O2",
            size=4,
            source_file="demo.c",
        )
        # Log file itself and its directory: count alone passes with two
        # directory syncs and no file sync (win lost on power failure).
        log = str(project_root / ".rebrew" / "ga_runs.jsonl")
        assert log in synced, synced
        assert str(project_root / ".rebrew") in synced, synced
        records = list(iter_ga_runs(project_root))
        assert [r["symbol"] for r in records] == ["_demo"]

    def test_an_unopenable_directory_does_not_fail_a_durable_win(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A directory fsync that cannot even be opened must stay best-effort.

        The log's own bytes are already fsynced by then, so the run is durable;
        some container overlay mounts refuse ``O_RDONLY`` on a directory, and
        raising there turned a completed win into an exception from the caller.
        The file's bytes are still on disk either way.
        """
        import os

        real_open = os.open

        def _open(path: object, flags: int, *args: object, **kwargs: object) -> int:
            if flags == os.O_RDONLY and not isinstance(path, int):
                raise OSError(errno.EACCES, "no directory fd here")
            return real_open(path, flags, *args, **kwargs)  # ty: ignore[invalid-argument-type]

        monkeypatch.setattr(os, "open", _open)
        record_ga_run(
            project_root,
            target="T",
            va="0x1000",
            symbol="_demo",
            matched=True,
            score=0.0,
            cflags="/O2",
            size=4,
            source_file="demo.c",
        )
        assert [r["symbol"] for r in iter_ga_runs(project_root)] == ["_demo"]

    def test_torn_tail_does_not_fuse_the_next_record(self, project_root: Path) -> None:
        """A crash mid-append leaves no trailing newline; the retry must
        terminate the fragment, or its record fuses onto it as one
        undecodable line and is silently lost on every re-run."""
        log = project_root / ".rebrew" / "ga_runs.jsonl"
        log.write_bytes(b'{"target":"T","va":"4096","symbol":"_torn"')
        record_ga_run(project_root, target="T", va="0x2000", symbol="_next", matched=False)
        assert [r["symbol"] for r in iter_ga_runs(project_root)] == ["_next"]
        record_ga_run(project_root, target="T", va="0x2000", symbol="_next", matched=False)
        assert [r["symbol"] for r in iter_ga_runs(project_root)] == ["_next"]

    def test_a_later_record_does_not_resync_the_directory(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The directory entry needs syncing once, when the log is created; the
        per-run fsync of the file is what every later record pays for."""
        import os

        synced: list[str] = []
        real_fsync = os.fsync

        def _fsync(fd: int) -> None:
            # Capture target while fd open: a bare count passes even if the
            # one sync hit the directory instead of the file.
            try:
                synced.append(Path(f"/proc/self/fd/{fd}").readlink().as_posix())
            except OSError:
                synced.append(f"fd:{fd}")
            real_fsync(fd)

        record_ga_run(
            project_root,
            target="T",
            va="0x1000",
            symbol="_first",
            matched=False,
        )
        monkeypatch.setattr(os, "fsync", _fsync)
        record_ga_run(
            project_root,
            target="T",
            va="0x2000",
            symbol="_second",
            matched=False,
        )
        log = str(project_root / ".rebrew" / "ga_runs.jsonl")
        assert [target for target in synced if target == log] == [log], synced


# -------------------------------------------------------------------------
# find_similar
# -------------------------------------------------------------------------


class TestFindSimilar:
    def _seed_db(self, root: Path) -> None:
        """Seed the DB with a variety of solutions."""
        entries = [
            SolutionEntry("_small", "/O2 /Gd", 32, "small.c"),
            SolutionEntry("_medium", "/O2 /Gd", 128, "medium.c"),
            SolutionEntry("_large", "/O2 /Gd", 512, "large.c"),
            SolutionEntry("_crt_func", "/O1", 64, "crt.c"),
            SolutionEntry("_game_o1", "/O1", 100, "game_o1.c"),
        ]
        for e in entries:
            save_solution(root, e)

    def test_empty_db(self, project_root: Path) -> None:
        assert find_similar(project_root, 100) == []

    def test_sorts_by_size_distance(self, project_root: Path) -> None:
        self._seed_db(project_root)
        results = find_similar(project_root, 100, top_k=10)
        # Full order: a sort that only places the exact-size entry first
        # passes a [0] check while seeding GA with wrong neighbours.
        assert [e.symbol for e in results] == [
            "_game_o1",
            "_medium",
            "_crt_func",
            "_small",
            "_large",
        ]
        assert [e.size for e in results] == [100, 128, 64, 32, 512]

    def test_top_k_limits(self, project_root: Path) -> None:
        self._seed_db(project_root)
        results = find_similar(project_root, 100, top_k=2)
        assert [e.symbol for e in results] == ["_game_o1", "_medium"]

    def test_cflags_tiebreak(self, project_root: Path) -> None:
        self._seed_db(project_root)
        # _game_o1 (100B, /O1) and _medium (128B, /O2 /Gd) are both 14 from
        # size 114; /O2 /Gd breaks the tie for _medium.
        results = find_similar(project_root, 114, cflags="/O2 /Gd")
        # Pin the full order: _game_o1 (dist 14, wrong cflags) still outranks
        # _crt_func (dist 50); a swapping tiebreak would hide behind [0].
        assert [e.symbol for e in results] == [
            "_medium",
            "_game_o1",
            "_crt_func",
            "_small",
            "_large",
        ]

    def test_returns_all_when_below_top_k(self, project_root: Path) -> None:
        self._seed_db(project_root)
        results = find_similar(project_root, 100, top_k=100)
        assert len(results) == 5  # all 5 seeded entries
        assert {e.symbol for e in results} == {
            "_small",
            "_medium",
            "_large",
            "_crt_func",
            "_game_o1",
        }

    def test_tie_break_independent_of_caller_order(self, project_root: Path) -> None:
        """Equal-similarity entries rank by content, not list order: the
        batch seeding loop merges local and cross-project solutions in
        caller order, so a stable-only sort lets that order pick the seed."""
        zebra = SolutionEntry("_zebra", "/O2", 64, "z.c", target="SERVER")
        alpha = SolutionEntry("_alpha", "/O2", 64, "a.c", target="SERVER")
        fwd = find_similar(
            project_root, size=64, cflags="/O2", target="SERVER", top_k=2, entries=[zebra, alpha]
        )
        rev = find_similar(
            project_root, size=64, cflags="/O2", target="SERVER", top_k=2, entries=[alpha, zebra]
        )
        assert [e.symbol for e in fwd] == ["_alpha", "_zebra"]
        assert fwd == rev


class TestNormalizeCflags:
    def test_strips_noise(self) -> None:
        assert _normalize_cflags("/nologo /c /O2 /Gd") == "/Gd /O2"

    def test_sorts(self) -> None:
        assert _normalize_cflags("/Gd /O2") == "/Gd /O2"

    def test_empty(self) -> None:
        assert _normalize_cflags("") == ""


class TestTargetScoping:
    """Multi-target: solutions dedupe by (target, symbol), not symbol alone."""

    def _entry(self, symbol: str, target: str = "", cflags: str = "/O2") -> SolutionEntry:
        return SolutionEntry(
            symbol=symbol,
            cflags=cflags,
            size=64,
            source_file=f"{symbol}.c",
            target=target,
        )

    def test_dedup_by_target_and_symbol(self, project_root: Path) -> None:
        save_solution(project_root, self._entry("_func_a", target="SERVER"))
        save_solution(project_root, self._entry("_func_a", target="CLIENT"))
        loaded = load_solutions(project_root)
        assert len(loaded) == 2
        assert {(e.target, e.symbol) for e in loaded} == {
            ("SERVER", "_func_a"),
            ("CLIENT", "_func_a"),
        }

    def test_same_target_same_symbol_replaced(self, project_root: Path) -> None:
        save_solution(project_root, self._entry("_func_a", target="SERVER", cflags="/O2"))
        save_solution(project_root, self._entry("_func_a", target="SERVER", cflags="/O1"))
        loaded = load_solutions(project_root)
        assert len(loaded) == 1
        assert loaded[0].cflags == "/O1"

    def test_entries_without_target_default_empty(self, project_root: Path) -> None:
        """Win records without a 'target' field still load (defaults to '')."""
        p = project_root / ".rebrew" / "ga_runs.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(
            json.dumps(
                {
                    "symbol": "_old",
                    "cflags": "/O2",
                    "size": 16,
                    "source_file": "old.c",
                    "matched": True,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        loaded = load_solutions(project_root)
        assert len(loaded) == 1
        assert loaded[0].target == ""
        assert loaded[0].symbol == "_old"

    def test_find_similar_prefers_same_target(self, project_root: Path) -> None:
        save_solution(project_root, self._entry("_a", target="CLIENT", cflags="/O2"))
        save_solution(project_root, self._entry("_b", target="SERVER", cflags="/O2"))
        result = find_similar(project_root, size=64, target="SERVER")
        assert [(e.symbol, e.target) for e in result] == [("_b", "SERVER"), ("_a", "CLIENT")]

    def test_find_similar_without_target_keeps_legacy_order(self, project_root: Path) -> None:
        save_solution(project_root, self._entry("_a", target="", cflags="/O2"))
        save_solution(project_root, self._entry("_b", target="SERVER", cflags="/O2"))
        result = find_similar(project_root, size=64)
        # Unscoped query: legacy entries first (flag 0), then target-scoped.
        assert [(e.symbol, e.target) for e in result] == [("_a", ""), ("_b", "SERVER")]


class TestGaRunHistory:
    def test_record_appends(self, project_root: Path) -> None:
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_a", matched=True)
        record_ga_run(project_root, target="SERVER", va=0x2000, symbol="_b", matched=False)
        runs = load_ga_runs(project_root)
        assert len(runs) == 2
        # Newest first
        assert runs[0]["symbol"] == "_b"
        assert runs[0]["matched"] is False
        assert runs[1]["symbol"] == "_a"

    def test_replaying_a_run_does_not_grow_the_log(self, project_root: Path) -> None:
        # One seed replays a run, so re-running it records the same outcome.
        # --skip-recent and `match history` count records: a replay must not
        # look like a second run.
        for _ in range(3):
            record_ga_run(
                project_root,
                target="SERVER",
                va=0x1000,
                symbol="_a",
                matched=True,
                rng_seed=7,
                cflags="/O2",
            )
        assert len(list(iter_ga_runs(project_root))) == 1
        assert len(load_ga_runs(project_root)) == 1

    def test_a_different_run_still_appends(self, project_root: Path) -> None:
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_a", matched=False)
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_a", matched=True)
        # A different outcome for the same stub, and a different stub in
        # between, both stay in the log.
        record_ga_run(project_root, target="CLIENT", va=0x2000, symbol="_b", matched=False)
        assert [r["target"] for r in iter_ga_runs(project_root)] == [
            "SERVER",
            "SERVER",
            "CLIENT",
        ]

    def test_a_replay_anywhere_in_the_log_does_not_grow_it(self, project_root: Path) -> None:
        # The repeat is not the last line: a batch appends one record per
        # stub, so a replayed batch repeats its first record against the
        # previous batch's last.  Comparing only the tail line doubled the
        # whole log on every re-run of `match batch`.
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_a", matched=True)
        record_ga_run(project_root, target="SERVER", va=0x2000, symbol="_b", matched=False)
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_a", matched=True)
        assert [r["symbol"] for r in iter_ga_runs(project_root)] == ["_a", "_b"]

    def test_a_replayed_batch_does_not_double_the_log(self, project_root: Path) -> None:
        def run_batch() -> None:
            for i in range(5):
                record_ga_run(
                    project_root,
                    target="SERVER",
                    va=0x1000 + i,
                    symbol=f"_f{i}",
                    matched=i % 2 == 0,
                    rng_seed=i,
                )

        run_batch()
        after_first = [r["symbol"] for r in iter_ga_runs(project_root)]
        run_batch()
        assert after_first == ["_f0", "_f1", "_f2", "_f3", "_f4"]
        assert [r["symbol"] for r in iter_ga_runs(project_root)] == after_first

    def test_the_tail_window_keeps_the_record_it_cuts_into(self, project_root: Path) -> None:
        p = record_ga_run(project_root, target="S", va=0x1000, symbol="_victim", matched=True)
        victim = p.read_bytes()
        pad = (
            json.dumps({"ts": "", "target": "S", "va": "0x2000", "symbol": "_pad"}) + "\n"
        ).encode()
        # Make the nominal tail start inside the matching line, beyond the alignment slack.
        prefix = pad * (solutions_module._TAIL_ALIGN_BYTES // len(pad) + 1)
        trailing = solutions_module._TAIL_READ_BYTES - len(victim) + 1
        before = prefix + victim + b"\n" * trailing
        p.write_bytes(before)
        assert p.stat().st_size - solutions_module._TAIL_READ_BYTES == len(prefix) + 1
        record_ga_run(project_root, target="S", va=0x1000, symbol="_victim", matched=True)
        assert p.read_bytes() == before

    def test_target_filter(self, project_root: Path) -> None:
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_a", matched=True)
        record_ga_run(project_root, target="CLIENT", va=0x1000, symbol="_a", matched=False)
        runs = load_ga_runs(project_root, target="CLIENT")
        assert len(runs) == 1
        assert runs[0]["target"] == "CLIENT"

    def test_limit_and_missing_file(self, project_root: Path) -> None:
        assert load_ga_runs(project_root) == []
        for i in range(5):
            record_ga_run(project_root, target="S", va=0x1000 + i, symbol=f"_f{i}", matched=True)
        assert len(load_ga_runs(project_root, limit=2)) == 2

    def test_malformed_lines_skipped(self, project_root: Path) -> None:
        p = project_root / ".rebrew" / "ga_runs.jsonl"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('{"symbol": "ok"}\nnot-json\n[1, 2]\n', encoding="utf-8")
        runs = load_ga_runs(project_root)
        assert len(runs) == 1
        assert runs[0]["symbol"] == "ok"

    def test_iter_ga_runs_streams_whole_log_oldest_first(self, project_root: Path) -> None:
        # The unbounded view an aggregate folds over: load_ga_runs is the
        # newest-N tail, iter_ga_runs the full history in file order.
        for i in range(5):
            record_ga_run(project_root, target="S", va=0x1000 + i, symbol=f"_f{i}", matched=True)
        record_ga_run(project_root, target="OTHER", va=0x9000, symbol="_z", matched=True)
        assert [r["symbol"] for r in iter_ga_runs(project_root)] == [
            "_f0",
            "_f1",
            "_f2",
            "_f3",
            "_f4",
            "_z",
        ]
        assert [r["symbol"] for r in iter_ga_runs(project_root, target="OTHER")] == ["_z"]

    def test_iter_ga_runs_missing_file_is_empty(self, project_root: Path) -> None:
        assert list(iter_ga_runs(project_root)) == []

    def test_load_ga_runs_warns_on_unstatable_log(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        # A missing log is empty history; a log that exists but cannot be
        # stat'ed (permission/I/O) must warn instead of reading as no runs.
        log_path = project_root / ".rebrew" / "ga_runs.jsonl"
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_path.write_text('{"symbol": "_a"}\n', encoding="utf-8")
        real_stat = Path.stat

        def _denied(self: Path) -> object:
            if self == log_path:
                raise PermissionError("denied")
            return real_stat(self)

        monkeypatch.setattr(Path, "stat", _denied)
        with caplog.at_level("WARNING"):
            assert load_ga_runs(project_root) == []
        assert "Cannot stat GA run log" in caplog.text

    def test_closing_iter_ga_runs_releases_the_log_handle(self, project_root: Path) -> None:
        # A consumer that stops early (break) must free the descriptor
        # without waiting for the generator to be garbage-collected.
        record_ga_run(project_root, target="S", va=0x1000, symbol="_a", matched=True)
        record_ga_run(project_root, target="S", va=0x1001, symbol="_b", matched=True)
        records = iter_ga_runs(project_root)
        fd_dir = Path("/proc/self/fd")

        def _open_targets() -> set[str]:
            targets: set[str] = set()
            for entry in fd_dir.iterdir():
                try:
                    targets.add(str(entry.readlink()))
                except OSError:
                    continue
            return targets

        try:
            assert next(records)["symbol"] == "_a"
            assert any(str(project_root) in target for target in _open_targets())
        finally:
            records.close()
        assert not any(str(project_root) in target for target in _open_targets())

    def test_the_log_stays_bounded_and_keeps_every_win(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Losses are the bulk of the log and no consumer needs all of them,
        # so they are capped; a win carries a solution fingerprint
        # load_solutions reads back, so it is never dropped.
        from rebrew.matcher import solutions as solutions_mod

        monkeypatch.setattr(solutions_mod, "_PRUNE_MIN_BYTES", 1)
        monkeypatch.setattr(solutions_mod, "_LOSS_RECORD_RETENTION", 2)
        record_ga_run(
            project_root, target="SERVER", va=0x1000, symbol="_win", matched=True, rng_seed=1
        )
        for i in range(4):
            record_ga_run(
                project_root,
                target="SERVER",
                va=0x2000 + i,
                symbol=f"_l{i}",
                matched=False,
                rng_seed=i,
            )
        records = list(iter_ga_runs(project_root))
        assert [r["symbol"] for r in records if r["matched"]] == ["_win"]
        assert [r["symbol"] for r in records if not r["matched"]] == ["_l2", "_l3"]

        # A re-run of a retained run changes nothing: the repeat is dropped
        # and the prune has nothing left to cut.  (A record the prune has
        # already discarded is outside the repeat check's tail window, so
        # only the retained ones can be replayed here.)
        log_path = project_root / ".rebrew" / "ga_runs.jsonl"
        before = log_path.read_bytes()
        for i in (2, 3):
            record_ga_run(
                project_root,
                target="SERVER",
                va=0x2000 + i,
                symbol=f"_l{i}",
                matched=False,
                rng_seed=i,
            )
        assert log_path.read_bytes() == before

    def test_the_prune_publishes_durably(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The prune's rewrite is fsynced before it replaces the log.

        The rewrite republishes the whole log, wins included, and the log is
        the only copy of a GA outcome, hours of compile-and-compare.  A bare
        ``write_text`` + ``os.replace`` leaves the new inode's blocks in page
        cache only, so a power cut can publish the file and drop its contents.
        The shared atomic replace fsyncs the temp file and the parent
        directory; this pins that the prune goes through it.
        """
        from rebrew.matcher import solutions as solutions_mod

        monkeypatch.setattr(solutions_mod, "_PRUNE_MIN_BYTES", 1)
        monkeypatch.setattr(solutions_mod, "_LOSS_RECORD_RETENTION", 1)
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_win", matched=True)
        for i in range(3):
            record_ga_run(
                project_root, target="SERVER", va=0x2000 + i, symbol=f"_l{i}", matched=False
            )

        seen: list[Path] = []
        from rebrew.utils import atomic_write_bytes as real_atomic_replace

        def _spy(path: Path, data: bytes) -> None:
            seen.append(Path(path))
            if Path(path) == solutions_module._tombstone_path(Path(path)):
                real_atomic_replace(path, data)
                return
            # The prune's whole point is a rewrite, so this must actually run.
            # Truthiness alone accepts any non-empty garbage; the rewrite must
            # still carry the win that later loaders must keep.
            assert b'"_win"' in data and b'"matched":true' in data
            real_atomic_replace(path, data)

        monkeypatch.setattr(solutions_mod, "atomic_write_bytes", _spy)
        record_ga_run(project_root, target="SERVER", va=0x9000, symbol="_later", matched=False)

        assert seen, "prune rewrote the log without the durable atomic replace"
        # The win survives the rewrite the prune just did.
        assert [r["symbol"] for r in iter_ga_runs(project_root) if r["matched"]] == ["_win"]

    @pytest.mark.parametrize(
        "unknown",
        [
            b"not-json\n",
            b'{"symbol":"_unknown"}\xff\n',
            b'["foreign","record"]\n',
            b'{"symbol":"\xff","matched":false}\n',
        ],
        ids=["invalid-json", "invalid-utf8-tail", "non-object", "invalid-utf8-string"],
    )
    def test_unknown_old_lines_are_never_charged_to_the_loss_quota(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch, unknown: bytes
    ) -> None:
        monkeypatch.setattr(solutions_module, "_PRUNE_MIN_BYTES", 1)
        monkeypatch.setattr(solutions_module, "_LOSS_RECORD_RETENTION", 2)
        log_path = project_root / ".rebrew" / "ga_runs.jsonl"
        log_path.write_bytes(unknown)
        record_ga_run(project_root, target="T", va=0x1000, symbol="_win", matched=True)
        for index in range(4):
            record_ga_run(
                project_root, target="T", va=0x2000 + index, symbol=f"_l{index}", matched=False
            )

        assert log_path.read_bytes().startswith(unknown)
        records = load_ga_runs(project_root)
        assert [row["symbol"] for row in records if row.get("matched")] == ["_win"]
        assert [
            row["symbol"]
            for row in reversed(records)
            if str(row.get("symbol", "")).startswith("_l")
        ] == ["_l2", "_l3"]

    def test_the_prune_preserves_undecodable_bytes(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A line that is not valid UTF-8 survives a prune byte-for-byte.

        The prune rewrites the whole log; decoding it with
        ``errors="replace"`` first would turn the bad bytes into U+FFFD
        permanently, corrupting a line that was only unreadable to that
        decode.
        """
        from rebrew.matcher import solutions as solutions_mod

        monkeypatch.setattr(solutions_mod, "_PRUNE_MIN_BYTES", 1)
        monkeypatch.setattr(solutions_mod, "_LOSS_RECORD_RETENTION", 2)
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_win", matched=True)
        for i in range(3):
            record_ga_run(
                project_root, target="SERVER", va=0x2000 + i, symbol=f"_l{i}", matched=False
            )
        log_path = project_root / ".rebrew" / "ga_runs.jsonl"
        bad = b'{"symbol":"_bad","target":"SERVER","va":1,"matched":false}\xff\n'
        log_path.write_bytes(log_path.read_bytes() + bad)
        record_ga_run(project_root, target="SERVER", va=0x9000, symbol="_later", matched=False)
        assert bad in log_path.read_bytes()

    def test_replay_of_pruned_loss_stays_dropped(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A loss pruned past retention keeps its run-key tombstone.

        Replaying the pruned loss must not re-append it (which would
        also evict the newest retained loss on the next prune)."""
        monkeypatch.setattr(solutions_module, "_PRUNE_MIN_BYTES", 1)
        monkeypatch.setattr(solutions_module, "_LOSS_RECORD_RETENTION", 1)
        for symbol in ("_a", "_b", "_c"):
            record_ga_run(project_root, target="T", va=0x1000, symbol=symbol, matched=False)
        log_path = project_root / ".rebrew" / "ga_runs.jsonl"
        assert solutions_module._tombstone_path(log_path).exists()
        record_ga_run(project_root, target="T", va=0x1000, symbol="_a", matched=False)
        records = load_ga_runs(project_root)
        assert [row["symbol"] for row in records] == ["_c"]


class TestLoadSolutionsFile:
    """load_solutions_file, explicit-path loading for cross-project seeding."""

    def test_missing_file_returns_empty(self, tmp_path: Path) -> None:
        assert load_solutions_file(tmp_path / "nope.jsonl") == []

    def test_malformed_returns_empty(self, tmp_path: Path) -> None:
        p = tmp_path / "runs.jsonl"
        p.write_text("not json!", encoding="utf-8")
        assert load_solutions_file(p) == []

    def test_non_dict_lines_ignored(self, tmp_path: Path) -> None:
        p = tmp_path / "runs.jsonl"
        p.write_text('{"a": 1}\n[1, 2]\n', encoding="utf-8")
        assert load_solutions_file(p) == []

    def test_valid_entries_loaded(self, tmp_path: Path) -> None:
        p = tmp_path / "runs.jsonl"
        p.write_text(
            json.dumps(
                {
                    "symbol": "_f",
                    "cflags": "/O1",
                    "size": 42,
                    "source_file": "src/f.c",
                    "target": "OTHER",
                    "matched": True,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        entries = load_solutions_file(p)
        assert len(entries) == 1
        assert entries[0].symbol == "_f"
        assert entries[0].cflags == "/O1"
        assert entries[0].target == "OTHER"


class TestMutationsProvenance:
    """The winning run's mutation operators ride along on the solution for
    cross-function seeding."""

    def test_roundtrip_preserves_mutations(self, project_root: Path) -> None:
        e = SolutionEntry(
            symbol="_f",
            cflags="/O2",
            size=10,
            source_file="src/f.c",
            mutations=("mut_swap_if_else", "mut_reorder_register_vars"),
        )
        save_solution(project_root, e)
        loaded = load_solutions(project_root)
        assert loaded[0].mutations == ("mut_swap_if_else", "mut_reorder_register_vars")

    def test_win_without_mutations_loads(self, tmp_path: Path, project_root: Path) -> None:
        # A win record without `mutations` loads clean (defaults to ()).
        p = project_root / ".rebrew" / "ga_runs.jsonl"
        p.write_text(
            json.dumps(
                {
                    "symbol": "_old",
                    "cflags": "/O2",
                    "size": 32,
                    "source_file": "old.c",
                    "score": 0.0,
                    "generations": 5,
                    "matched": True,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        loaded = load_solutions(project_root)
        assert len(loaded) == 1
        assert loaded[0].mutations == ()

    def test_json_list_normalized_to_tuple(self, tmp_path: Path, project_root: Path) -> None:
        # JSON round-trips the tuple field as a list; the loader normalizes.
        p = project_root / ".rebrew" / "ga_runs.jsonl"
        p.write_text(
            json.dumps(
                {
                    "symbol": "_f",
                    "cflags": "/O2",
                    "size": 32,
                    "source_file": "f.c",
                    "score": 0.0,
                    "mutations": ["mut_a", "mut_b"],
                    "matched": True,
                }
            )
            + "\n",
            encoding="utf-8",
        )
        loaded = load_solutions(project_root)
        assert loaded[0].mutations == ("mut_a", "mut_b")

    def test_concurrent_collect_out(self, tmp_path: Path) -> None:
        """Concurrent _save_solution calls with collect_out must append safely."""
        import concurrent.futures
        from types import SimpleNamespace

        from rebrew.matching.run import _save_solution

        cfg = SimpleNamespace(root=tmp_path, target_name="test")
        collect_out: list[SolutionEntry] = []

        def _worker(i: int) -> None:
            _save_solution(
                cfg,
                f"_func_{i}",
                "/O2",
                16,
                "test.c",
                0.0,
                1,
                collect_out=collect_out,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            list(ex.map(_worker, range(32)))

        assert len(collect_out) == 32
        symbols = {e.symbol for e in collect_out}
        assert len(symbols) == 32

    def test_record_ga_run_non_finite_score(self, tmp_path: Path) -> None:
        """Non-finite scores (inf/nan) must serialize to valid JSON (score=None)."""
        import json

        p = record_ga_run(
            tmp_path, target="T", va="0x1000", symbol="_f", matched=False, score=float("inf")
        )
        content = p.read_text(encoding="utf-8")
        assert "Infinity" not in content
        record = json.loads(content.strip())
        assert record["score"] is None

    def test_record_ga_run_score_floors_below_exact_threshold(self, tmp_path: Path) -> None:
        import json

        p = record_ga_run(
            tmp_path, target="T", va="0x1000", symbol="_f", matched=True, score=0.0999999
        )
        record = json.loads(p.read_text(encoding="utf-8").strip())
        assert record["score"] == 0.09
        assert record["score"] < 0.1

    def test_record_ga_run_generations_rejects_truncating_values(self, tmp_path: Path) -> None:
        # int(True) is 1 and int(12.9) is 12; neither is a generation count.
        import json

        def _last(path: Path) -> dict:
            return json.loads(path.read_text(encoding="utf-8").splitlines()[-1])

        for bad in (True, 12.9, 0, -3, "12.9", None):
            p = record_ga_run(
                tmp_path,
                target="T",
                va="0x1000",
                symbol="_f",
                matched=False,
                generations=bad,  # ty: ignore[invalid-argument-type]
            )
            assert "generations" not in _last(p), bad
        p = record_ga_run(
            tmp_path, target="T", va="0x2000", symbol="_g", matched=False, generations=7
        )
        assert _last(p)["generations"] == 7

    def test_record_ga_run_surrogateescape_symbol(self, tmp_path: Path) -> None:
        """A non-UTF-8 symbol/path lands as U+FFFD instead of crashing msgspec."""
        import json

        p = record_ga_run(
            tmp_path,
            target="T",
            va="0x1000",
            symbol="_Caf\udce9",
            matched=True,
            source_file="src/Caf\udce9.c",
            mutations=["m\udce9"],
        )
        record = json.loads(p.read_text(encoding="utf-8").strip())
        assert record["symbol"] == "_Caf�"
        assert record["source_file"] == "src/Caf�.c"
        assert record["mutations"] == ["m�"]


# -------------------------------------------------------------------------
# Source pinning: a solution is a claim about specific bytes
# -------------------------------------------------------------------------


class TestSourcePinning:
    def test_win_records_source_sha(self, project_root: Path) -> None:
        src = project_root / "solved.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        save_solution(
            project_root,
            SolutionEntry(symbol="_f", cflags="/O2", size=8, source_file="solved.c"),
        )
        (rec,) = [
            json.loads(line)
            for line in (project_root / ".rebrew/ga_runs.jsonl").read_text().splitlines()
        ]
        assert rec["source_sha"] == hashlib.sha256(src.read_bytes()).hexdigest()

    def test_edited_source_is_not_seeded(self, project_root: Path) -> None:
        src = project_root / "solved.c"
        src.write_text("int f(void) { return 1; }\n", encoding="utf-8")
        save_solution(
            project_root,
            SolutionEntry(symbol="_f", cflags="/O2", size=8, source_file="solved.c"),
        )
        assert [e.symbol for e in find_similar(project_root, size=8)] == ["_f"]

        src.write_text("int f(void) { return 2; }\n", encoding="utf-8")
        assert find_similar(project_root, size=8) == []

    def test_unpinned_legacy_record_is_kept(self, project_root: Path) -> None:
        (project_root / "legacy.c").write_text("int g(void) { return 3; }\n", encoding="utf-8")
        record_ga_run(
            project_root,
            target="",
            va="",
            symbol="_legacy",
            matched=True,
            score=0.0,
            size=9,
            source_file="legacy.c",
        )
        assert [e.symbol for e in find_similar(project_root, size=9)] == ["_legacy"]


class TestJsonParserLimits:
    _BAD_LINE = b'{"value":' + b"9" * 5000 + b"}"

    def test_readers_skip_records_exceeding_parser_limits(self, project_root: Path) -> None:
        path = record_ga_run(
            project_root,
            target="SERVER",
            va=0x1000,
            symbol="_win",
            matched=True,
            size=4,
            source_file="src/win.c",
        )
        valid = path.read_bytes()
        raw = self._BAD_LINE + b"\n" + valid
        path.write_bytes(raw)
        assert [r["symbol"] for r in load_ga_runs(project_root)] == ["_win"]
        assert [s.symbol for s in load_solutions_file(path)] == ["_win"]
        assert path.read_bytes() == raw

    def test_append_skips_records_exceeding_parser_limits(self, project_root: Path) -> None:
        path = project_root / ".rebrew" / "ga_runs.jsonl"
        bad = self._BAD_LINE + b"\n"
        path.write_bytes(bad)
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_win", matched=True)
        assert path.read_bytes().startswith(bad)
        assert [r["symbol"] for r in load_ga_runs(project_root)] == ["_win"]
        before = path.read_bytes()
        record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_win", matched=True)
        assert path.read_bytes() == before

    @pytest.mark.parametrize("newline", [b"", b"\n"])
    def test_duplicate_scan_skips_records_exceeding_parser_limits(
        self, project_root: Path, newline: bytes
    ) -> None:
        path = project_root / ".rebrew" / "ga_runs.jsonl"
        raw = self._BAD_LINE + newline
        path.write_bytes(raw)
        assert not solutions_module._record_present(path, "missing-run", "SERVER", "", True)
        assert path.read_bytes() == raw

    def test_unreadable_log_warns_but_stays_fail_open(
        self, project_root: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        path = project_root / ".rebrew" / "ga_runs.jsonl"
        path.mkdir(parents=True)
        with caplog.at_level("WARNING", logger="rebrew.matcher.solutions"):
            assert not solutions_module._record_present(path, "missing-run", "SERVER", "", True)
        assert "cannot read GA run log" in caplog.text

    def test_missing_log_stays_silent(
        self, project_root: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        path = project_root / ".rebrew" / "ga_runs.jsonl"
        with caplog.at_level("WARNING", logger="rebrew.matcher.solutions"):
            assert not solutions_module._record_present(path, "missing-run", "SERVER", "", True)
        assert "cannot read GA run log" not in caplog.text

    def test_pruning_preserves_records_exceeding_parser_limits(
        self, project_root: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = project_root / ".rebrew" / "ga_runs.jsonl"
        raw = self._BAD_LINE + b"\n"
        path.write_bytes(raw)
        monkeypatch.setattr(solutions_module, "_PRUNE_MIN_BYTES", 1)
        solutions_module._prune_loss_records(path)
        assert path.read_bytes() == raw

    def test_restore_tolerates_unparseable_line_and_preserves_current_log(
        self, project_root: Path
    ) -> None:
        # A line past the parser's limits is unreadable to every reader,
        # which skips it; the restore installs the backup as-is and the
        # displaced current log survives as the ``.before-restore`` copy.
        path = record_ga_run(project_root, target="SERVER", va=0x1000, symbol="_win", matched=True)
        before = path.read_bytes()
        backup = project_root / "backup.jsonl"
        backup.write_bytes(self._BAD_LINE + b"\n")
        dest = solutions_module.restore_ga_runs(backup, project_root)
        assert dest.read_bytes() == self._BAD_LINE + b"\n"
        sidecar = path.with_name(path.name + ".before-restore")
        assert sidecar.exists()
        assert sidecar.read_bytes() == before
        assert list(solutions_module._iter_run_records(dest)) == []


class TestUnrepresentableSolutionScore:
    @pytest.mark.parametrize("score", [10**400, -(10**400)])
    def test_skips_overflowing_score_without_losing_other_solutions(
        self, project_root: Path, score: int
    ) -> None:
        path = project_root / ".rebrew" / "ga_runs.jsonl"
        base = {
            "target": "SERVER",
            "va": "0x1000",
            "symbol": "_bad",
            "matched": True,
            "cflags": "/O2",
            "size": 4,
            "source_file": "src/win.c",
            "score": score,
        }
        good = {**base, "symbol": "_good", "score": 0.0}
        raw = (json.dumps(base) + "\n" + json.dumps(good) + "\n").encode()
        path.write_bytes(raw)
        assert [s.symbol for s in load_solutions(project_root)] == ["_good"]
        assert [s.symbol for s in load_solutions_file(path)] == ["_good"]
        assert path.read_bytes() == raw

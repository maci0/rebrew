"""Tests for :mod:`rebrew.matching.qual_sweep` candidate selection.

The sweep compiles every candidate qualifier in parallel and keeps one
winner, so its choice has to depend on the candidate list rather than on how
the pool scheduled the compiles. These drive ``main`` with a stub scorer:
a docker compile is not needed to pin the ordering rule.
"""

from __future__ import annotations

import contextlib
import io
import json
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import Any
lazy import concurrent.futures
lazy from collections.abc import Generator, Iterator

import pytest
from clock_util import wait_for_tick
from source_util import SourceFixture, write_source

import rebrew.matching.qual_sweep
from rebrew.matching.qual_sweep import main
from rebrew.utils import SOURCE_BACKUP_DIRNAME

SOURCE = SourceFixture(
    "/* ADDRESS: DEMO 0x10001000 */\nint demo(int arg)\n{\n\tint a;\n\tint b;\n\ta = arg;\n\treturn a + b;\n}\n",
    {"DEMO.0x10001000": {"kind": "FUNCTION"}},
)


@pytest.fixture(autouse=True)
def _joined_pools(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Join every sweep's workers while the test's patches are still in place.

    An interrupted pool leaves a started candidate running. It looks
    ``score_fn`` up when it scores, so it called the next test's patch.
    """
    pool = rebrew.matching.qual_sweep.interruptible_pool
    executors: list[concurrent.futures.ThreadPoolExecutor] = []

    @contextlib.contextmanager
    def recorded(max_workers: int) -> Generator[concurrent.futures.ThreadPoolExecutor]:
        with pool(max_workers) as executor:
            executors.append(executor)
            yield executor

    monkeypatch.setattr(rebrew.matching.qual_sweep, "interruptible_pool", recorded)
    yield
    for executor in executors:
        executor.shutdown(wait=True)


def _prepare(monkeypatch: object, tmp_path: Path, score: object) -> Path:
    src = tmp_path / "demo.c"
    write_source(src, SOURCE, encoding="utf-8")
    cfg = SimpleNamespace(root=tmp_path)
    sel = SimpleNamespace(symbol="_demo@4", size=12)
    monkeypatch.setattr(rebrew.matching.qual_sweep, "require_config", lambda **k: cfg)  # type: ignore[attr-defined]
    monkeypatch.setattr(
        rebrew.matching.qual_sweep, "select_annotation", lambda *a, **k: (src, sel, 0x10001000)
    )  # type: ignore[attr-defined]
    monkeypatch.setattr(  # type: ignore[attr-defined]
        rebrew.matching.qual_sweep, "resolve_compile_overrides", lambda *a, **k: ("msvc-6.0", "/O2")
    )
    monkeypatch.setattr(rebrew.matching.qual_sweep, "score_fn", score)  # type: ignore[attr-defined]
    return src


class TestStatementCandidates:
    @pytest.mark.parametrize(
        "declaration",
        ["    volatile int a;\n", "\n  volatile int a;\n\n", "volatile int\n  a;\n", "\n\t\n"],
    )
    def test_no_candidate_for_qualified_or_empty_unit(self, declaration: str) -> None:
        assert rebrew.matching.qual_sweep.variants(declaration) == []

    def test_multiline_declaration_qualifies_first_nonempty_line(self) -> None:
        declaration = "\n    unsigned\n        int a;\n"
        assert rebrew.matching.qual_sweep.variants(declaration) == [
            ("volatile", "\n    volatile unsigned\n        int a;\n")
        ]

    @pytest.mark.parametrize(
        "statement", ["return 0;", "return value;", "return\tvalue;", "goto done;"]
    )
    def test_control_flow_is_not_a_declaration(self, statement: str) -> None:
        assert not rebrew.matching.qual_sweep._is_decl(statement)

    @pytest.mark.parametrize("declaration", ["return_code result;", "goto_target destination;"])
    def test_typedef_names_with_statement_prefixes_are_declarations(self, declaration: str) -> None:
        assert rebrew.matching.qual_sweep._is_decl(declaration)

    def test_preview_only_lists_local_declarations(self, monkeypatch, tmp_path, capsys) -> None:
        src = _prepare(monkeypatch, tmp_path, None)
        original = SOURCE.replace("return a + b;", "return a;")
        write_source(src, original, encoding="utf-8")

        main(
            source=str(src),
            va=None,
            symbol=None,
            rounds=1,
            jobs=1,
            dry_run=True,
            json_output=True,
            target=None,
        )

        result = json.loads(capsys.readouterr().out)
        assert [candidate["text"] for candidate in result["candidates"]] == [
            "volatile int a;",
            "volatile int b;",
        ]
        assert src.read_text(encoding="utf-8") == original

    def test_rounds_below_one_is_rejected_not_a_silent_no_search(
        self, monkeypatch, tmp_path
    ) -> None:
        # rounds<=0 never sweeps yet would report the baseline as a converged
        # result; like climb's --passes, it is a usage error.
        import typer

        calls: list[int] = []

        def score(*_args: object) -> tuple[float, int]:
            calls.append(1)
            return (0.0, 12)

        src = _prepare(monkeypatch, tmp_path, score)
        for bad in (0, -1):
            with pytest.raises(typer.Exit) as excinfo:
                main(
                    source=str(src),
                    va=None,
                    symbol=None,
                    rounds=bad,
                    jobs=1,
                    dry_run=False,
                    json_output=True,
                    target=None,
                )
            assert excinfo.value.exit_code == 2, bad
        assert calls == [], "a rejected --rounds must not compile/score anything"

    def test_preview_skips_qualified_declarations(self, monkeypatch, tmp_path, capsys) -> None:
        src = _prepare(monkeypatch, tmp_path, None)
        original = SOURCE.replace("int a;", "volatile int a;")
        write_source(src, original, encoding="utf-8")

        main(
            source=str(src),
            va=None,
            symbol=None,
            rounds=1,
            jobs=1,
            dry_run=True,
            json_output=True,
            target=None,
        )

        result = json.loads(capsys.readouterr().out)
        assert [candidate["text"] for candidate in result["candidates"]] == ["volatile int b;"]
        assert src.read_text(encoding="utf-8") == original


class TestTargetBytesCache:
    def test_rebuilt_binary_with_restored_mtime_misses(self, tmp_path: Path) -> None:
        """Same-size rewrite with restored mtime must not serve stale bytes.

        The cache key is the full stat identity (mtime, ctime, size, ino);
        ``touch -d``/preserved-timestamp rebuilds keep ``(mtime, size)``
        but change ctime, so the old two-field key wrongly hit.
        """
        import os

        binary = tmp_path / "target.bin"
        binary.write_bytes(b"OBJECT-AAAA")
        extracted: list[bytes] = []

        def fake_extract(path: object, va: int, size: int) -> bytes:
            data = Path(str(path)).read_bytes()
            extracted.append(data)
            return data[va : va + size]

        cfg = SimpleNamespace(target_binary=binary)
        original_stat = binary.stat()
        qual = rebrew.matching.qual_sweep
        qual._target_bytes_cache.clear()
        try:
            import rebrew.formats.binary_loader as binary_loader

            orig = binary_loader.extract_raw_bytes
            binary_loader.extract_raw_bytes = fake_extract  # type: ignore[misc]
            try:
                first = qual._target_bytes_for(cfg, 7, 4)
                assert first == b"AAAA"
                # Same-size rewrite, mtime restored: ctime differs.
                wait_for_tick(binary)
                binary.write_bytes(b"OBJECT-BBBB")
                os.utime(binary, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))
                second = qual._target_bytes_for(cfg, 7, 4)
                assert second == b"BBBB", "restored-mtime rebuild served stale reference bytes"
                assert len(extracted) == 2
            finally:
                binary_loader.extract_raw_bytes = orig  # type: ignore[misc]
        finally:
            qual._target_bytes_cache.clear()


class TestWinnerIsIndependentOfThreadOrder:
    def test_tied_candidates_pick_the_first_in_declaration_order(
        self, monkeypatch, tmp_path
    ) -> None:
        """Two declarations, identical scores: the earlier one wins.

        The winner is picked with a strict ``>``, so a tie is settled by the
        order candidates are collected in. Draining the pool with
        ``as_completed`` made that order the compile finish order, so the
        declaration the sweep kept, and the source it wrote, changed from run
        to run with identical inputs. The first candidate is the one held
        back here: it cannot finish scoring until the second candidate has,
        so under completion order the second candidate arrives first and takes
        the win, which is what this asserts does not happen. The ordering is
        enforced with an event, not a sleep, so it holds on a loaded machine.
        """
        slow_decl = "volatile int a;"
        second_scored = threading.Event()

        def score(cfg: object, path: Path, *args: object) -> tuple[float, int]:
            text = path.read_text(encoding="utf-8")
            if "volatile" in text:
                if slow_decl in text:
                    assert second_scored.wait(timeout=10), (
                        f"{slow_decl!r} was scored without the second candidate "
                        "finishing: the candidates were not swept in parallel"
                    )
                else:
                    second_scored.set()
                return (50.0, 12)
            return (0.0, 12)

        src = _prepare(monkeypatch, tmp_path, score)

        main(
            source=str(src),
            va=None,
            symbol=None,
            rounds=1,
            jobs=2,
            dry_run=False,
            json_output=False,
            target=None,
        )

        text = src.read_text(encoding="utf-8")
        assert "volatile int a;" in text
        assert "volatile int b;" not in text

    def test_parallel_sweep_picks_same_winner_as_serial(self, monkeypatch, tmp_path) -> None:
        """jobs=2 must select the same qualifier as jobs=1, move for move.

        The winner scan uses a strict ``>`` over results collected in
        submission order, so a tie goes to the earlier declaration. This
        compares the full selection (written source bytes and the JSON
        moves/baseline/best payload) between the one-worker and the
        pooled run over two rounds: round 1 ties a and b at the top
        score, so b-instead-of-a (or completion order) changes the
        winner and the moves; round 2 then qualifies the remaining
        declaration. The pooled run must really score off the main
        thread, and the first candidate is held back until the second
        has scored so completion order runs off submission order.
        """
        main_thread = threading.get_ident()
        worker_threads: set[int] = set()
        lock = threading.Lock()
        second_scored = threading.Event()
        hold_back = threading.Event()  # set only for the pooled run

        def score(cfg: object, path: Path, *args: object) -> tuple[float, int]:
            with lock:
                worker_threads.add(threading.get_ident())
            text = path.read_text(encoding="utf-8")
            if "volatile" not in text:
                return (10.0, 12)
            if "volatile int a;" in text and "volatile int b;" in text:
                return (90.0, 12)
            if "volatile int a;" in text:
                if hold_back.is_set():
                    assert second_scored.wait(timeout=10), (
                        "the first candidate was scored without the second "
                        "finishing: the candidates were not swept in parallel"
                    )
                return (80.0, 12)
            second_scored.set()
            return (80.0, 12)

        outcomes: list[tuple[str, Any]] = []
        for jobs in (1, 2):
            worker_threads.clear()
            second_scored.clear()
            if jobs == 2:
                hold_back.set()
            src = _prepare(monkeypatch, tmp_path, score)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                main(
                    source=str(src),
                    va=None,
                    symbol=None,
                    rounds=2,
                    jobs=jobs,
                    dry_run=False,
                    json_output=True,
                    target=None,
                )
            payload = json.loads(buf.getvalue())
            outcomes.append((src.read_text(encoding="utf-8"), payload))
            if jobs == 2:
                assert worker_threads - {main_thread}, (
                    "pooled sweep never scored off the main thread"
                )
        (serial_text, serial_payload), (parallel_text, parallel_payload) = outcomes
        assert parallel_text == serial_text
        assert parallel_payload["moves"] == serial_payload["moves"]
        assert parallel_payload["baseline_matched"] == serial_payload["baseline_matched"]
        assert parallel_payload["best_matched"] == serial_payload["best_matched"]
        # Round 1 ties a/b at 80; a wins on declaration order. Round 2
        # qualifies b on top of a and reaches 90. Golden pin: a shared fault
        # (collecting in completion order) picks the same wrong winner in both
        # runs, so the first move must be the earlier declaration (index 1;
        # unit 0 is the signature).
        assert serial_payload["moves"] == [
            {"round": 0, "index": 1, "qualifier": "volatile", "matched": 80.0},
            {"round": 1, "index": 2, "qualifier": "volatile", "matched": 90.0},
        ]
        assert serial_payload["best_matched"] == 90.0
        assert "volatile int a;" in serial_text and "volatile int b;" in serial_text

    def test_banded_sweep_runs_every_candidate_once_for_odd_counts(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Each candidate scores exactly once under a wider pool than the list.

        Odd declaration counts (1, 3, 5) with ``jobs=4``: a silent serial
        fallback compares the one-worker path with itself, and a dropped or
        doubled submit can still converge with no moves. Record every
        candidate temp name; the banded multiset must equal the one-worker
        multiset and the expected ``{sym}_{k}_volatile.c`` names, and the
        banded run must really use worker threads when more than one
        candidate exists. A planted drop of the first name must fail the
        compare.
        """
        from rebrew.utils import filename_component

        main_thread = threading.get_ident()
        sym = filename_component("_demo@4")
        for n_decls in (1, 3, 5):
            decls = "\n".join(f"\tint v{i};" for i in range(n_decls))
            fixture = SourceFixture(
                "/* ADDRESS: DEMO 0x10001000 */\nint demo(int arg)\n{\n"
                + decls
                + "\n\treturn arg;\n}\n",
                {"DEMO.0x10001000": {"kind": "FUNCTION"}},
            )
            # Decl units sit after the signature unit (index 0), matching the
            # golden pin in ``test_parallel_sweep_picks_same_winner_as_serial``.
            expected = [f"{sym}_{k}_volatile.c" for k in range(1, n_decls + 1)]
            scored: list[str] = []
            worker_threads: set[int] = set()
            lock = threading.Lock()
            src_holder: list[Path] = []

            def score(
                cfg: object,
                path: Path,
                *args: object,
                _lock: threading.Lock = lock,
                _worker_threads: set[int] = worker_threads,
                _src_holder: list[Path] = src_holder,
                _scored: list[str] = scored,
            ) -> tuple[float, int]:
                with _lock:
                    _worker_threads.add(threading.get_ident())
                    if _src_holder and path.resolve() != _src_holder[0].resolve():
                        _scored.append(path.name)
                # Never improve on the baseline: one round, every candidate.
                return (10.0, 12)

            snapshots: dict[int, list[str]] = {}
            for jobs in (1, 4):
                scored.clear()
                worker_threads.clear()
                src = tmp_path / f"demo_{n_decls}_j{jobs}.c"
                write_source(src, fixture, encoding="utf-8")
                src_holder[:] = [src]
                cfg = SimpleNamespace(root=tmp_path)
                sel = SimpleNamespace(symbol="_demo@4", size=12)
                monkeypatch.setattr(
                    rebrew.matching.qual_sweep,
                    "require_config",
                    lambda _cfg=cfg, **k: _cfg,
                )
                monkeypatch.setattr(
                    rebrew.matching.qual_sweep,
                    "select_annotation",
                    lambda *a, _src=src, _sel=sel, **k: (_src, _sel, 0x10001000),
                )
                monkeypatch.setattr(
                    rebrew.matching.qual_sweep,
                    "resolve_compile_overrides",
                    lambda *a, **k: ("msvc-6.0", "/O2"),
                )
                monkeypatch.setattr(rebrew.matching.qual_sweep, "score_fn", score)
                main(
                    source=str(src),
                    va=None,
                    symbol=None,
                    rounds=1,
                    jobs=jobs,
                    dry_run=False,
                    json_output=True,
                    target=None,
                )
                snapshots[jobs] = list(scored)
                if jobs > 1 and n_decls > 1:
                    assert worker_threads - {main_thread}, (
                        "banded sweep never scored off the main thread"
                    )

            assert sorted(snapshots[4]) == sorted(snapshots[1]) == sorted(expected)
            assert len(snapshots[4]) == n_decls
            # Planted fault: dropping the first serial name must fail equality.
            assert snapshots[4] != snapshots[1][1:]

    def test_interrupted_sweep_restores_the_source(self, monkeypatch, tmp_path) -> None:
        """A round writes its winner straight into the project .c. An
        interrupt partway through used to leave a partially swept
        declaration on disk with no record of how it got there."""
        calls = {"n": 0}

        def score(cfg: object, path: Path, *args: object) -> tuple[float, int]:
            calls["n"] += 1
            if calls["n"] == 1:
                return (50.0, 12)
            raise KeyboardInterrupt

        src = _prepare(monkeypatch, tmp_path, score)

        with pytest.raises(KeyboardInterrupt):
            main(
                source=str(src),
                va=None,
                symbol=None,
                rounds=2,
                jobs=1,
                dry_run=False,
                json_output=False,
                target=None,
            )

        assert src.read_text(encoding="utf-8") == SOURCE

    def test_pre_run_copy_survives_an_unrestorable_kill(self, monkeypatch, tmp_path) -> None:
        """A kill that runs no Python (SIGKILL, OOM, power cut) leaves neither
        the restore nor the log line, so the pre-run bytes have to be on disk
        before the first round writes a winner into the .c."""
        backup_dir = tmp_path / ".rebrew" / SOURCE_BACKUP_DIRNAME
        seen: list[list[Path]] = []

        def score(cfg: object, path: Path, *args: object) -> tuple[float, int]:
            seen.append(sorted(backup_dir.glob("*.orig")))
            return (50.0, 12)

        src = _prepare(monkeypatch, tmp_path, score)

        main(
            source=str(src),
            va=None,
            symbol=None,
            rounds=1,
            jobs=1,
            dry_run=False,
            json_output=False,
            target=None,
        )

        # seen[0] is the baseline score, which runs before anything writes.
        assert len(seen) > 1 and all(seen[1:])
        # The run finished, so the copy is gone rather than left to rot.
        assert not list(backup_dir.glob("*.orig"))

    def test_pre_run_copy_is_kept_when_the_sweep_fails(self, monkeypatch, tmp_path) -> None:
        """The restore puts the source back; the copy is what a second failure
        (or a kill right after it) would need."""
        backup_dir = tmp_path / ".rebrew" / SOURCE_BACKUP_DIRNAME
        calls = {"n": 0}

        def score(cfg: object, path: Path, *args: object) -> tuple[float, int]:
            calls["n"] += 1
            if calls["n"] == 1:
                return (50.0, 12)
            raise KeyboardInterrupt

        src = _prepare(monkeypatch, tmp_path, score)

        with pytest.raises(KeyboardInterrupt):
            main(
                source=str(src),
                va=None,
                symbol=None,
                rounds=2,
                jobs=1,
                dry_run=False,
                json_output=False,
                target=None,
            )

        assert [p.read_text(encoding="utf-8") for p in backup_dir.glob("*.orig")] == [SOURCE]


def test_candidates_preserve_original_header_directory(tmp_path, monkeypatch):
    """The baseline and every parallel candidate see the source's headers."""
    source_dir = tmp_path / "src" / "game"
    source_dir.mkdir(parents=True)
    source = source_dir / "demo.c"
    original = '#include "local.h"\n#include "../shared.h"\n' + SOURCE
    write_source(source, original)
    (source_dir / "local.h").write_text("#define LOCAL 1\n")
    (source_dir.parent / "shared.h").write_text("#define SHARED 2\n")
    cfg = SimpleNamespace(root=tmp_path, target_binary="unused")
    ann = SimpleNamespace(symbol="demo", size=12)
    seen = []

    def compare(_cfg, path, *args, **kwargs):
        dirs = [Path(d) for d in kwargs.get("extra_include_dirs") or []]
        assert source_dir in dirs
        assert all(
            any((d / header).is_file() for d in dirs) for header in ("local.h", "../shared.h")
        )
        seen.append(path)
        return SimpleNamespace(obj_bytes=b"\x90" * 12, full_obj_size=12, match_percent=50.0)

    monkeypatch.setattr(rebrew.matching.qual_sweep, "require_config", lambda **kw: cfg)
    monkeypatch.setattr(
        rebrew.matching.qual_sweep, "select_annotation", lambda *a, **kw: (source, ann, 0x1000)
    )
    monkeypatch.setattr(
        rebrew.matching.qual_sweep, "resolve_compile_overrides", lambda *a: ("msvc-6.0", "/O2")
    )
    monkeypatch.setattr(rebrew.matching.qual_sweep, "compile_and_compare", compare)
    monkeypatch.setattr("rebrew.formats.binary_loader.extract_raw_bytes", lambda *a: b"\x90" * 12)
    main(
        source=str(source),
        va=None,
        symbol=None,
        rounds=1,
        jobs=2,
        dry_run=False,
        json_output=False,
        target=None,
    )
    assert source in seen and any(path != source for path in seen)
    assert all(not path.exists() for path in seen if path != source)
    assert source.read_text() == original


@pytest.mark.parametrize("explicit, expected", [(None, 7), (2, 2)])
def test_jobs_use_project_default_unless_overridden(tmp_path, monkeypatch, explicit, expected):
    from rebrew.utils import interruptible_pool

    source = _prepare(monkeypatch, tmp_path, lambda *a: (0.0, 0))
    monkeypatch.setattr(
        rebrew.matching.qual_sweep,
        "require_config",
        lambda **kw: SimpleNamespace(root=tmp_path, default_jobs=7),
    )
    seen = []

    def pool(jobs):
        seen.append(jobs)
        return interruptible_pool(jobs)

    monkeypatch.setattr(rebrew.matching.qual_sweep, "interruptible_pool", pool)
    main(
        source=str(source),
        va=None,
        symbol=None,
        rounds=1,
        jobs=explicit,
        dry_run=False,
        json_output=True,
        target=None,
    )
    assert seen == [expected]

"""Regression tests for the archive and OMF16 parse speedups and their benchmark inputs."""

from __future__ import annotations

import random
import struct
import sys
lazy from pathlib import Path

import pytest

from rebrew.formats.archives import parse_archive
from rebrew.formats.omf16 import Omf16Module, parse_obj_omf16, parse_omf16
from tools import bench_perf10_formats as bench
from tools.bench_hotpaths import runner_fingerprint


@pytest.fixture(autouse=True)
def _pin_fixed_hash_seed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin a fixed hash seed so ``--json``/``--compare`` tests reach their named refusal.

    ``refuse_random_hash_seed`` runs first under a bare pytest whose ambient
    seed is ``random``; that would hide every other check these tests pin.
    ``make test-one`` already exports ``PYTHONHASHSEED=0``.
    """
    monkeypatch.setattr(bench, "HASH_SEED", "0")
    monkeypatch.setattr(bench, "HASH_RANDOMIZATION", False)
    monkeypatch.setattr("tools.bench_hotpaths.HASH_SEED", "0")
    monkeypatch.setattr("tools.bench_hotpaths.HASH_RANDOMIZATION", False)


def test_digest_keys_match_workload_names() -> None:
    # A digest-only or name-only drift lets a dropped scenario pass a
    # plain run (validate_current would only see the measured subset).
    assert set(bench.EXPECTED_DIGEST) == set(bench.WORKLOAD_NAMES)


def test_measure_refuses_too_few_samples(monkeypatch: pytest.MonkeyPatch) -> None:
    # A sub-floor sample count timed runs no verdict can read: it read
    # inconclusive (exit 0) over a doubled median. Refuse before timing.
    monkeypatch.setattr(bench, "_SAMPLES", 2)
    with pytest.raises(RuntimeError, match="too few timed samples"):
        bench._measure(lambda: None, 1)


def test_measure_names_outer_sample_in_unawaited_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The refusal names the timed sample that handed work past the clock,
    # so a gate reader can find the bad sample in the stored list. The
    # inner loop reuses ``_``; passing it mislabels every refusal with the
    # inner index instead of the outer sample.
    import threading
    import time

    detached: list[threading.Thread] = []
    calls = 0

    def handoff() -> int:
        nonlocal calls
        calls += 1
        if calls == 1:
            return 42  # prime run only

        def burn() -> None:
            end = time.process_time() + 0.05
            while time.process_time() < end:
                pass

        worker = threading.Thread(target=burn, daemon=True)
        worker.start()
        detached.append(worker)
        return 42

    # Inner=2: prime is call 1, outer sample 0 inner runs are calls 2-3.
    # Handoff on calls 2+ would name sample 0 either way, so hand off only
    # on the third timed call (outer sample 1, inner 0).
    timed_calls = 0

    def handoff_at_sample_one() -> int:
        nonlocal timed_calls
        timed_calls += 1
        if timed_calls <= 3:
            return 42
        return handoff()

    monkeypatch.setattr(bench, "_SAMPLES", 3)
    try:
        with pytest.raises(RuntimeError, match="timed sample 1"):
            bench._measure(handoff_at_sample_one, 2)
    finally:
        for worker in detached:
            worker.join(timeout=5)


def test_measure_resets_once_before_first_inner_run(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The pre-sample reset is the untimed one before the sample's first
    # run; a second reset inside the window charged harness clearing
    # before any timed work ran, inflating every sample by one reset.
    # Resets between inner runs remain inside the outer window.
    events: list[str] = []

    def reset() -> None:
        events.append("reset")

    def fn() -> int:
        events.append("fn")
        return 42

    monkeypatch.setattr(bench, "_settle_floor_rate", lambda: 0.0)
    monkeypatch.setattr(bench, "_SAMPLES", 3)
    row = bench._measure(fn, 2, reset=reset)
    # Prime runs fn once with no reset; each sample is reset,fn,reset,fn.
    assert events == ["fn"] + ["reset", "fn", "reset", "fn"] * 3
    assert row["runs_per_sample"] == 2


def test_measure_refuses_unawaited_thread_work() -> None:
    # A timed call returning with a detached worker still burning hands
    # the burn past the clock read (see bench_hotpaths.measure).
    import threading
    import time

    detached: list[threading.Thread] = []

    def handoff() -> int:
        def burn() -> None:
            end = time.process_time() + 0.05
            while time.process_time() < end:
                pass

        worker = threading.Thread(target=burn, daemon=True)
        worker.start()
        detached.append(worker)
        return 42

    with pytest.raises(RuntimeError, match="unawaited|still burning"):
        bench._measure(handoff, 1)
    for worker in detached:
        worker.join(timeout=5)


def test_measure_refuses_unawaited_child_work() -> None:
    # A child spawned in the timed call and not waited for by the clock
    # read hands its work past every sample (see bench_hotpaths.measure).
    import subprocess
    import sys

    spawned: list[subprocess.Popen[bytes]] = []

    def handoff() -> int:
        spawned.append(
            subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(0.05)"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        )
        return 42

    with pytest.raises(RuntimeError, match="unwaited"):
        bench._measure(handoff, 1)
    for child in spawned:
        child.wait(timeout=5)


def test_archive_cache_state_does_not_claim_omf_clear() -> None:
    # The archive reader has no decode memo to clear; the shared claim
    # stated the OMF per-run clear for it, describing work the archive
    # workload never did. Each workload states its own state.
    assert "OMF decode memo cleared" not in bench._ARCHIVE_CACHE_STATE
    assert "OMF decode memo cleared" in bench._OMF_CACHE_STATE


def _stub_row(
    workload: str,
    *,
    digest: str,
    cpu_median: float,
    cpu_samples: list[float],
    wall_median: float | None = None,
    wall_samples: list[float] | None = None,
) -> dict[str, object]:
    # Child samples stay present and zero so a refusal asserts its named
    # cause (median / pin / name), not a missing child-clock field that
    # validate_current also refuses.
    samples = list(cpu_samples)
    walls = list(wall_samples) if wall_samples is not None else list(samples)
    return {
        "workload": workload,
        "cpu_median_seconds": cpu_median,
        "cpu_samples_seconds": samples,
        "wall_median_seconds": wall_median if wall_median is not None else cpu_median,
        "wall_samples_seconds": walls,
        "child_cpu_samples_seconds": [0.0] * len(samples),
        "output_sha256": digest,
        "cache_state": "cold: test stub",
        "inputs": {"members": 1},
    }


def test_main_refuses_current_row_with_unrecomputable_median(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake(work: Path) -> dict[str, object]:
        return _stub_row(
            "archive_members",
            digest=bench.EXPECTED_DIGEST["archive_members"],
            cpu_median=0.01,
            cpu_samples=[10.0, 10.0, 10.0],
        )

    def fake_omf16(work: Path) -> dict[str, object]:
        return _stub_row(
            "omf16_relocs",
            digest=bench.EXPECTED_DIGEST["omf16_relocs"],
            cpu_median=10.0,
            cpu_samples=[10.0, 10.0, 10.0],
        )

    monkeypatch.setattr(bench, "_bench_archive", fake)
    monkeypatch.setattr(bench, "_bench_omf16", fake_omf16)
    monkeypatch.setattr(sys, "argv", ["bench", "--json"])
    with pytest.raises(SystemExit) as exc:
        bench.main()
    assert exc.value.code == 2
    assert "samples do not recompute its median" in capsys.readouterr().err


def test_main_refuses_renamed_workload_row(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # A renamed row emitted a short, misnamed plain report (exit 0) and
    # a later ``--compare`` crashed on the missing baseline key.
    def fake(work: Path) -> dict[str, object]:
        return _stub_row(
            "archive_members_typo",
            digest=bench.EXPECTED_DIGEST["archive_members"],
            cpu_median=1.0,
            cpu_samples=[0.9, 1.0, 1.1],
        )

    def fake_omf16(work: Path) -> dict[str, object]:
        return _stub_row(
            "omf16_relocs",
            digest=bench.EXPECTED_DIGEST["omf16_relocs"],
            cpu_median=1.0,
            cpu_samples=[0.9, 1.0, 1.1],
        )

    monkeypatch.setattr(bench, "_bench_archive", fake)
    monkeypatch.setattr(bench, "_bench_omf16", fake_omf16)
    monkeypatch.setattr(sys, "argv", ["bench", "--json"])
    with pytest.raises(SystemExit) as exc:
        bench.main()
    assert exc.value.code == 2
    assert "differ from" in capsys.readouterr().err


def test_main_refuses_duplicate_workload_names(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Two rows with the same name collapse to one result: fewer results
    # than cases, which a gate reading exit 0 would take as a pass.
    def fake(work: Path) -> dict[str, object]:
        return _stub_row(
            "archive_members",
            digest=bench.EXPECTED_DIGEST["archive_members"],
            cpu_median=1.0,
            cpu_samples=[0.9, 1.0, 1.1],
        )

    monkeypatch.setattr(bench, "_bench_archive", fake)
    monkeypatch.setattr(bench, "_bench_omf16", fake)
    monkeypatch.setattr(sys, "argv", ["bench", "--json"])
    with pytest.raises(SystemExit) as exc:
        bench.main()
    assert exc.value.code == 2
    assert "duplicate workload name" in capsys.readouterr().err


def test_main_refuses_unpinned_current_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake(work: Path) -> dict[str, object]:
        return _stub_row(
            "archive_members",
            digest="deadbeef",
            cpu_median=1.0,
            cpu_samples=[0.9, 1.0, 1.1],
        )

    def fake_omf16(work: Path) -> dict[str, object]:
        return _stub_row(
            "omf16_relocs",
            digest=bench.EXPECTED_DIGEST["omf16_relocs"],
            cpu_median=1.0,
            cpu_samples=[0.9, 1.0, 1.1],
        )

    monkeypatch.setattr(bench, "_bench_archive", fake)
    monkeypatch.setattr(bench, "_bench_omf16", fake_omf16)
    monkeypatch.setattr(sys, "argv", ["bench", "--json"])
    with pytest.raises(SystemExit) as exc:
        bench.main()
    assert exc.value.code == 2
    assert "pinned output_sha256" in capsys.readouterr().err


def test_main_compare_exits_nonzero_on_planted_slowdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Planted slowdown: baseline tight at 1s, current rows tight at 2s.
    # ``--compare`` must exit 1, or a doubled median passes unseen.
    import platform as _platform

    tight_old = [0.9, 1.0, 1.1]
    tight_new = [1.9, 2.0, 2.1]

    def fake(work: Path) -> dict[str, object]:
        return {
            "workload": "archive_members",
            "cpu_median_seconds": 2.0,
            "cpu_samples_seconds": tight_new,
            "wall_median_seconds": 2.0,
            "wall_samples_seconds": tight_new,
            "child_cpu_samples_seconds": [0.0] * len(tight_new),
            "output_sha256": bench.EXPECTED_DIGEST["archive_members"],
            "cache_state": "cold: test stub",
            "inputs": {"members": 1},
        }

    def fake_omf16(work: Path) -> dict[str, object]:
        row = fake(work)
        row["workload"] = "omf16_relocs"
        row["output_sha256"] = bench.EXPECTED_DIGEST["omf16_relocs"]
        return row

    monkeypatch.setattr(bench, "_bench_archive", fake)
    monkeypatch.setattr(bench, "_bench_omf16", fake_omf16)
    own = Path(bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)

    def _row(name: str) -> dict[str, object]:
        return {
            "cpu_median_seconds": 1.0,
            "cpu_samples_seconds": tight_old,
            "wall_median_seconds": 1.0,
            "wall_samples_seconds": tight_old,
            "child_cpu_samples_seconds": [0.0] * len(tight_old),
            "output_sha256": bench.EXPECTED_DIGEST[name],
            "cache_state": "cold: test stub",
            "inputs": {"members": 1},
        }

    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            "archive_members": _row("archive_members"),
            "omf16_relocs": _row("omf16_relocs"),
        },
    }
    report = tmp_path / "baseline.json"
    import json as _json

    report.write_text(_json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bench", "--compare", str(report)])
    assert bench.main() == 1


def test_main_compare_same_build_both_sides_exits_zero(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # A/A noise floor: the same build on both sides (identical tight
    # samples) must exit 0 (inconclusive, never a regression), or a
    # rerun-until-green loop chases machine noise. Mirrors the hotpaths
    # A/A test; the planted-slowdown tests never cross-checked this side.
    import platform as _platform

    tight = [0.9, 1.0, 1.1]

    def fake(work: Path) -> dict[str, object]:
        return {
            "workload": "archive_members",
            "cpu_median_seconds": 1.0,
            "cpu_samples_seconds": tight,
            "wall_median_seconds": 1.0,
            "wall_samples_seconds": tight,
            "child_cpu_samples_seconds": [0.0] * len(tight),
            "output_sha256": bench.EXPECTED_DIGEST["archive_members"],
            "cache_state": "cold: test stub",
            "inputs": {"members": 1},
        }

    def fake_omf16(work: Path) -> dict[str, object]:
        row = fake(work)
        row["workload"] = "omf16_relocs"
        row["output_sha256"] = bench.EXPECTED_DIGEST["omf16_relocs"]
        return row

    monkeypatch.setattr(bench, "_bench_archive", fake)
    monkeypatch.setattr(bench, "_bench_omf16", fake_omf16)
    own = Path(bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)

    def _row(name: str) -> dict[str, object]:
        return {
            "cpu_median_seconds": 1.0,
            "cpu_samples_seconds": tight,
            "wall_median_seconds": 1.0,
            "wall_samples_seconds": tight,
            "child_cpu_samples_seconds": [0.0] * len(tight),
            "output_sha256": bench.EXPECTED_DIGEST[name],
            "cache_state": "cold: test stub",
            "inputs": {"members": 1},
        }

    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            "archive_members": _row("archive_members"),
            "omf16_relocs": _row("omf16_relocs"),
        },
    }
    report = tmp_path / "baseline.json"
    import json as _json

    report.write_text(_json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bench", "--compare", str(report)])
    assert bench.main() == 0


def test_main_compare_exits_nonzero_on_wall_only_slowdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Planted sleep/lock shape: CPU tight flat at 1s, wall tight doubled
    # at 2s. The CPU-doubled test above exits 1 on CPU alone, so a runner
    # wiring its wall verdict keys to the CPU values passes it while a
    # wall-only regression reads inconclusive (exit 0). Pin the veto here.
    import platform as _platform

    tight_old = [0.9, 1.0, 1.1]
    tight_wall = [1.9, 2.0, 2.1]

    def fake(work: Path) -> dict[str, object]:
        return {
            "workload": "archive_members",
            "cpu_median_seconds": 1.0,
            "cpu_samples_seconds": tight_old,
            "wall_median_seconds": 2.0,
            "wall_samples_seconds": tight_wall,
            "child_cpu_samples_seconds": [0.0] * len(tight_wall),
            "output_sha256": bench.EXPECTED_DIGEST["archive_members"],
            "cache_state": "cold: test stub",
            "inputs": {"members": 1},
        }

    def fake_omf16(work: Path) -> dict[str, object]:
        row = fake(work)
        row["workload"] = "omf16_relocs"
        row["output_sha256"] = bench.EXPECTED_DIGEST["omf16_relocs"]
        return row

    monkeypatch.setattr(bench, "_bench_archive", fake)
    monkeypatch.setattr(bench, "_bench_omf16", fake_omf16)
    own = Path(bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)

    def _row(name: str) -> dict[str, object]:
        return {
            "cpu_median_seconds": 1.0,
            "cpu_samples_seconds": tight_old,
            "wall_median_seconds": 1.0,
            "wall_samples_seconds": tight_old,
            "child_cpu_samples_seconds": [0.0] * len(tight_old),
            "output_sha256": bench.EXPECTED_DIGEST[name],
            "cache_state": "cold: test stub",
            "inputs": {"members": 1},
        }

    baseline = {
        "benchmark_sha256": benchmark_sha256,
        "build_mode": bench.BUILD_MODE,
        "native_threads": 1,
        "hash_randomization": bench.HASH_RANDOMIZATION,
        "hash_seed": bench.HASH_SEED,
        "revision": "a" * 40,
        "diff_sha256": "b" * 64,
        "child_cpu_counted": bench._child_cpu_counted(),
        "clock": bench.CLOCK,
        "platform": _platform.platform(),
        "python": sys.version,
        "workloads": {
            "archive_members": _row("archive_members"),
            "omf16_relocs": _row("omf16_relocs"),
        },
    }
    report = tmp_path / "baseline.json"
    import json as _json

    report.write_text(_json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bench", "--compare", str(report)])
    assert bench.main() == 1


def _record(rtype: int, body: bytes) -> bytes:
    raw = bytes([rtype]) + struct.pack("<H", len(body) + 1) + body
    return raw + bytes([-sum(raw) & 0xFF])


def _ledata(offset: int, chunk: bytes) -> bytes:
    return _record(0xA0, b"\x01" + struct.pack("<H", offset) + chunk)


def _count_parses(monkeypatch: pytest.MonkeyPatch) -> list[bytes]:
    from rebrew.formats import omf16 as omf16_module

    calls: list[bytes] = []
    real = omf16_module.parse_omf16

    def counting(raw: bytes) -> Omf16Module:
        calls.append(raw)
        return real(raw)

    monkeypatch.setattr(omf16_module, "parse_omf16", counting)
    return calls


class TestBenchInputs:
    def test_archive_fixture_round_trips(self, tmp_path: Path) -> None:
        data, expected = bench._build_archive(random.Random(bench._SEED))
        lib = tmp_path / "bench.lib"
        lib.write_bytes(data)
        got = list(parse_archive(str(lib)))
        assert got == expected
        assert len(got) == bench._AR_MEMBERS
        assert any(len(body) % 2 for _, body in got)
        assert any(name.startswith("long_") for name, _ in got)

    def test_omf16_fixtures_report_exact_relocs(self, tmp_path: Path) -> None:
        rng = random.Random(bench._SEED)
        funcs = [bench._function(rng) for _ in range(40)]
        for build, tag in ((bench._build_unoptimized, "u"), (bench._build_optimized, "o")):
            data, expected = build(funcs)
            obj = tmp_path / f"{tag}.obj"
            obj.write_bytes(data)
            assert len(expected) == len(funcs)
            for name, want in expected.items():
                assert want[1]
                assert parse_obj_omf16(obj, name) == want

    def test_omf16_absent_symbol_is_none(self, tmp_path: Path) -> None:
        data, _ = bench._build_unoptimized([bench._function(random.Random(1))])
        obj = tmp_path / "u.obj"
        obj.write_bytes(data)
        assert parse_obj_omf16(obj, "_absent") == (None, {})


class TestArchiveHeaders:
    def _archive(self, *members: tuple[bytes, bytes], size_override: bytes | None = None) -> bytes:
        out = bytearray(b"!<arch>\n")
        for name, body in members:
            if len(out) % 2:
                out.append(0x0A)
            size = size_override or str(len(body)).encode()
            out += bench._ar_header(name, 0)[:48] + size.ljust(10) + b"`\n" + body
        return bytes(out)

    def test_odd_bodies_are_padded_and_names_trimmed(self, tmp_path: Path) -> None:
        lib = tmp_path / "a.lib"
        lib.write_bytes(self._archive((b"a.o/", b"abc"), (b"b.o/", b"defg")))
        assert list(parse_archive(str(lib))) == [("a.o", b"abc"), ("b.o", b"defg")]

    def test_non_numeric_size_is_refused(self, tmp_path: Path) -> None:
        lib = tmp_path / "a.lib"
        lib.write_bytes(
            self._archive((b"a.o/", b"abcd"))
            + self._archive((b"b.o/", b"x"), size_override=b"zz")[8:]
        )
        with pytest.raises(ValueError, match="invalid archive member size"):
            list(parse_archive(str(lib)))

    def test_truncated_trailing_header_is_refused(self, tmp_path: Path) -> None:
        lib = tmp_path / "a.lib"
        lib.write_bytes(self._archive((b"a.o/", b"abcd")) + b"b.o/" + b" " * 20)
        with pytest.raises(ValueError, match="truncated archive member header"):
            list(parse_archive(str(lib)))


class TestOmf16Code:
    def test_ledata_gap_is_zero_filled_and_overlap_overwrites(self) -> None:
        data = (
            _ledata(0, b"\x01\x02\x03\x04") + _ledata(6, b"\x09\x09") + _ledata(2, b"\xaa\xbb\xcc")
        )
        mod = parse_omf16(data)
        assert isinstance(mod, Omf16Module)
        assert mod.code == b"\x01\x02\xaa\xbb\xcc\x00\x09\x09"

    def test_ledata_checksum_byte_is_dropped_for_tcc_records(self) -> None:
        # TCC/wcc16 records sum to 0 mod 256 including the trailing checksum byte.
        body = b"\x01" + struct.pack("<H", 0) + b"\x10\x20\x30"
        header = bytes([0xA0]) + struct.pack("<H", len(body) + 1)
        checksum = -(sum(header) + sum(body)) & 0xFF
        mod = parse_omf16(header + body + bytes([checksum]))
        assert mod.code == b"\x10\x20\x30"

    def test_c2_records_follow_ledata_and_publics_keep_printable_names(self) -> None:
        pub = (
            bytes([3])
            + b"_ab"
            + struct.pack("<H", 1)
            + bytes([2])
            + b"\x01\x02"
            + struct.pack("<H", 0)
        )
        data = _ledata(0, b"\x90\x91") + _record(0x90, pub)
        mod = parse_omf16(data)
        assert mod.publics == {"_ab": 1}
        c2 = _record(0xC2, b"\x00" * 9 + b"\xc3\xc3")
        assert parse_omf16(data + c2).code == b"\x90\x91\xc3\xc3"

    def test_name_lists_skip_non_printable_names(self) -> None:
        names = bytes([2]) + b"ok" + bytes([2]) + b"\x01\x02" + bytes([3]) + b"a b"
        mod = parse_omf16(_record(0x96, names) + _record(0xC2, b"\x00" * 9 + b"\xc3\xc3"))
        assert mod.names == ["ok", "a b"]


class TestOmf16Threads:
    def test_concurrent_lookups_match_serial(self, tmp_path: Path) -> None:
        from concurrent.futures import ThreadPoolExecutor

        rng = random.Random(bench._SEED)
        funcs = [bench._function(rng) for _ in range(60)]
        data, expected = bench._build_optimized(funcs)
        obj = tmp_path / "o.obj"
        obj.write_bytes(data)
        names = list(expected) * 8
        with ThreadPoolExecutor(max_workers=8) as pool:
            got = list(pool.map(lambda n: parse_obj_omf16(obj, n), names))
        assert got == [expected[n] for n in names]


class TestOmf16ObjectMemo:
    def test_repeated_lookups_decode_the_object_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        rng = random.Random(bench._SEED)
        funcs = [bench._function(rng) for _ in range(40)]
        data, expected = bench._build_optimized(funcs)
        obj = tmp_path / "o.obj"
        obj.write_bytes(data)
        calls = _count_parses(monkeypatch)
        for name, want in expected.items():
            assert parse_obj_omf16(obj, name) == want
        assert len(calls) == 1

    def test_rewritten_object_never_serves_stale_code(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        rng = random.Random(bench._SEED)
        first, first_expected = bench._build_optimized([bench._function(rng)])
        second, second_expected = bench._build_optimized([bench._function(rng)])
        obj = tmp_path / "o.obj"
        name = next(iter(first_expected))
        obj.write_bytes(first)
        assert parse_obj_omf16(obj, name) == first_expected[name]
        obj.write_bytes(second)
        # Same memo key, different bytes: the module must be decoded again.
        calls = _count_parses(monkeypatch)
        assert parse_obj_omf16(obj, name) == second_expected[name]
        assert len(calls) == 1

    def test_caller_bytes_skip_the_read(self, tmp_path: Path) -> None:
        rng = random.Random(bench._SEED)
        data, expected = bench._build_optimized([bench._function(rng)])
        missing = tmp_path / "absent.obj"
        name = next(iter(expected))
        assert parse_obj_omf16(missing, name, data=data) == expected[name]

    def test_each_lookup_gets_its_own_reloc_table(self, tmp_path: Path) -> None:
        rng = random.Random(bench._SEED)
        data, expected = bench._build_optimized([bench._function(rng)])
        obj = tmp_path / "o.obj"
        obj.write_bytes(data)
        name = next(iter(expected))
        _code, relocs = parse_obj_omf16(obj, name)
        relocs.clear()
        assert parse_obj_omf16(obj, name)[1] == expected[name][1]

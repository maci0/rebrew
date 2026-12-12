"""Cold metadata reads keep isolation, and the perf10 metadata benchmarks measure real work."""

import json
import sys
from types import SimpleNamespace
from typing import Any, override
lazy from pathlib import Path

import pytest

from rebrew.metadata import bindings
from rebrew.metadata.bindings import iter_source_bindings
from rebrew.metadata.document import parse_metadata_doc
from rebrew.metadata.functions import clear_metadata_cache, load_metadata, save_metadata
from tools import bench_perf10_metadata as bench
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


def test_digest_keys_match_benches() -> None:
    # A digest-only or bench-only drift lets a dropped scenario pass a
    # plain run (validate_current would only see the measured subset).
    assert set(bench.EXPECTED_DIGEST) == set(bench._BENCHES)


def test_measure_refuses_too_few_samples(monkeypatch: pytest.MonkeyPatch) -> None:
    # A sub-floor sample count timed runs no verdict can read: it read
    # inconclusive (exit 0) over a doubled median. Refuse before timing.
    monkeypatch.setattr(bench, "SAMPLES", 2)
    with pytest.raises(RuntimeError, match="too few timed samples"):
        bench.measure(lambda: None, before=lambda: None)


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
        bench.measure(handoff, before=lambda: None)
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
        bench.measure(handoff, before=lambda: None)
    for child in spawned:
        child.wait(timeout=5)


def test_main_refuses_current_row_with_unrecomputable_median(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake(digest: str) -> Any:
        def _fake() -> dict[str, Any]:
            # Child samples stay present and zero so this asserts the
            # median recompute refusal, not a missing child-clock field.
            return {
                "cpu_seconds_median": 0.01,
                "cpu_samples": [10.0, 10.0, 10.0],
                "wall_seconds_median": 0.01,
                "wall_samples": [10.0, 10.0, 10.0],
                "child_cpu_samples": [0.0, 0.0, 0.0],
                "output_sha256": digest,
            }

        return _fake

    monkeypatch.setattr(
        bench,
        "_BENCHES",
        {
            "metadata_cold_load_validate": fake(
                bench.EXPECTED_DIGEST["metadata_cold_load_validate"]
            ),
            "binding_resolution_inventory": fake(
                bench.EXPECTED_DIGEST["binding_resolution_inventory"]
            ),
        },
    )
    monkeypatch.setattr(sys, "argv", ["bench", "--json"])
    with pytest.raises(SystemExit) as exc:
        bench.main()
    assert exc.value.code == 2
    assert "samples do not recompute its median" in capsys.readouterr().err


def test_main_refuses_unpinned_current_output(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fake(digest: str) -> Any:
        def _fake() -> dict[str, Any]:
            return {
                "cpu_seconds_median": 1.0,
                "cpu_samples": [0.9, 1.0, 1.1],
                "wall_seconds_median": 1.0,
                "wall_samples": [0.9, 1.0, 1.1],
                "child_cpu_samples": [0.0, 0.0, 0.0],
                "output_sha256": digest,
            }

        return _fake

    monkeypatch.setattr(
        bench,
        "_BENCHES",
        {
            "metadata_cold_load_validate": fake("deadbeef"),
            "binding_resolution_inventory": fake(
                bench.EXPECTED_DIGEST["binding_resolution_inventory"]
            ),
        },
    )
    monkeypatch.setattr(sys, "argv", ["bench", "--json"])
    with pytest.raises(SystemExit) as exc:
        bench.main()
    assert exc.value.code == 2
    assert "pinned output_sha256" in capsys.readouterr().err


def test_main_refuses_short_report_against_full_pins(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Measuring a subset while EXPECTED_DIGEST still names every case
    # emits a short report a gate reading exit 0 would take as a pass.
    # Keep the full pin map; only shrink _BENCHES.
    def fake() -> dict[str, Any]:
        return {
            "cpu_seconds_median": 1.0,
            "cpu_samples": [0.9, 1.0, 1.1],
            "wall_seconds_median": 1.0,
            "wall_samples": [0.9, 1.0, 1.1],
            "child_cpu_samples": [0.0, 0.0, 0.0],
            "output_sha256": bench.EXPECTED_DIGEST["metadata_cold_load_validate"],
        }

    assert len(bench.EXPECTED_DIGEST) > 1
    monkeypatch.setattr(bench, "_BENCHES", {"metadata_cold_load_validate": fake})
    monkeypatch.setattr(sys, "argv", ["bench", "--json"])
    with pytest.raises(SystemExit) as exc:
        bench.main()
    assert exc.value.code == 2
    assert "fewer results than cases" in capsys.readouterr().err


def test_main_compare_exits_nonzero_on_planted_slowdown(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Planted slowdown: baseline tight at 1s, current row tight at 2s.
    # ``--compare`` must exit 1, or a doubled median passes unseen.
    import platform as _platform

    tight_old = [0.9, 1.0, 1.1]
    tight_new = [1.9, 2.0, 2.1]

    def fake(digest: str) -> Any:
        def _fake() -> dict[str, Any]:
            return {
                "cpu_seconds_median": 2.0,
                "cpu_samples": tight_new,
                "wall_seconds_median": 2.0,
                "wall_samples": tight_new,
                "child_cpu_samples": [0.0] * len(tight_new),
                "output_sha256": digest,
            }

        return _fake

    monkeypatch.setattr(
        bench,
        "_BENCHES",
        {
            "metadata_cold_load_validate": fake(
                bench.EXPECTED_DIGEST["metadata_cold_load_validate"]
            ),
            "binding_resolution_inventory": fake(
                bench.EXPECTED_DIGEST["binding_resolution_inventory"]
            ),
        },
    )
    own = Path(bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)

    def _row(digest: str) -> dict[str, Any]:
        return {
            "cpu_seconds_median": 1.0,
            "cpu_samples": tight_old,
            "wall_seconds_median": 1.0,
            "wall_samples": tight_old,
            "child_cpu_samples": [0.0] * len(tight_old),
            "output_sha256": digest,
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
            "metadata_cold_load_validate": _row(
                bench.EXPECTED_DIGEST["metadata_cold_load_validate"]
            ),
            "binding_resolution_inventory": _row(
                bench.EXPECTED_DIGEST["binding_resolution_inventory"]
            ),
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(json.dumps(baseline), encoding="utf-8")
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

    def fake(digest: str) -> Any:
        def _fake() -> dict[str, Any]:
            return {
                "cpu_seconds_median": 1.0,
                "cpu_samples": tight,
                "wall_seconds_median": 1.0,
                "wall_samples": tight,
                "child_cpu_samples": [0.0] * len(tight),
                "output_sha256": digest,
            }

        return _fake

    monkeypatch.setattr(
        bench,
        "_BENCHES",
        {
            "metadata_cold_load_validate": fake(
                bench.EXPECTED_DIGEST["metadata_cold_load_validate"]
            ),
            "binding_resolution_inventory": fake(
                bench.EXPECTED_DIGEST["binding_resolution_inventory"]
            ),
        },
    )
    own = Path(bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)

    def _row(digest: str) -> dict[str, Any]:
        return {
            "cpu_seconds_median": 1.0,
            "cpu_samples": tight,
            "wall_seconds_median": 1.0,
            "wall_samples": tight,
            "child_cpu_samples": [0.0] * len(tight),
            "output_sha256": digest,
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
            "metadata_cold_load_validate": _row(
                bench.EXPECTED_DIGEST["metadata_cold_load_validate"]
            ),
            "binding_resolution_inventory": _row(
                bench.EXPECTED_DIGEST["binding_resolution_inventory"]
            ),
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(json.dumps(baseline), encoding="utf-8")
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

    def fake(digest: str) -> Any:
        def _fake() -> dict[str, Any]:
            return {
                "cpu_seconds_median": 1.0,
                "cpu_samples": tight_old,
                "wall_seconds_median": 2.0,
                "wall_samples": tight_wall,
                "child_cpu_samples": [0.0] * len(tight_wall),
                "output_sha256": digest,
            }

        return _fake

    monkeypatch.setattr(
        bench,
        "_BENCHES",
        {
            "metadata_cold_load_validate": fake(
                bench.EXPECTED_DIGEST["metadata_cold_load_validate"]
            ),
            "binding_resolution_inventory": fake(
                bench.EXPECTED_DIGEST["binding_resolution_inventory"]
            ),
        },
    )
    own = Path(bench.__file__ or "")
    benchmark_sha256 = runner_fingerprint(own)

    def _row(digest: str) -> dict[str, Any]:
        return {
            "cpu_seconds_median": 1.0,
            "cpu_samples": tight_old,
            "wall_seconds_median": 1.0,
            "wall_samples": tight_old,
            "child_cpu_samples": [0.0] * len(tight_old),
            "output_sha256": digest,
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
            "metadata_cold_load_validate": _row(
                bench.EXPECTED_DIGEST["metadata_cold_load_validate"]
            ),
            "binding_resolution_inventory": _row(
                bench.EXPECTED_DIGEST["binding_resolution_inventory"]
            ),
        },
    }
    report = tmp_path / "baseline.json"
    report.write_text(json.dumps(baseline), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["bench", "--compare", str(report)])
    assert bench.main() == 1


def _project(root: Path, backend: str) -> None:
    route = (
        'read_backends = ["sqlite", "toml"]\nwrite_backends = ["sqlite", "toml"]\n'
        if backend == "routed"
        else f'backend = "{backend}"\n'
    )
    (root / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game"\nshared_dir = ""\n'
        '[targets.game]\nbinary = "game.exe"\nreversed_dir = "src"\nmodule = "GAME"\n'
        f"[metadata]\n{route}",
        encoding="utf-8",
    )


def _rows() -> dict[tuple[str, int], dict[str, Any]]:
    return {
        ("GAME", 0x1000 + 0x10 * i): {
            "file": "a.c",
            "name": f"f{i}",
            "size": 8,
            "origins": {"size": "binsync"},
            "globals": ["g"],
        }
        for i in range(4)
    }


def _cold(root: Path) -> dict[tuple[str, int], dict[str, Any]]:
    clear_metadata_cache()
    return load_metadata(root, deepcopy=False)


def _fully_cold(root: Path) -> dict[tuple[str, int], dict[str, Any]]:
    """Drop every memo a fresh process would miss, including parsed TOML."""
    from rebrew.metadata.files import clear_parsed_members

    clear_metadata_cache()
    clear_parsed_members()
    return load_metadata(root, deepcopy=False)


class TestColdLoadIsolation:
    """A cold read hands rows to the cache uncopied; no store may keep a reference to them."""

    @pytest.mark.parametrize("backend", ["toml", "sqlite", "routed"])
    def test_mutating_loaded_rows_never_reaches_the_next_cold_read(
        self, tmp_path: Path, backend: str
    ) -> None:
        _project(tmp_path, backend)
        save_metadata(tmp_path, _rows())
        first = _cold(tmp_path)
        key = ("GAME", 0x1000)
        first[key]["origins"]["size"] = "tampered"
        first[key]["globals"].append("tampered")
        first[key]["size"] = 99
        (tmp_path / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.json").unlink()
        second = _cold(tmp_path)
        assert second[key]["origins"] == {"size": "binsync"}
        assert second[key]["globals"] == ["g"]
        assert second[key]["size"] == 8
        assert second[key] is not first[key]

    def test_dropin_rows_are_isolated_from_the_main_file_read(self, tmp_path: Path) -> None:
        _project(tmp_path, "toml")
        rows = _rows()
        main = {k: v for k, v in rows.items() if k[1] < 0x1020}
        save_metadata(tmp_path, main)
        extra = tmp_path / "rebrew-functions.d"
        extra.mkdir()
        (extra / "part.toml").write_text(
            "format = 3\n"
            '["GAME.0x00001020"]\nfile = "a.c"\nname = "f2"\nsize = 8\nglobals = ["g"]\n'
            '["GAME.0x00001020".origins]\nsize = "binsync"\n'
            '["GAME.0x00001030"]\nfile = "a.c"\nname = "f3"\nsize = 8\nglobals = ["g"]\n'
            '["GAME.0x00001030".origins]\nsize = "binsync"\n',
            encoding="utf-8",
        )
        first = _cold(tmp_path)
        assert len(first) == 4
        for entry in first.values():
            entry["origins"]["size"] = "tampered"
            entry["globals"].clear()
        again = _cold(tmp_path)
        assert all(e["origins"] == {"size": "binsync"} for e in again.values())
        assert all(e["globals"] == ["g"] for e in again.values())

    def test_backend_retaining_its_documents_is_not_reached_by_caller_mutation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.storage as storage
        from rebrew.metadata.files import TomlStore

        retained: list[Any] = []

        class RetainingStore(TomlStore):
            name = "retaining"

            @override
            def read(self, description: str, **kwargs: Any) -> dict[str, Any]:
                validate = kwargs.get("validate")

                def keep(doc: Any) -> Any:
                    retained.append(doc)
                    return validate(doc) if validate else None

                kwargs["validate"] = keep
                doc = super().read(description, **kwargs)
                retained.append(doc)
                return doc

        monkeypatch.setattr(storage, "_BACKENDS", None)
        monkeypatch.setattr(
            storage,
            "iter_optional_provider_dicts",
            lambda *args, **kwargs: iter(
                [(SimpleNamespace(origin="test"), {"retaining": RetainingStore})]
            ),
        )
        storage.refresh_metadata_backends()
        _project(tmp_path, "retaining")
        save_metadata(tmp_path, _rows())
        retained.clear()
        rows = _cold(tmp_path)
        assert retained
        before = json.dumps(retained[-1], sort_keys=True, default=str)
        for entry in rows.values():
            entry["origins"]["size"] = "tampered"
            entry["globals"].append("tampered")
        assert json.dumps(retained[-1], sort_keys=True, default=str) == before
        assert "tampered" not in before

    @pytest.mark.parametrize("backend", ["toml", "sqlite", "routed"])
    def test_deepcopy_load_stays_isolated_from_the_cache(
        self, tmp_path: Path, backend: str
    ) -> None:
        _project(tmp_path, backend)
        save_metadata(tmp_path, _rows())
        clear_metadata_cache()
        owned = load_metadata(tmp_path)
        owned[("GAME", 0x1000)]["origins"]["size"] = "tampered"
        assert load_metadata(tmp_path)[("GAME", 0x1000)]["origins"] == {"size": "binsync"}


class TestUnknownFieldFastPath:
    KNOWN = frozenset({"SIZE", "CFLAGS"})

    @pytest.mark.parametrize("field", ["Size", "SIZE", "sizes", "cflagss", ""])
    def test_only_the_lowercase_spelling_of_a_known_field_is_accepted(self, field: str) -> None:
        with pytest.raises(ValueError, match="unknown metadata fields"):
            parse_metadata_doc(
                {"format": 2, "S.0x1000": {"size": 1, field: 2}}, known_fields=self.KNOWN
            )

    def test_spelling_the_original_check_accepts_still_passes(self) -> None:
        # "ſize".upper() is "SIZE" and it is already lowercase: accepted before the fast path.
        doc = {"format": 2, "S.0x1000": {"ſize": 1}}
        assert parse_metadata_doc(doc, known_fields=self.KNOWN) == {("S", 0x1000): {"ſize": 1}}

    def test_known_lowercase_fields_pass(self) -> None:
        doc = {"format": 2, "S.0x1000": {"size": 1, "cflags": "/O2"}}
        assert parse_metadata_doc(doc, known_fields=self.KNOWN) == {
            ("S", 0x1000): {"size": 1, "cflags": "/O2"}
        }


class TestBindingDisplayPath:
    def test_inventory_bindings_use_base_dir_relative_paths_for_both_stores(
        self, tmp_path: Path
    ) -> None:
        root = tmp_path.resolve()
        _project(root, "toml")
        (root / "game").mkdir()
        (root / "other").mkdir()
        src = root / "game" / "u.c"
        src.write_text("/* u */\n", encoding="utf-8")
        save_metadata(root, {("GAME", 0x1000): {"file": "game/u.c", "name": "f", "size": 4}})
        (root / "rebrew-data.toml").write_text(
            'format = 2\n["GAME.0x00002000"]\nfile = "game/u.c"\nname = "g"\nsize = 4\n',
            encoding="utf-8",
        )
        for base, expected in ((root, "game/u.c"), (root / "other", "../game/u.c")):
            clear_metadata_cache()
            ((_, annos),) = iter_source_bindings(
                [src], metadata_dir=root, base_dir=base, inventory_only=True
            )
            assert [a.name for a in annos] == ["f", "g"]
            assert {a.filepath for a in annos} == {expected}


class TestBenchmarkWorkloads:
    def test_load_fixture_spans_main_file_dropins_and_provenance(self, tmp_path: Path) -> None:
        fixture = bench.build_load_fixture(tmp_path)
        assert fixture.expected["rows"] == bench.LOAD_MAIN_ROWS + (
            bench.LOAD_DROPINS * bench.LOAD_DROPIN_ROWS
        )
        assert len(list((tmp_path / "rebrew-functions.d").glob("*.toml"))) == bench.LOAD_DROPINS
        assert "[source.definitions" in (tmp_path / "rebrew-functions.toml").read_text()

    def test_binding_fixture_covers_every_source_with_both_stores(self, tmp_path: Path) -> None:
        fixture, sources = bench.build_binding_fixture(tmp_path)
        assert len(sources) == bench.BIND_SOURCES
        assert fixture.expected["bindings"] == bench.BIND_SOURCES * (
            bench.BIND_ROWS_PER_SOURCE + bench.BIND_DATA_ROWS_PER_SOURCE
        )
        clear_metadata_cache()
        with bindings._METADATA_FILE_INDEX_LOCK:
            bindings._METADATA_FILE_INDEX.clear()
        pairs = iter_source_bindings(
            sources, metadata_dir=tmp_path, base_dir=tmp_path, inventory_only=True
        )
        assert len(pairs) == bench.BIND_SOURCES
        assert sum(len(a) for _, a in pairs) == fixture.expected["bindings"]

    def test_cold_load_rejects_truncated_middle_timed_runs(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Correct warm-up and last timed run, truncated middle runs: the old
        # last-run-only check passed this as a speedup.
        import rebrew.metadata.functions as functions_mod

        monkeypatch.setattr(bench, "SAMPLES", 3)
        monkeypatch.setattr(bench, "LOAD_MAIN_ROWS", 30)
        monkeypatch.setattr(bench, "LOAD_DROPIN_ROWS", 4)
        monkeypatch.setattr(bench, "LOAD_SOURCE_DEFINITIONS", 3)
        orig = functions_mod.load_metadata
        calls = {"n": 0}

        def fake(root: Any, deepcopy: bool = True, **kwargs: Any) -> Any:
            calls["n"] += 1
            result = orig(root, deepcopy=deepcopy, **kwargs)
            return dict(list(result.items())[:2]) if calls["n"] == 3 else result

        monkeypatch.setattr(functions_mod, "load_metadata", fake)
        with pytest.raises(AssertionError):
            bench.bench_cold_load_validate()

    def test_cli_emits_one_document_with_both_workloads(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # ``MIN_COMPARE_SAMPLES`` (3) is the smallest verdictable spread.
        monkeypatch.setattr(bench, "SAMPLES", 3)
        monkeypatch.setattr(bench, "LOAD_MAIN_ROWS", 60)
        monkeypatch.setattr(bench, "LOAD_DROPIN_ROWS", 10)
        monkeypatch.setattr(bench, "LOAD_SOURCE_DEFINITIONS", 5)
        monkeypatch.setattr(bench, "BIND_SOURCES", 12)
        # Shrunk fixtures digest differently: pin to this test's fixtures.
        import tempfile

        with tempfile.TemporaryDirectory() as _tmp:
            _load = bench.build_load_fixture(Path(_tmp))
            _broot = Path(_tmp) / "b"
            _broot.mkdir()
            _bind, _ = bench.build_binding_fixture(_broot)
        monkeypatch.setattr(
            bench,
            "EXPECTED_DIGEST",
            {
                "metadata_cold_load_validate": _load.expected["digest"],
                "binding_resolution_inventory": _bind.expected["digest"],
            },
        )
        monkeypatch.setattr("sys.argv", ["bench", "--json"])
        assert bench.main() == 0
        report = json.loads(capsys.readouterr().out)
        assert set(report["workloads"]) == {
            "metadata_cold_load_validate",
            "binding_resolution_inventory",
        }
        for row in report["workloads"].values():
            assert len(row["cpu_samples"]) == len(row["wall_samples"]) == 3
            assert row["cache_state"] and row["dimensions"]

    def test_binding_reset_clears_data_index(self, tmp_path: Path) -> None:
        # cache_state claims each sample rebuilds both file indexes; without
        # the data-index clear later samples timed warm hits.
        import rebrew.metadata.data as data_mod

        fixture, _sources = bench.build_binding_fixture(tmp_path)
        data_mod.data_file_index(tmp_path)
        assert data_mod._DATA_FILE_INDEX, "data index must be warm before the reset"
        data_mod.clear_data_index()
        assert not data_mod._DATA_FILE_INDEX
        assert not data_mod._DATA_FILE_INDEX_OWNER
        row = bench.bench_binding_resolution()
        assert row["dimensions"] == fixture.dims


class TestParsedMemberReset:
    """The cold-benchmark reset must drop the parsed-TOML memo, not only doc caches."""

    def test_fully_cold_reparses_after_parsed_member_clear(self, tmp_path: Path) -> None:
        import shutil

        from rebrew.metadata import files

        root = tmp_path.resolve()
        _project(root, "toml")
        (root / "rebrew-functions.toml").write_text(
            'format = 3\n["GAME.0x00401000"]\nfile = "a.c"\nname = "f0"\nsize = 16\n'
            'globals = ["g0"]\n',
            encoding="utf-8",
        )
        first = _fully_cold(root)
        assert len(first) == 1
        parses = 0
        orig_load = files._load_member

        def counting_load(path: Path, raw: bytes | None = None) -> Any:
            nonlocal parses
            parses += 1
            return orig_load(path, raw)

        vars(files)["_load_member"] = counting_load
        try:
            shutil.rmtree(root / ".rebrew", ignore_errors=True)
            _fully_cold(root)
            assert parses == 1
            clear_metadata_cache()
            shutil.rmtree(root / ".rebrew", ignore_errors=True)
            load_metadata(root, deepcopy=False)
            assert parses == 1
        finally:
            files._load_member = orig_load


class TestColdLoadCopyBudget:
    """Work gates ensuring cold TOML metadata loads clone each record once, never via deepcopy."""

    def test_dropin_cold_load_avoids_deepcopy_and_double_clone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import copy
        import shutil

        from rebrew.metadata import document
        from rebrew.metadata.functions import clear_metadata_cache, load_metadata

        root = tmp_path.resolve()
        _project(root, "toml")
        (root / "rebrew-functions.toml").write_text(
            'format = 3\n["GAME.0x00401000"]\nfile = "a.c"\nname = "f0"\nsize = 16\n'
            'globals = ["g0"]\n',
            encoding="utf-8",
        )
        dropins = root / "rebrew-functions.d"
        dropins.mkdir()
        (dropins / "part0.toml").write_text(
            'format = 3\n["GAME.0x00401020"]\nfile = "b.c"\nname = "f1"\nsize = 32\n'
            'globals = ["g1"]\n',
            encoding="utf-8",
        )
        clear_metadata_cache()
        shutil.rmtree(root / ".rebrew", ignore_errors=True)

        deepcopies = 0
        doc_clones = 0
        orig_deepcopy = copy.deepcopy
        orig_doc_clone = document.__dict__["clone_plain"]

        def count_deepcopy(x: Any, *args: Any, **kwargs: Any) -> Any:
            nonlocal deepcopies
            deepcopies += 1
            return orig_deepcopy(x, *args, **kwargs)

        def count_doc_clone(x: Any) -> Any:
            nonlocal doc_clones
            doc_clones += 1
            return orig_doc_clone(x)

        monkeypatch.setattr(copy, "deepcopy", count_deepcopy)
        monkeypatch.setattr(document, "clone_plain", count_doc_clone)

        rows = load_metadata(root, deepcopy=False)
        assert len(rows) == 2
        assert deepcopies == 0
        assert doc_clones == 0

        # Mutating returned rows must not corrupt _PARSED_MEMBERS.
        rows[("GAME", 0x401000)]["globals"].append("mutated")
        clear_metadata_cache()
        shutil.rmtree(root / ".rebrew", ignore_errors=True)
        fresh = load_metadata(root, deepcopy=False)
        assert fresh[("GAME", 0x401000)]["globals"] == ["g0"]

    def test_single_file_cold_load_clones_once_and_isolates_parsed_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import shutil

        from rebrew.metadata import document, files
        from rebrew.metadata.functions import clear_metadata_cache, load_metadata

        root = tmp_path.resolve()
        _project(root, "toml")
        (root / "rebrew-functions.toml").write_text(
            'format = 3\n["GAME.0x00401000"]\nfile = "a.c"\nname = "f0"\nsize = 16\n'
            'globals = ["g0"]\n',
            encoding="utf-8",
        )
        clear_metadata_cache()
        shutil.rmtree(root / ".rebrew", ignore_errors=True)

        file_clones = 0
        doc_clones = 0
        orig_file_clone = files.__dict__["clone_plain"]
        orig_doc_clone = document.__dict__["clone_plain"]

        def count_file_clone(x: Any) -> Any:
            nonlocal file_clones
            file_clones += 1
            return orig_file_clone(x)

        def count_doc_clone(x: Any) -> Any:
            nonlocal doc_clones
            doc_clones += 1
            return orig_doc_clone(x)

        monkeypatch.setattr(files, "clone_plain", count_file_clone)
        monkeypatch.setattr(document, "clone_plain", count_doc_clone)

        rows = load_metadata(root, deepcopy=False)
        assert len(rows) == 1
        assert file_clones == 1
        assert doc_clones == 0

        rows[("GAME", 0x401000)]["globals"].append("mutated")
        clear_metadata_cache()
        shutil.rmtree(root / ".rebrew", ignore_errors=True)
        fresh = load_metadata(root, deepcopy=False)
        assert fresh[("GAME", 0x401000)]["globals"] == ["g0"]

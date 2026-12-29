"""Tests for rebrew.coverage.toml: the clear-text TOML coverage writer.

Compares written TOML with catalog data and the :mod:`rebrew.coverage.db`
normalizers; literal assertions cover values where writer and reference share
a normalizer.
"""

import copy
import json
import logging
import os
import re
import tomllib
import unicodedata
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, ClassVar, cast
lazy from collections.abc import Callable, Mapping

import pytest

from rebrew import utils
from rebrew.coverage import toml as coverage_toml
from rebrew.coverage.db import (
    KNOWN_CELL_STATES,
    clamp_nonneg_int,
    dedupe_cell_rows,
    normalize_cell_row,
    parse_int,
)
from rebrew.coverage.toml import (
    _FUNCTION_COLUMNS,
    _GLOBAL_COLUMNS,
    _TOML_VERSION,
    _VERIFY_RESULTS_COLUMNS,
    CoverageSnapshot,
    CoverageTomlError,
    Function,
    Global,
    _validated_previous,
    load_all_coverage_from,
    load_coverage_from,
    render_coverage_toml,
    write_coverage_toml,
)
from rebrew.utils import atomic_write_text, floor_pct

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

TARGET = "server.dll"

#: One cell per known state, so an unmapped or renamed state fails. Starts
#: are distinct: shared starts dedupe and the class would assert nothing.
STATE_CELLS: list[dict[str, Any]] = [
    {
        "start": index * 64,
        "end": (index + 1) * 64,
        "span": 1,
        "state": state,
        "functions": [f"fn_{state}"],
    }
    for index, state in enumerate(sorted(KNOWN_CELL_STATES))
]

SAMPLE_DATA: dict[str, Any] = {
    "sections": {
        ".text": {
            "va": 0x10001000,
            "size": 4096,
            "fileOffset": 0x1000,
            "unitBytes": 64,
            "columns": 64,
            "cells": [
                *STATE_CELLS,
                # Hand-edited case, a padded cell, and a cell carrying both
                # optional fields.
                {"start": 4096, "end": 4160, "span": 2, "state": "EXACT", "functions": []},
                {"start": 4160, "end": 4224, "span": 1, "state": "padding", "functions": []},
                {
                    "start": 4224,
                    "end": 4288,
                    "span": 1,
                    "state": "data",
                    "functions": ["0x10001000"],
                    "label": "s_g_counter",
                    "parent_function": "adler32",
                },
                {"start": 4288, "end": 4300, "span": 1, "functions": None},
            ],
        },
        ".data": {
            "va": 0x10030000,
            "size": 256,
            "fileOffset": 0x2000,
            "unitBytes": 0,
            "columns": -1,
            "cells": [
                {"start": 0, "end": 16, "span": 1, "state": "exact", "functions": ["g_a"]},
                {"start": 16, "end": 32, "span": 1, "state": "thunk", "functions": []},
            ],
        },
        # No va / fileOffset: exercises the None → "" half of the schema.
        ".bss": {"size": 8, "cells": []},
    },
    "globals": {
        "0x10030000": {
            "va": 0x10030000,
            "name": "g_counter",
            "decl": "int g_counter;",
            "files": ["globals.c"],
            "origin": "GAME",
            "size": 4,
            "status": "verified",
        },
        "0x10030100": {
            "name": "g_buffer",
            "files": [],
            "size": -8,
            "status": "nonsense",
        },
        # Unparseable VA: skipped, with a warning.
        "not-a-va": {"va": "zzz", "name": "g_bad", "size": 4},
    },
    "functions": {
        "0x10001000": {
            "name": "adler32",
            "size": 304,
            "status": "exact",
            "module": "GAME",
            "markerType": "FUNCTION",
            "cflags": ["-O2"],
            "symbol": "adler32",
            "fileOffset": 0x1000,
            "textOffset": 0x20,
            "sha256": "abc",
            "files": ["zlib.c"],
            "detected_by": ["flirt"],
            "size_by_tool": {"gcc": 300},
            "similarity": 1.5,
            "is_export": True,
            "updated_by": "tester",
            "updated_at": "2026-01-01T00:00:00+00:00",
        },
        # Key unparseable, vaStart usable; no markerType/fileOffset/similarity
        # exercises "" for every optional field.
        "zzz": {"vaStart": "0x10001100", "name": "crc32", "size": 16, "status": "STUB"},
        # Neither key nor vaStart parses: skipped with a warning ("0xdead" would be valid).
        "not_a_va": {"name": "no_va", "size": 4},
        "0x10001200": {"name": "a_lib", "size": 4, "status": "RELOC", "markerType": "LIBRARY"},
        # Store the data row, then exclude it when deriving function statistics.
        "0x10001300": {"name": "a_data", "size": 8, "status": "EXACT", "markerType": "DATA"},
        # An unknown markerType sanitizes to FUNCTION rather than being kept.
        "0x10001400": {"name": "a_nope", "size": 2, "status": "STUB", "markerType": "NOPE"},
    },
    "paths": {"bin": "build/server.dll", "orig": "src"},
    "summary": {"totalFunctions": 4, "coveragePercent": 50.0},
}


@pytest.fixture
def data() -> dict[str, Any]:
    return copy.deepcopy(SAMPLE_DATA)


@pytest.fixture
def write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Callable[[dict[str, Any]], list[Path]]:
    """Return a writer that runs the real entry point over a faked catalog read.

    Patches only the writer's ``load_coverage_datasets`` binding; path
    resolution, previous-document reads, normalization and atomic writes run.
    """
    (tmp_path / "db").mkdir()

    def _write(target_data: dict[str, Any]) -> list[Path]:
        monkeypatch.setattr(
            coverage_toml,
            "load_coverage_datasets",
            lambda *a, **k: [(TARGET, target_data)],
            raising=True,
        )
        return write_coverage_toml(tmp_path, tmp_path / "db")

    return _write


@pytest.fixture
def written(write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any]) -> dict[str, Any]:
    """The parsed document for one write of :data:`SAMPLE_DATA`."""
    paths = write(data)
    assert [path.name for path in paths] == [f"coverage-{TARGET}.toml"]
    return tomllib.loads(paths[0].read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# 1. Parity with the source data
# ---------------------------------------------------------------------------


class TestParityWithBuildDb:
    def test_direct_and_serialized_views_share_normalization(self, tmp_path: Path) -> None:
        document = coverage_toml.coverage_document(TARGET, SAMPLE_DATA)
        serialized = tomllib.loads(render_coverage_toml(TARGET, SAMPLE_DATA))
        assert coverage_toml.snapshot_from_document(
            tmp_path, document, TARGET
        ) == coverage_toml.snapshot_from_document(tmp_path, serialized, TARGET)

    def test_top_level_and_metadata(self, written: dict[str, Any]) -> None:
        assert written["version"] == _TOML_VERSION
        assert written["target"] == TARGET
        # `paths` comes from catalog. `function_stats` is absent: derived from
        # the rows at load.
        assert written["metadata"] == {"paths": SAMPLE_DATA["paths"]}

    def test_sections_round_trip(self, written: dict[str, Any]) -> None:
        sections = written["sections"]
        assert sorted(sections) == [".bss", ".data", ".text"]
        # Non-positive geometry falls back, exactly as the sections row does.
        assert sections[".data"]["unitBytes"] == 64
        assert sections[".data"]["columns"] == 64
        # Absent va/fileOffset become "", never a fabricated 0.
        assert sections[".bss"]["va"] == ""
        assert sections[".bss"]["fileOffset"] == ""
        assert sections[".text"]["va"] == 0x10001000
        assert sections[".text"]["size"] == 4096
        assert sections[".text"]["fileOffset"] == 0x1000
        assert sections[".text"]["unitBytes"] == 64
        assert sections[".text"]["columns"] == 64

    def test_ordered_and_duplicate_cells_preserve_wire_order_and_lists(self) -> None:
        cells = [
            {"start": 0, "end": 16, "functions": []},
            {"start": 16, "end": 32, "functions": [8192]},
            {"start": 32, "end": 48, "functions": []},
        ]
        original = copy.deepcopy(cells)
        for rows in (cells, [cells[2], {"start": "0x10"}, cells[0], cells[1]]):
            data = {"sections": {".data": {"cells": rows}}}
            document = coverage_toml.coverage_document(TARGET, data)
            output = document["sections"][".data"]["cells"]
            assert [row["start"] for row in output] == [0, 16, 32]
            assert [row["functions"] for row in output] == [[], [8192], []]
            output[0]["functions"].append(1)
            assert output[2]["functions"] == []
            assert cells == original

    def test_cells_match_the_normalizer(self, written: dict[str, Any]) -> None:
        expected = _reference_cell_rows(SAMPLE_DATA["sections"][".text"]["cells"])
        got = written["sections"][".text"]["cells"]
        # dedupe_cell_rows sorts by start, and so does the file's row order.
        expected.sort(key=lambda row: row[2])
        assert [row["start"] for row in got] == [row[2] for row in expected]
        for row, want in zip(got, expected, strict=True):
            # _CellRow: (target, section, start, end, span, state, functions,
            # label, parent_function)
            assert row["section"] == want[1]
            assert row["start"] == want[2]
            assert row["end"] == want[3]
            assert row["span"] == want[4]
            assert row["state"] == want[5]
            # The normalizer returns a JSON string. The TOML stores its array.
            assert row["functions"] == json.loads(want[6])
            assert row["label"] == (want[7] or "")
            assert row["parent_function"] == (want[8] or "")
        # _reference_cell_rows shares the writer's normalizer, so a regression
        # moves both; one row is pinned to SAMPLE_DATA literals.
        labelled = next(row for row in got if row["start"] == 4224)
        assert labelled == {
            "section": ".text",
            "start": 4224,
            "end": 4288,
            "span": 1,
            "state": "data",
            "functions": ["0x10001000"],
            "label": "s_g_counter",
            "parent_function": "adler32",
        }

    def test_every_known_state_round_trips(self, written: dict[str, Any]) -> None:
        states = {row["state"] for row in written["sections"][".text"]["cells"]}
        assert set(KNOWN_CELL_STATES) <= states
        # Case-folded by _canonical_cell_state, not stored verbatim.
        assert "exact" in states
        assert "EXACT" not in states

    def test_functions_match_the_field_mapping(self, written: dict[str, Any]) -> None:
        got = {row["va"]: row for row in written["functions"]}
        assert sorted(got) == [0x10001000, 0x10001100, 0x10001200, 0x10001300, 0x10001400]
        adler = got[0x10001000]
        assert set(adler) == set(_FUNCTION_COLUMNS)
        assert adler["name"] == "adler32"
        assert adler["vaStart"] == "0x10001000"
        assert adler["size"] == 304
        assert adler["fileOffset"] == 0x1000
        assert adler["status"] == "EXACT"
        assert adler["module"] == "GAME"
        assert adler["cflags"] == ["-O2"]
        assert adler["symbol"] == "adler32"
        assert adler["markerType"] == "FUNCTION"
        assert adler["is_export"] == 1
        assert adler["is_thunk"] == 0
        assert adler["sha256"] == "abc"
        assert adler["files"] == ["zlib.c"]
        assert adler["detected_by"] == ["flirt"]
        assert adler["size_by_tool"] == {"gcc": 300}
        assert adler["textOffset"] == 0x20
        assert adler["similarity"] == 1.0
        assert adler["updated_by"] == "tester"
        assert adler["updated_at"] == "2026-01-01T00:00:00+00:00"
        # Fall back to vaStart when the key is missing. Normalize unknown kinds to FUNCTION.
        assert got[0x10001100]["name"] == "crc32"
        assert got[0x10001100]["vaStart"] == "0x10001100"
        assert got[0x10001100]["status"] == "STUB"
        assert got[0x10001200]["markerType"] == "LIBRARY"
        assert got[0x10001300]["markerType"] == "DATA"
        assert got[0x10001400]["markerType"] == "FUNCTION"
        # Absent optional fields become "", not 0: a fabricated 0 reads as a
        # real size/offset.
        assert got[0x10001100]["fileOffset"] == ""
        assert got[0x10001100]["similarity"] == ""

    def test_globals_match_the_field_mapping(self, written: dict[str, Any]) -> None:
        got = {row["va"]: row for row in written["globals"]}
        assert sorted(got) == [0x10030000, 0x10030100]
        counter = got[0x10030000]
        assert set(counter) == set(_GLOBAL_COLUMNS)
        assert counter["name"] == "g_counter"
        assert counter["decl"] == "int g_counter;"
        assert counter["files"] == ["globals.c"]
        assert counter["module"] == "GAME"
        assert counter["size"] == 4
        assert counter["status"] == "VERIFIED"
        # Negative size clamps to 0; an unknown status empties.
        assert got[0x10030100]["size"] == 0
        assert got[0x10030100]["status"] == ""


# ---------------------------------------------------------------------------
# 2. Derived-not-stored
# ---------------------------------------------------------------------------


class TestDerivedNotStored:
    def test_emitted_text_carries_no_derived_objects(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any]
    ) -> None:
        text = write(data)[0].read_text(encoding="utf-8")
        for derived in ("section_cell_stats", "coverage_pct", "coveragePercent", "cells_json"):
            assert derived not in text

    def test_scalars_are_derivable_from_the_written_rows(self, written: dict[str, Any]) -> None:
        """A per-section byte total is a fold over cells, not a stored column."""
        cells = written["sections"][".data"]["cells"]
        assert sum(row["end"] - row["start"] for row in cells) == 32
        # No stored byte total per cell, and no per-section one either.
        assert all("size" not in row and "bytes" not in row for row in cells)
        assert "stats" not in written["sections"][".data"]
        # span is stored: it is a fact from the catalog, not a derivation.
        assert all("span" in row for row in cells)


# ---------------------------------------------------------------------------
# 3./4. Unparseable rows and unknown states
# ---------------------------------------------------------------------------


class TestSkippedRows:
    def test_unparseable_function_and_global_are_skipped(
        self,
        write: Callable[[dict[str, Any]], list[Path]],
        data: dict[str, Any],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        # Written here, not in a fixture, so this read sees the Rich stderr warnings.
        doc = tomllib.loads(write(data)[0].read_text(encoding="utf-8"))
        out = re.sub(r"\s+", " ", capsys.readouterr().err)
        assert "skipped 1 function row without a readable VA (no valid key or vaStart)" in out
        assert "skipped 1 global row without a readable VA (no valid key or va field)" in out
        # Absent, not fatal: the good rows are still there.
        assert sorted(row["va"] for row in doc["functions"]) == [
            0x10001000,
            0x10001100,
            0x10001200,
            0x10001300,
            0x10001400,
        ]
        assert len(doc["globals"]) == 2

    def test_unknown_cell_state_coerces_and_warns(
        self,
        write: Callable[[dict[str, Any]], list[Path]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        data = copy.deepcopy(SAMPLE_DATA)
        data["sections"][".text"]["cells"].append(
            {"start": 9999, "end": 10000, "span": 1, "state": "brand_new", "functions": []}
        )
        doc = tomllib.loads(write(data)[0].read_text(encoding="utf-8"))
        cell = next(c for c in doc["sections"][".text"]["cells"] if c["start"] == 9999)
        assert cell["state"] == "unknown"
        assert "brand_new" in caplog.text


# ---------------------------------------------------------------------------
# 5. History carry-forward
# ---------------------------------------------------------------------------


class TestHistory:
    def test_status_change_is_recorded_and_old_rows_survive(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any]
    ) -> None:
        path = write(data)[0]
        first = tomllib.loads(path.read_text(encoding="utf-8"))
        assert first["history"] == []

        # A status change on one function, and a second build carrying it.
        data["functions"]["0x10001000"]["status"] = "RELOC"
        write(data)
        second = tomllib.loads(path.read_text(encoding="utf-8"))
        assert len(second["history"]) == 1
        row = second["history"][0]
        assert row["va"] == 0x10001000
        assert (row["old_status"], row["new_status"]) == ("EXACT", "RELOC")
        assert row["changed_at"]
        assert row["updated_by"] == "tester"

        # A third build with no change keeps the row and adds nothing.
        write(data)
        third = tomllib.loads(path.read_text(encoding="utf-8"))
        assert third["history"] == second["history"]

    def test_retention_cap(self, data: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
        cap = 100
        monkeypatch.setattr("rebrew.coverage.toml.HISTORY_RETENTION", cap)
        previous = {
            "version": _TOML_VERSION,
            # Previous STUB now reported EXACT: this build adds one delta.
            "functions": [{"va": 0x10001000, "status": "STUB"}],
            "history": [
                {
                    "va": 0x10001000,
                    "old_status": "STUB",
                    "new_status": "EXACT",
                    "changed_at": _minute_stamp(i),
                    "updated_by": "seed",
                }
                for i in range(cap + 50)
            ],
        }
        # Pin *now* after every carried stamp: the default (wall clock, or
        # SOURCE_DATE_EPOCH under bare pytest) can sort before the seed and
        # be dropped as oldest.
        fresh_now = datetime.fromisoformat(_minute_stamp(cap + 50))
        doc = tomllib.loads(
            render_coverage_toml(TARGET, copy.deepcopy(data), previous=previous, now=fresh_now)
        )
        history = doc["history"]
        # 150 carried + 1 new, capped.
        assert len(history) == cap
        # Oldest 51 carried rows dropped; this build's delta is the newest.
        assert history[0]["changed_at"] == _minute_stamp(51)
        assert (history[-1]["old_status"], history[-1]["new_status"]) == ("STUB", "EXACT")
        assert history[-1]["updated_by"] == "tester"

    def test_history_orders_by_instant_not_stamp_spelling(self, data: dict[str, Any]) -> None:
        # 02:00+02:00 is 00:00Z, before 01:00+00:00; as text it sorts after.
        previous = {
            "version": _TOML_VERSION,
            "functions": [{"va": 0x10001000, "status": "EXACT"}],
            "history": [
                {
                    "va": 0x10001000,
                    "old_status": "STUB",
                    "new_status": "RELOC",
                    "changed_at": "2026-01-01T01:00:00+00:00",
                    "updated_by": "seed",
                },
                {
                    "va": 0x10001000,
                    "old_status": "STUB",
                    "new_status": "EXACT",
                    "changed_at": "2026-01-01T02:00:00+02:00",
                    "updated_by": "seed",
                },
            ],
        }
        doc = tomllib.loads(render_coverage_toml(TARGET, copy.deepcopy(data), previous=previous))
        stamps = [row["changed_at"] for row in doc["history"]]
        assert stamps == ["2026-01-01T02:00:00+02:00", "2026-01-01T01:00:00+00:00"]

    def test_retry_replay_within_window_dedupes(self, data: dict[str, Any]) -> None:
        # Partial-write retry: history holds STUB->EXACT for a VA whose
        # previous snapshot still says STUB. The retry stamps minutes later,
        # evading exact-row dedup; the replay window keeps one transition,
        # earliest stamp.
        previous = {
            "version": _TOML_VERSION,
            "functions": [{"va": 0x10001000, "status": "STUB"}],
            "history": [
                {
                    "va": 0x10001000,
                    "old_status": "STUB",
                    "new_status": "EXACT",
                    "changed_at": "2026-01-01T00:00:00+00:00",
                    "updated_by": "tester",
                }
            ],
        }
        doc = tomllib.loads(
            render_coverage_toml(
                TARGET,
                copy.deepcopy(data),
                previous=previous,
                now=datetime(2026, 1, 1, 0, 4, tzinfo=UTC),
            )
        )
        assert doc["history"] == previous["history"]

        # Outside the window it is a real return to EXACT (flap): recorded.
        doc = tomllib.loads(
            render_coverage_toml(
                TARGET,
                copy.deepcopy(data),
                previous=previous,
                now=datetime(2026, 1, 1, 1, 0, tzinfo=UTC),
            )
        )
        assert len(doc["history"]) == 2
        assert doc["history"][1]["changed_at"] == "2026-01-01T01:00:00+00:00"

    def test_a_build_epoch_never_holds_the_replay_window_open(
        self, data: dict[str, Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """History records when a transition happened. Under a pinned clock
        every epoch-stamped repeat fell inside the replay window and was
        dropped, losing real regressions."""
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "315532800")
        previous = {
            "version": _TOML_VERSION,
            "functions": [{"va": 0x10001000, "status": "STUB"}],
            "history": [
                {
                    "va": 0x10001000,
                    "old_status": "STUB",
                    "new_status": "EXACT",
                    "changed_at": "1980-01-01T00:00:00+00:00",
                    "updated_by": "tester",
                }
            ],
        }
        before = datetime.now(UTC)
        doc = tomllib.loads(render_coverage_toml(TARGET, copy.deepcopy(data), previous=previous))
        assert len(doc["history"]) == 2
        assert (
            datetime.fromisoformat(doc["history"][1]["changed_at"]).timestamp()
            >= before.replace(microsecond=0).timestamp()
        )

    def test_older_version_file_starts_history_empty(self, data: dict[str, Any]) -> None:
        previous = {
            "version": _TOML_VERSION - 1,
            "history": [{"va": 1, "changed_at": "2020-01-01T00:00:00+00:00"}],
        }
        doc = tomllib.loads(render_coverage_toml(TARGET, data, previous=previous))
        assert doc["history"] == []

    def test_missing_previous_file_starts_history_empty(self, tmp_path: Path) -> None:
        assert _validated_previous(tmp_path / "missing.toml", TARGET) == ({}, None)

    def test_malformed_previous_file_raises(self, tmp_path: Path) -> None:
        broken = tmp_path / "broken.toml"
        broken.write_text("this is not = = toml", encoding="utf-8")
        with pytest.raises(CoverageTomlError):
            _validated_previous(broken, TARGET)

    def test_status_spelling_only_change_is_not_a_transition(self, data: dict[str, Any]) -> None:
        # _function_rows stores the canonical spelling; a previous document
        # spelled differently ("exact" vs "EXACT") records no change, since a
        # phantom transition adds a delta to every later read.
        previous = {
            "version": _TOML_VERSION,
            "functions": [{"va": 0x10001000, "status": "exact"}],
            "history": [],
        }
        doc = tomllib.loads(render_coverage_toml(TARGET, data, previous=previous))
        assert doc["history"] == []


# ---------------------------------------------------------------------------
# 6. verify_results: the cache is the source, the previous file is the fallback
# ---------------------------------------------------------------------------


def _write_cache(root: Path, target: str, entries: Any, *, mtime_ns: int | None = None) -> Path:
    """Seed the verify cache that supplies the target's ``verify_results``."""
    cache_dir = root / ".rebrew"
    cache_dir.mkdir(exist_ok=True)
    from cache_util import cache_text

    path = cache_dir / "verify_cache.toml"
    path.write_text(
        cache_text({"version": 2, "target": target, "entries": entries}), encoding="utf-8"
    )
    if mtime_ns is not None:
        os.utime(path, ns=(mtime_ns, mtime_ns))
    return path


def _cache_stamp(path: Path) -> str:
    """The stamp the writer derives from *path*: the cache file's mtime, UTC."""
    from rebrew.metadata.document import utc_from_epoch_ns

    return utc_from_epoch_ns(path.stat().st_mtime_ns).isoformat()


class TestVerifyResults:
    """A first run publishes the cache's rows instead of writing none.

    The writer only carried ``verify_results`` forward from a previous file,
    so every first-written TOML shipped an empty table and the dashboard's
    ``last_verify`` panel had nothing to read.
    """

    ENTRY: ClassVar[dict[str, Any]] = {
        "va": "0x10001000",
        "status": "NEAR_MATCHING",
        "delta": 3,
        "diff_lines": 7,
        "similarity": 85.5,
        "reg_delta": 2,
        "effective_match": True,
    }

    def test_entries_produce_rows(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        cache = _write_cache(tmp_path, TARGET, {"0x10001000": self.ENTRY})
        doc = tomllib.loads(write(data)[0].read_text(encoding="utf-8"))

        assert len(doc["verify_results"]) == 1
        row = doc["verify_results"][0]
        # The row fields match what the dashboard reads for last_verify.
        assert set(row) == set(_VERIFY_RESULTS_COLUMNS)
        assert row["va"] == 0x10001000
        assert row["byte_delta"] == 3
        assert row["diff_lines"] == 7
        # Percent scale in the cache, unit interval in the column.
        assert row["similarity"] == pytest.approx(0.855)
        assert row["reg_delta"] == 2
        assert row["effective_match"] == 1
        assert row["verified_at"] == _cache_stamp(cache)

        # And the reader the dashboards use sees them.
        assert len(load_coverage_from(tmp_path / "db", TARGET).verify_results) == 1

    def test_absent_values_are_empty_not_zero(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """A verdict with no diff_lines is not a verdict with 0 of them."""
        _write_cache(tmp_path, TARGET, {"0x10001000": {"va": "0x10001000", "delta": 3}})
        row = tomllib.loads(write(data)[0].read_text(encoding="utf-8"))["verify_results"][0]
        assert row["byte_delta"] == 3
        assert row["diff_lines"] == ""
        assert row["similarity"] == ""
        assert row["reg_delta"] == ""
        assert row["effective_match"] == ""

    def test_a_foreign_cache_keeps_the_previous_rows(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """A cache measured for another target must not overwrite this file.

        ``rebrew verify``'s identity guard stops a stale cache from another
        binary's rebuild being republished as this target's verdicts.
        """
        _write_cache(tmp_path, TARGET, {"0x10001000": self.ENTRY})
        path = write(data)[0]
        first = tomllib.loads(path.read_text(encoding="utf-8"))["verify_results"]
        assert len(first) == 1

        # Another target's cache: ours by nothing but the file's location.
        _write_cache(tmp_path, "other.dll", {"0x20002000": {"va": "0x20002000", "delta": 9}})
        second = tomllib.loads(write(data)[0].read_text(encoding="utf-8"))["verify_results"]
        assert second == first

    def test_an_unusable_cache_keeps_the_previous_rows(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """A table whose every VA is unusable is not an empty table.

        The shared importer's ``None`` vs ``[]``: one corrupt entry must not
        wipe a target's verdicts.
        """
        _write_cache(tmp_path, TARGET, {"0x10001000": self.ENTRY})
        path = write(data)[0]
        first = tomllib.loads(path.read_text(encoding="utf-8"))["verify_results"]

        # TOML has no null and a missing va falls back to the usable table
        # key, so the row spells an unparseable va (as the JSON-era null did).
        _write_cache(tmp_path, TARGET, {"0x10001000": {"va": "not-a-va", "delta": 3}})
        second = tomllib.loads(write(data)[0].read_text(encoding="utf-8"))["verify_results"]
        assert second == first

    def test_an_empty_entries_table_prunes(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """The target was fully unverified, so its rows go: it IS an answer."""
        _write_cache(tmp_path, TARGET, {"0x10001000": self.ENTRY})
        path = write(data)[0]
        assert len(tomllib.loads(path.read_text(encoding="utf-8"))["verify_results"]) == 1

        _write_cache(tmp_path, TARGET, {})
        assert tomllib.loads(write(data)[0].read_text(encoding="utf-8"))["verify_results"] == []
        assert load_coverage_from(tmp_path / "db", TARGET).verify_results == ()

    def test_unchanged_measurements_keep_the_earlier_stamp(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """``verified_at`` is when the verdict was measured, not when it was read.

        The cache mtime moves every verify run; stamping it would relabel an
        unchanged verdict as fresh.
        """
        cache = _write_cache(tmp_path, TARGET, {"0x10001000": self.ENTRY})
        path = write(data)[0]
        first = tomllib.loads(path.read_text(encoding="utf-8"))["verify_results"][0]
        assert first["verified_at"] == _cache_stamp(cache)

        # Bump mtime explicitly (same-second resolution); the verdict keeps its time.
        cache = _write_cache(tmp_path, TARGET, {"0x10001000": self.ENTRY})
        bumped = cache.stat().st_mtime_ns + 10**9
        os.utime(cache, ns=(bumped, bumped))
        again = tomllib.loads(write(data)[0].read_text(encoding="utf-8"))["verify_results"][0]
        assert again["verified_at"] == first["verified_at"]

        # A changed verdict takes the cache's new mtime.
        changed = dict(self.ENTRY, delta=9)
        cache = _write_cache(tmp_path, TARGET, {"0x10001000": changed})
        bumped = cache.stat().st_mtime_ns + 2 * 10**9
        os.utime(cache, ns=(bumped, bumped))
        third = tomllib.loads(write(data)[0].read_text(encoding="utf-8"))["verify_results"][0]
        assert third["byte_delta"] == 9
        assert third["verified_at"] == _cache_stamp(cache)
        assert third["verified_at"] != first["verified_at"]

    def test_no_cache_writes_none_and_keeps_what_was_there(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """A project with no cache publishes nothing, and rewrites nothing away."""
        path = write(data)[0]
        assert tomllib.loads(path.read_text(encoding="utf-8"))["verify_results"] == []

        previous = {
            "version": _TOML_VERSION,
            "verify_results": [
                {
                    "va": 0x10001000,
                    "verified_at": "2026-01-01T00:00:00+00:00",
                    "byte_delta": 3,
                }
            ],
        }
        doc = tomllib.loads(render_coverage_toml(TARGET, data, previous=previous))
        assert doc["verify_results"] == previous["verify_results"]


# ---------------------------------------------------------------------------
# 7. Determinism
# ---------------------------------------------------------------------------


class TestDeterminism:
    def test_two_writes_are_byte_identical(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any]
    ) -> None:
        path = write(data)[0]
        first = path.read_bytes()
        write(data)
        assert path.read_bytes() == first

    def test_key_insertion_order_does_not_change_the_file(self, data: dict[str, Any]) -> None:
        """The catalog's JSON key order is stable but meaningless; VA order wins."""
        shuffled = copy.deepcopy(data)
        shuffled["functions"] = dict(reversed(list(data["functions"].items())))
        shuffled["globals"] = dict(reversed(list(data["globals"].items())))
        assert render_coverage_toml(TARGET, shuffled) == render_coverage_toml(TARGET, data)

    def test_no_array_of_tables(self, data: dict[str, Any]) -> None:
        """[[cells]] is the slow form; the whole file must not contain one."""
        text = render_coverage_toml(TARGET, data)
        assert "[[" not in text

    def test_the_appended_row_replays_from_its_instant(self, data: dict[str, Any]) -> None:
        """A replayed build stamps its delta from the instant it is given.

        The wall clock is the one irreproducible input, so the appended row is
        the only part that could differ between runs of the same scan.
        """
        previous = {
            "version": _TOML_VERSION,
            "functions": [{"va": 0x10001000, "status": "STUB"}],
            "history": [],
        }
        stamp = datetime(2024, 1, 1, 12, 0, tzinfo=UTC)
        first = tomllib.loads(
            render_coverage_toml(TARGET, copy.deepcopy(data), previous=previous, now=stamp)
        )
        second = tomllib.loads(
            render_coverage_toml(TARGET, copy.deepcopy(data), previous=previous, now=stamp)
        )
        assert first == second
        assert first["history"][-1]["changed_at"] == stamp.isoformat()


# ---------------------------------------------------------------------------
# 8. Atomicity
# ---------------------------------------------------------------------------


class TestAtomic:
    def test_no_tmp_left_after_a_successful_write(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any]
    ) -> None:
        path = write(data)[0]
        assert path.is_file()
        assert list(path.parent.glob("*.tmp")) == []

    def test_failed_write_leaves_the_previous_file_intact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "coverage-x.toml"
        atomic_write_text(path, "good\n")

        def boom(src: object, dst: object) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(cast("Any", utils).os, "replace", boom)
        with pytest.raises(OSError, match="disk full"):
            atomic_write_text(path, "bad\n")
        assert path.read_text(encoding="utf-8") == "good\n"
        assert list(tmp_path.glob("*.tmp")) == []


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _minute_stamp(minutes: int) -> str:
    """A strictly increasing ISO-8601 stamp *minutes* after 2026-01-01T00:00Z.

    Retention sorts stamps as text, chronological only for zero-padded ISO
    instants; `_merge_history` relies on this and the seed must have it.
    """
    day, rest = divmod(minutes, 24 * 60)
    hour, minute = divmod(rest, 60)
    return f"2026-01-{1 + day:02d}T{hour:02d}:{minute:02d}:00+00:00"


def _reference_cell_rows(cells: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
    return dedupe_cell_rows(
        [normalize_cell_row(TARGET, ".text", cell) for cell in cells if isinstance(cell, dict)],
        target_name=TARGET,
        sec_name=".text",
    )


def test_parse_int_is_not_reimplemented() -> None:
    """The writer uses coverage.db's integer parser and its signed 64-bit bounds."""
    assert parse_int("0x10") == 16
    assert parse_int(2**63, default=-1) == -1


# ---------------------------------------------------------------------------
# 9. The reader: round-trip, derived values, immutability, memo, failures
# ---------------------------------------------------------------------------

#: Optional numeric function fields use ``""`` on disk and ``None`` in the
#: snapshot. Text fields retain the empty string.
_NULLABLE_FUNCTION_COLUMNS = frozenset(
    {"size", "fileOffset", "textOffset", "blockerDelta", "similarity"}
)


def _stored(value: Any) -> Any:
    """Reader shape of a stored TOML value: arrays to tuples, tables to
    read-only mappings, scalars as written."""
    if isinstance(value, list):
        return tuple(value)
    if isinstance(value, dict):
        return MappingProxyType(value)
    return value


class TestRoundTrip:
    """Reader fields equal the rows the writer wrote, field for field."""

    def test_sections_and_cells(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        path = write(data)[0]
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
        snap = load_coverage_from(tmp_path / "db", TARGET)

        assert snap.target == TARGET
        assert snap.version == _TOML_VERSION
        assert sorted(snap.sections) == sorted(doc["sections"])
        for name, table in doc["sections"].items():
            section = snap.sections[name]
            assert section.name == name
            assert section.size == table["size"]
            # `file_offset` and `va` keep None: a `.bss` has no file offset,
            # and 0 let `/asm` and `/bytes` serve file-start bytes for it.
            # The scalars below have no absent spelling.
            assert section.file_offset == (table["fileOffset"] or None)
            assert section.unit_bytes == table["unitBytes"]
            assert section.columns == table["columns"]
            # A missing VA is stored as "" and read back as None.
            assert section.va == (table["va"] or None)
            assert len(section.cells) == len(table["cells"])
            for cell, row in zip(section.cells, table["cells"], strict=True):
                assert cell.start == row["start"]
                assert cell.end == row["end"]
                assert cell.span == row["span"]
                assert cell.state == row["state"]
                assert cell.functions == tuple(row["functions"])
                assert cell.label == row["label"]
                assert cell.parent_function == row["parent_function"]
                assert cell.size == row["end"] - row["start"]

        # Concrete rows too: a NaN-ish default equals a table storing the same wrong value.
        text = snap.sections[".text"]
        assert (text.va, text.size, text.file_offset) == (0x10001000, 4096, 0x1000)
        assert text.unit_bytes == 64 and text.columns == 64
        assert snap.sections[".bss"].va is None
        # Absent fileOffset stays absent: 0 made a `.bss` indistinguishable
        # from a section at offset 0.
        assert snap.sections[".bss"].file_offset is None
        assert snap.sections[".data"].unit_bytes == 64  # 0 fell back, as the writer does
        labelled = next(cell for cell in text.cells if cell.label)
        assert (labelled.label, labelled.parent_function) == ("s_g_counter", "adler32")
        assert labelled.functions == ("0x10001000",)
        assert labelled.size == 64
        # functions = None in the catalog is stored as [], not as a crash.
        assert any(cell.functions == () for cell in text.cells)

    def test_functions_match_the_stored_columns(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        path = write(data)[0]
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
        snap = load_coverage_from(tmp_path / "db", TARGET)

        # The class is the writer's column list: any column change fails here.
        assert tuple(Function.__slots__) == _FUNCTION_COLUMNS
        assert sorted(snap.functions_by_va) == sorted(row["va"] for row in doc["functions"])
        assert [fn.va for fn in snap.functions] == [row["va"] for row in doc["functions"]]

        for row in doc["functions"]:
            fn = snap.functions_by_va[row["va"]]
            for column in _FUNCTION_COLUMNS:
                stored = row[column]
                expected = (
                    None
                    if column in _NULLABLE_FUNCTION_COLUMNS and stored == ""
                    else _stored(stored)
                )
                assert getattr(fn, column) == expected, (column, row["va"])

        # Check every field's type and both representations of absent fields.
        assert snap.functions_by_va[0x10001000] == Function(
            va=0x10001000,
            name="adler32",
            vaStart="0x10001000",
            size=304,
            fileOffset=0x1000,
            status="EXACT",
            module="GAME",
            cflags=("-O2",),
            symbol="adler32",
            markerType="FUNCTION",
            ghidra_name="",
            list_name="",
            is_thunk=0,
            is_export=1,
            sha256="abc",
            files=("zlib.c",),
            detected_by=("flirt",),
            size_by_tool={"gcc": 300},
            textOffset=0x20,
            blocker="",
            blockerDelta=None,
            size_reason="",
            similarity=1.0,
            updated_by="tester",
            updated_at="2026-01-01T00:00:00+00:00",
        )
        crc = snap.functions_by_va[0x10001100]
        assert (crc.name, crc.vaStart, crc.status) == ("crc32", "0x10001100", "STUB")
        assert (crc.size, crc.fileOffset, crc.textOffset, crc.similarity) == (16, None, None, None)
        assert crc.files == () and crc.detected_by == ()
        assert dict(crc.size_by_tool) == {}
        assert crc.is_thunk == 0 and crc.is_export == 0

    def test_globals_match_the_stored_columns(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        path = write(data)[0]
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
        snap = load_coverage_from(tmp_path / "db", TARGET)

        assert tuple(Global.__slots__) == _GLOBAL_COLUMNS
        assert len(snap.globals) == len(doc["globals"])
        by_va = {g.va: g for g in snap.globals}
        for row in doc["globals"]:
            g = by_va[row["va"]]
            for column in _GLOBAL_COLUMNS:
                assert getattr(g, column) == _stored(row[column]), (column, row["va"])
        assert by_va[0x10030000] == Global(
            va=0x10030000,
            name="g_counter",
            decl="int g_counter;",
            files=("globals.c",),
            declared_in=("globals.c",),
            module="GAME",
            size=4,
            status="VERIFIED",
        )

    def test_metadata_holds_only_facts(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """Nothing derivable is written, and the reader derives it anyway.

        `function_stats` derives from the function rows, so it is not stored
        (a copy to keep in step), yet the snapshot carries it.
        """
        path = write(data)[0]
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
        assert "function_stats" not in doc["metadata"]
        snap = load_coverage_from(tmp_path / "db", TARGET)
        assert snap.function_stats["total"] == 4
        assert snap.function_stats["matched_bytes"] == 260
        assert dict(snap.paths) == doc["metadata"]["paths"]
        assert snap.history == () and snap.verify_results == ()


class TestDerivedAtLoad:
    """Every derived number is computed from the cells, by hand, in the test."""

    def test_buckets_covered_bytes_and_pct(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        # A 'none' cell makes covered neither 0 nor the whole section, so a
        # state-blind formula fails.
        data["sections"][".data"]["cells"].append(
            {"start": 32, "end": 64, "span": 2, "state": "none", "functions": []}
        )
        write(data)
        snap = load_coverage_from(tmp_path / "db", TARGET)
        section = snap.sections[".data"]

        expected_buckets: dict[str, int] = {}
        for cell in section.cells:
            expected_buckets[cell.state] = expected_buckets.get(cell.state, 0) + (
                cell.end - cell.start
            )
        assert dict(section.buckets) == expected_buckets
        assert expected_buckets == {"exact": 16, "thunk": 16, "none": 32}

        expected_covered = sum(size for state, size in expected_buckets.items() if state != "none")
        expected_total = sum(cell.end - cell.start for cell in section.cells)
        assert section.covered_bytes == expected_covered == 32
        assert section.coverage_pct == floor_pct(expected_covered, expected_total, 2) == 50.0
        assert section.cell_count == len(section.cells) == 3

    @pytest.mark.parametrize("short_row", [False, True])
    def test_a_function_that_wraps_to_the_next_row_counts_once(
        self,
        write: Callable[[dict[str, Any]], list[Path]],
        data: dict[str, Any],
        tmp_path: Path,
        short_row: bool,
    ) -> None:
        """The grid cuts a cell at the end of a row: 21 stubs read as 25."""
        name = "0x10001000"
        data["sections"][".text"]["cells"] = [
            {"start": 0, "end": 64, "span": 1, "state": "stub", "functions": [name]},
            {"start": 64, "end": 96, "span": 1, "state": "stub", "functions": [name]},
            {"start": 96, "end": 128, "span": 1, "state": "stub", "functions": ["0x10001060"]},
            {"start": 128, "end": 192, "span": 1, "state": "none", "functions": []},
            {"start": 192, "end": 256, "span": 1, "state": "none", "functions": []},
        ]
        [path] = write(data)
        if short_row:
            # A row without its empty columns takes the reader's other path.
            text = path.read_text(encoding="utf-8")
            row = next(line for line in text.splitlines() if 'state = "none"' in line)
            path.write_text(text.replace(row, row.replace(', parent_function = ""', "")), "utf-8")
        section = load_coverage_from(tmp_path / "db", TARGET).sections[".text"]
        counts = section.bucket_counts
        assert (counts["stub"], counts["none"], counts["total_cells"]) == (2, 2, 4)
        assert section.cell_count == 5

    def test_pct_floors_instead_of_rounding_up_to_a_full_section(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """One unaccounted byte in 20000 reads 99.99, not the 100.0 rounding gives.

        ``catalog.grid`` floors too; rounding would disagree with the CLI.
        """
        cells = data["sections"][".data"]["cells"]
        cells.clear()
        cells.append({"start": 0, "end": 19999, "span": 20000, "state": "exact", "functions": []})
        cells.append({"start": 19999, "end": 20000, "span": 1, "state": "none", "functions": []})
        write(data)
        section = load_coverage_from(tmp_path / "db", TARGET).sections[".data"]
        assert section.covered_bytes == 19999
        assert round(19999 / 20000 * 100, 2) == 100.0
        assert section.coverage_pct == 99.99

    def test_empty_section_does_not_divide_by_zero(
        self,
        written: dict[str, Any],
        write: Callable[[dict[str, Any]], list[Path]],
        data: dict[str, Any],
        tmp_path: Path,
    ) -> None:
        write(data)
        assert written["sections"][".bss"]["cells"] == []
        section = load_coverage_from(tmp_path / "db", TARGET).sections[".bss"]
        assert section.cells == ()
        assert dict(section.buckets) == {}
        assert (section.covered_bytes, section.coverage_pct, section.cell_count) == (0, 0.0, 0)

    def test_statuses_count_in_canonical_order(self) -> None:
        """Readers print ``by_status`` as it comes; an unknown state goes last."""
        from rebrew.coverage.toml import _status_rank

        names = ["ZZZ", "STUB", "NEAR_MATCHING", "AAA", "PROVEN", "RELOC", "EXACT"]
        assert sorted(names, key=_status_rank) == [
            "EXACT",
            "RELOC",
            "PROVEN",
            "NEAR_MATCHING",
            "STUB",
            "AAA",
            "ZZZ",
        ]

    def test_function_stats_are_hand_derived_from_the_rows(
        self,
        write: Callable[[dict[str, Any]], list[Path]],
        data: dict[str, Any],
        tmp_path: Path,
    ) -> None:
        """The derived stats equal arithmetic done in the test, not a rerun of it.

        Six functions stored: ``not_a_va`` (no parseable VA) is skipped,
        ``a_data`` (markerType DATA) is data, leaving four FUNCTION rows. Sizes
        are cut at the next row's start, which only affects adler32 (stores
        304, crc32 starts 0x100 later, so 256); the others keep stored sizes.
        """
        write(data)
        stats = load_coverage_from(tmp_path / "db", TARGET).function_stats

        assert stats["total"] == 4  # adler32, crc32, a_lib, a_nope
        assert dict(stats["by_status"]) == {"EXACT": 1, "RELOC": 1, "STUB": 2}
        # 256 + 16 + 4 + 2 = 278 identified bytes; STUB spans count, so not the headline.
        assert stats["covered_bytes"] == 278
        # 260 = 256 (EXACT adler32) + 4 (RELOC a_lib); the two STUB spans
        # (crc32 16, a_nope 2) are bytes no compiled source claims.
        assert stats["matched_bytes"] == 260
        # Blank module stays "": GAME's bucket holds adler32 alone.
        assert dict(stats["by_module_counts"]) == {"": 3, "GAME": 1}
        assert stats["total_bytes"] == clamp_nonneg_int(data["sections"][".text"]["size"])

    def test_bool_and_negative_sizes_do_not_inflate_covered_bytes(self) -> None:
        """Hand-built rows: bool True must not count as 1B; negatives clamp to 0."""
        from rebrew.coverage.toml import Function, _derive_function_stats

        def row(va: int, size: Any, status: str = "STUB") -> Function:
            return Function(
                va=va,
                name="f",
                vaStart="",
                size=size,
                fileOffset=None,
                status=status,
                module="",
                cflags="",
                symbol="",
                markerType="FUNCTION",
                ghidra_name="",
                list_name="",
                is_thunk=0,
                is_export=0,
                sha256="",
                files=(),
                detected_by=(),
                size_by_tool={},
                textOffset=None,
                blocker="",
                blockerDelta=None,
                size_reason="",
                similarity=None,
                updated_by="",
                updated_at="",
            )

        stats = _derive_function_stats(
            (row(0x1000, True), row(0x1100, 16, "EXACT"), row(0x1200, -5)),
            None,
        )
        assert stats["total"] == 3
        assert stats["covered_bytes"] == 16
        assert stats["matched_bytes"] == 16

    def test_library_row_matches_even_when_its_status_does_not(
        self,
        write: Callable[[dict[str, Any]], list[Path]],
        data: dict[str, Any],
        tmp_path: Path,
    ) -> None:
        """Identified library bytes stay in the matched figure. Padding does not."""
        data["functions"]["0x10001200"]["status"] = "STUB"
        write(data)
        stats = load_coverage_from(tmp_path / "db", TARGET).function_stats
        assert stats["matched_bytes"] == 260
        assert dict(stats["by_status"])["STUB"] == 3
        assert "RELOC" not in stats["by_status"]

    def test_functions_by_va_is_the_same_objects(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        write(data)
        snap = load_coverage_from(tmp_path / "db", TARGET)
        assert set(snap.functions_by_va) == {fn.va for fn in snap.functions}
        for fn in snap.functions:
            assert snap.functions_by_va[fn.va] is fn


class TestImmutability:
    """A snapshot is a point-in-time value: nothing a caller holds can be edited."""

    def _snap(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> CoverageSnapshot:
        write(data)
        return load_coverage_from(tmp_path / "db", TARGET)

    def test_cells_tuple_is_immutable(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        cell = self._snap(write, data, tmp_path).sections[".text"].cells[0]
        with pytest.raises(FrozenInstanceError):
            cell.start = 1  # ty: ignore[invalid-assignment]
        with pytest.raises(FrozenInstanceError):
            cell.functions += ("x",)  # ty: ignore[invalid-assignment]

    def test_sections_mapping_is_immutable(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        snap = self._snap(write, data, tmp_path)
        with pytest.raises(TypeError):
            snap.sections[".text"] = None  # ty: ignore[invalid-assignment]

    def test_buckets_mapping_is_immutable(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        section = self._snap(write, data, tmp_path).sections[".text"]
        with pytest.raises(TypeError):
            section.buckets["exact"] = 0  # ty: ignore[invalid-assignment]

    def test_function_stats_is_immutable_including_nested_tables(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        stats = self._snap(write, data, tmp_path).function_stats
        with pytest.raises(TypeError):
            stats["total"] = 0  # ty: ignore[invalid-assignment]
        with pytest.raises(TypeError):
            stats["by_status"]["EXACT"] = 0

    def test_snapshot_field_is_frozen(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        import weakref

        snap = self._snap(write, data, tmp_path)
        assert weakref.ref(snap)() is snap
        with pytest.raises(FrozenInstanceError):
            snap.target = "other"  # ty: ignore[invalid-assignment]


class TestMemo:
    def test_unchanged_directory_returns_the_same_objects(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        write(data)
        first = load_all_coverage_from(tmp_path / "db")
        second = load_all_coverage_from(tmp_path / "db")
        assert first is second
        assert first[TARGET] is second[TARGET]
        assert load_coverage_from(tmp_path / "db", TARGET).target == TARGET

    def test_concurrent_misses_scan_once_and_share_object(
        self,
        write: Callable[[dict[str, Any]], list[Path]],
        data: dict[str, Any],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A cold burst parses once and every caller gets that scan's objects,
        so no request keys a cache on an equal-valued copy."""
        import threading
        from concurrent.futures import ThreadPoolExecutor

        write(data)
        saved_cache = coverage_toml._ALL_CACHE
        saved_inflight = dict(coverage_toml._ALL_INFLIGHT)
        coverage_toml._ALL_CACHE.clear()
        coverage_toml._ALL_INFLIGHT.clear()
        real = coverage_toml._read_document
        start = threading.Barrier(4, timeout=5)
        entered = threading.Event()
        release = threading.Event()
        calls = 0
        calls_lock = threading.Lock()

        def slow(path: Path, target: str) -> CoverageSnapshot:
            nonlocal calls
            with calls_lock:
                calls += 1
            entered.set()
            assert release.wait(5)
            return real(path, target)

        monkeypatch.setattr(coverage_toml, "_read_document", slow)

        def load() -> Mapping[str, CoverageSnapshot]:
            start.wait()
            return load_all_coverage_from(tmp_path / "db")

        try:
            with ThreadPoolExecutor(max_workers=4) as executor:
                futures = [executor.submit(load) for _ in range(4)]
                assert entered.wait(5)
                # Past the barrier, the leader scans and the other three must
                # park on its in-flight event. Wait on that registry: a fixed
                # sleep flakes (unparked thread becomes a second leader) or
                # wastes time.
                next(iter(coverage_toml._ALL_INFLIGHT))
                release.set()
                results = [future.result(timeout=5) for future in futures]
            assert calls == 1
            assert results[0]
            assert all(result is results[0] for result in results)
            assert all(result[TARGET] is results[0][TARGET] for result in results)
            assert load_all_coverage_from(tmp_path / "db") is results[0]
            assert calls == 1
        finally:
            coverage_toml._ALL_CACHE.clear()
            coverage_toml._ALL_CACHE.update(saved_cache)
            coverage_toml._ALL_INFLIGHT.clear()
            coverage_toml._ALL_INFLIGHT.update(saved_inflight)

    def test_bare_key_cache_serves_concurrent_renders(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Renderers that miss together all get the same, correct key spelling.

        ``write_coverage_toml`` locks per target, so two targets can render
        concurrently into the shared bare-key memo.
        """
        import threading
        from concurrent.futures import ThreadPoolExecutor

        coverage_toml._key.cache_clear()
        real = coverage_toml._string
        barrier = threading.Barrier(4, timeout=5)

        def slow(value: str) -> str:
            barrier.wait()
            return real(value)

        monkeypatch.setattr(coverage_toml, "_string", slow)
        names = [".text", "a.b", "has space", 'quote"name']
        with ThreadPoolExecutor(max_workers=4) as executor:
            rendered = list(executor.map(coverage_toml._key, names))
        assert rendered == [real(name) for name in names]
        assert coverage_toml._key.cache_info().currsize == len(names)

    def test_scan_retries_when_replace_changes_directory(
        self,
        write: Callable[[dict[str, Any]], list[Path]],
        data: dict[str, Any],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event

        path = write(data)[0]
        staged = path.with_suffix(".staged")
        staged.write_bytes(path.read_bytes())
        original = Path.glob
        calls = 0
        scanning, replaced = Event(), Event()

        def interrupted(directory: Path, pattern: str, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            if calls == 1:
                scanning.set()
                assert replaced.wait(5)
                return iter(())
            return original(directory, pattern, **kwargs)

        monkeypatch.setattr(Path, "glob", interrupted)
        with ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(load_all_coverage_from, path.parent)
            assert scanning.wait(5)
            os.replace(staged, path)
            replaced.set()
            assert list(pending.result(timeout=5)) == [TARGET]
        # Three globs: the interrupted (empty) one, then two agreeing; a stable
        # repeat catches a rename-over on coarse-timestamp filesystems.
        assert calls == 3
        path.unlink()
        assert load_all_coverage_from(path.parent) == {}

    def test_continuous_directory_changes_raise(
        self,
        write: Callable[[dict[str, Any]], list[Path]],
        data: dict[str, Any],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        path = write(data)[0]
        original = Path.glob
        calls = 0

        def changing(directory: Path, pattern: str, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            staged = path.with_suffix(".staged")
            staged.write_bytes(path.read_bytes())
            os.replace(staged, path)
            return original(directory, pattern, **kwargs)

        monkeypatch.setattr(Path, "glob", changing)
        with pytest.raises(CoverageTomlError, match="changed repeatedly during scan"):
            load_all_coverage_from(path.parent)
        assert calls == 3

    def test_rewrite_loads_the_new_content(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        path = write(data)[0]
        before = load_all_coverage_from(tmp_path / "db")
        assert before[TARGET].functions_by_va[0x10001000].status == "EXACT"

        data["functions"]["0x10001000"]["status"] = "RELOC"
        write(data)
        # Bump mtime explicitly; do not rely on a clock tick within one build.
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))

        after = load_all_coverage_from(tmp_path / "db")
        assert after is not before
        assert after[TARGET] is not before[TARGET]
        assert after[TARGET].functions_by_va[0x10001000].status == "RELOC"

    def test_same_length_edit_is_caught_by_the_mtime(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """A rewrite that keeps the byte count only moves mtime_ns."""
        path = write(data)[0]
        before = load_coverage_from(tmp_path / "db", TARGET)
        assert before.sections[".data"].buckets == {"exact": 16, "thunk": 16}

        text = path.read_text(encoding="utf-8")
        # Same length ("exact" -> "reloc"): only mtime_ns reports the rebuild.
        edited = text.replace('"exact"', '"reloc"')
        assert len(edited) == len(text) and edited != text
        path.write_text(edited, encoding="utf-8", newline="\n")
        st = path.stat()
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))

        after = load_coverage_from(tmp_path / "db", TARGET)
        assert after is not before
        assert after.sections[".data"].buckets == {"reloc": 16, "thunk": 16}

    def test_rename_over_at_the_same_size_and_mtime_invalidates(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """A replace-in-place with the stat fields restored still invalidates.

        A ``cp -p`` restore, a git checkout of a restored file, or a
        coarse-timestamp filesystem lands a new inode with equal size and
        mtime_ns; only the inode differs, so it is in the key.
        """
        path = write(data)[0]
        before = load_all_coverage_from(tmp_path / "db")
        assert before[TARGET].sections[".data"].buckets == {"exact": 16, "thunk": 16}

        text = path.read_text(encoding="utf-8")
        edited = text.replace('"exact"', '"reloc"')
        assert len(edited) == len(text) and edited != text
        st = path.stat()
        # Rename staged content over the target: same name and size, new inode.
        staged = path.with_name(path.name + ".staged")
        staged.write_text(edited, encoding="utf-8", newline="\n")
        os.utime(staged, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(staged, path)
        assert path.stat().st_ino != st.st_ino
        assert path.stat().st_mtime_ns == st.st_mtime_ns
        assert path.stat().st_size == st.st_size

        after = load_all_coverage_from(tmp_path / "db")
        assert after is not before
        assert after[TARGET].sections[".data"].buckets == {"reloc": 16, "thunk": 16}

    def test_added_and_removed_files_invalidate(
        self, monkeypatch: pytest.MonkeyPatch, data: dict[str, Any], tmp_path: Path
    ) -> None:
        (tmp_path / "db").mkdir()

        def two(*args: Any, **kwargs: Any) -> list[tuple[str, Any]]:
            return [(TARGET, copy.deepcopy(data)), ("other.dll", copy.deepcopy(data))]

        monkeypatch.setattr(coverage_toml, "load_coverage_datasets", two, raising=True)
        write_coverage_toml(tmp_path, tmp_path / "db")
        assert sorted(load_all_coverage_from(tmp_path / "db")) == ["other.dll", TARGET]

        (tmp_path / "db" / "coverage-other.dll.toml").unlink()
        assert sorted(load_all_coverage_from(tmp_path / "db")) == [TARGET]

    def test_one_directory_does_not_evict_another(
        self,
        write: Callable[[dict[str, Any]], list[Path]],
        data: dict[str, Any],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """A second directory's scan must not be served as the first directory.

        With one process-wide memo slot, loading B made the next read of A
        return B's mapping until A's parse finished.
        """
        first_dir = tmp_path / "one"
        second_dir = tmp_path / "two"
        write(data)
        (tmp_path / "db").rename(first_dir)

        def other(*args: Any, **kwargs: Any) -> list[tuple[str, Any]]:
            return [("other.dll", copy.deepcopy(data))]

        monkeypatch.setattr(coverage_toml, "load_coverage_datasets", other, raising=True)
        write_coverage_toml(tmp_path, second_dir)
        first = load_all_coverage_from(first_dir)
        second = load_all_coverage_from(second_dir)
        again = load_all_coverage_from(first_dir)
        assert again is first
        assert load_all_coverage_from(second_dir) is second
        assert set(again) == {TARGET}
        assert set(second) == {"other.dll"}

    def test_nfd_filename_keys_the_snapshot_nfc(
        self, monkeypatch: pytest.MonkeyPatch, data: dict[str, Any], tmp_path: Path
    ) -> None:
        """A decomposed filename still keys the snapshot under the NFC name.

        macOS decomposing volumes return NFD filenames; the writer and every
        lookup use NFC, so a raw-filename key made `?target=` miss an existing
        document.
        """
        nfc = "café.dll"
        nfd = unicodedata.normalize("NFD", nfc)
        assert nfc != nfd

        monkeypatch.setattr(
            coverage_toml,
            "load_coverage_datasets",
            lambda *a, **k: [(nfc, copy.deepcopy(data))],
            raising=True,
        )
        write_coverage_toml(tmp_path, tmp_path / "db")
        doc = tmp_path / "db" / f"coverage-{nfc}.toml"
        # Spell the file the way a decomposing filesystem stores it.
        doc.rename(tmp_path / "db" / f"coverage-{nfd}.toml")
        coverage_toml._ALL_CACHE.clear()

        assert list(load_all_coverage_from(tmp_path / "db")) == [nfc]


class TestReaderFailures:
    def test_missing_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(CoverageTomlError, match="cannot read"):
            load_coverage_from(tmp_path / "db", TARGET)

    def test_symlink_snapshot_is_refused(self, tmp_path: Path) -> None:
        """A linked snapshot must not pull a file outside the export directory in."""
        outside = tmp_path / "outside.toml"
        outside.write_text("version = 1\n", encoding="utf-8")
        db = tmp_path / "db"
        db.mkdir()
        (db / f"coverage-{TARGET}.toml").symlink_to(outside)
        with pytest.raises(CoverageTomlError, match="symlink"):
            load_coverage_from(db, TARGET)
        assert load_all_coverage_from(db) == {}

    def test_wrong_version_raises(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        path = write(data)[0]
        path.write_text(
            path.read_text(encoding="utf-8").replace(
                f"version = {_TOML_VERSION}\n", f"version = {_TOML_VERSION + 1}\n"
            ),
            encoding="utf-8",
            newline="\n",
        )
        with pytest.raises(CoverageTomlError, match="version is"):
            load_coverage_from(tmp_path / "db", TARGET)

    def test_non_int_version_raises(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        path = write(data)[0]
        path.write_text(
            path.read_text(encoding="utf-8").replace(
                f"version = {_TOML_VERSION}\n", f'version = "{_TOML_VERSION}"\n'
            ),
            encoding="utf-8",
            newline="\n",
        )
        with pytest.raises(CoverageTomlError, match="version is"):
            load_coverage_from(tmp_path / "db", TARGET)

    @pytest.mark.parametrize(
        ("text", "match"),
        [
            (
                'version = 1\ntarget = "server.dll"\nfunctions = [{va = 1, nam = "x"}]\n',
                "unknown key.*nam",
            ),
            ('version = 1\ntarget = "server.dll"\nversoin = 1\n', "unknown key.*versoin"),
            (
                'version = 1\ntarget = "server.dll"\nfunctions = [{va = 16}, {va = 16}]\n',
                "duplicate va",
            ),
            (
                'version = 1\ntarget = "server.dll"\nglobals = [{va = 16}, {va = 16}]\n',
                "duplicate va",
            ),
            ('version = 1\ntarget = "server.dll"\nfunctions = [{va = "16"}]\n', "va is '16'"),
            (
                'version = 1\ntarget = "server.dll"\nfunctions = [{va = -1}]\n',
                "expected non-negative",
            ),
            (
                'version = 1\ntarget = "server.dll"\nfunctions = [{va = 16, size = -5}]\n',
                "size is -5",
            ),
            (
                'version = 1\ntarget = "server.dll"\nfunctions = [{va = 16, similarity = nan}]\n',
                "similarity is nan",
            ),
            (
                'version = 1\ntarget = "server.dll"\nfunctions = [{va = 16, similarity = 85.5}]\n',
                "similarity is 85.5",
            ),
            (
                'version = 1\ntarget = "server.dll"\nverify_results = [{va = 1, similarity = 85.5}]\n',
                "similarity is 85.5",
            ),
            (
                'version = 1\ntarget = "server.dll"\n[sections.text]\nsize = 100\ncells = [{start = 10, end = 5}]\n',
                "end 5 precedes start 10",
            ),
        ],
    )
    def test_handwritten_refusals(self, text: str, match: str, tmp_path: Path) -> None:
        """Hand-written documents the reader must refuse, never load typo-coerced."""
        import tomllib

        from rebrew.coverage.toml import snapshot_from_document

        with pytest.raises(CoverageTomlError, match=match):
            snapshot_from_document(tmp_path / "coverage-t.toml", tomllib.loads(text), TARGET)

    def test_malformed_toml_raises(self, tmp_path: Path) -> None:
        (tmp_path / "db").mkdir()
        (tmp_path / "db" / f"coverage-{TARGET}.toml").write_text(
            "this is not = = toml\n", encoding="utf-8"
        )
        with pytest.raises(CoverageTomlError, match="malformed TOML"):
            load_coverage_from(tmp_path / "db", TARGET)

    def test_empty_file_raises(self, tmp_path: Path) -> None:
        (tmp_path / "db").mkdir()
        (tmp_path / "db" / f"coverage-{TARGET}.toml").write_text("", encoding="utf-8")
        with pytest.raises(CoverageTomlError, match="version is"):
            load_coverage_from(tmp_path / "db", TARGET)

    def test_renamed_document_raises(self, data: dict[str, Any], tmp_path: Path) -> None:
        """A document naming another target is not this target's coverage."""
        (tmp_path / "db").mkdir()
        (tmp_path / "db" / "coverage-server.dll.toml").write_text(
            render_coverage_toml("client.dll", data), encoding="utf-8"
        )
        with pytest.raises(CoverageTomlError, match="target is"):
            load_coverage_from(tmp_path / "db", TARGET)

    def test_load_all_skips_a_corrupt_file(
        self,
        monkeypatch: pytest.MonkeyPatch,
        data: dict[str, Any],
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        (tmp_path / "db").mkdir()
        monkeypatch.setattr(
            coverage_toml,
            "load_coverage_datasets",
            lambda *a, **k: [(TARGET, copy.deepcopy(data)), ("other.dll", copy.deepcopy(data))],
            raising=True,
        )
        write_coverage_toml(tmp_path, tmp_path / "db")
        (tmp_path / "db" / "coverage-other.dll.toml").write_text("not = = toml\n", encoding="utf-8")

        with caplog.at_level(logging.WARNING, logger="rebrew.coverage.toml"):
            snapshots = load_all_coverage_from(tmp_path / "db")
        # Two of three targets beats a 500: the healthy one still loads.
        assert sorted(snapshots) == [TARGET]
        assert snapshots[TARGET].functions
        assert "coverage-other.dll.toml" in caplog.text
        assert "malformed TOML" in caplog.text

    def test_no_coverage_files_returns_empty(self, tmp_path: Path) -> None:
        (tmp_path / "db").mkdir()
        assert load_all_coverage_from(tmp_path / "db") == {}
        assert load_all_coverage_from(tmp_path / "absent") == {}

    def test_off_tree_export_warns_backup_will_not_carry_it(
        self,
        monkeypatch: pytest.MonkeyPatch,
        data: dict[str, Any],
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """An absolute ``--output`` outside the tree holds the only copy of
        its history; nothing in config records the path for doctor, so the
        writer names it while the choice is still the operator's."""
        monkeypatch.setattr(
            coverage_toml,
            "load_coverage_datasets",
            lambda *a, **k: [(TARGET, copy.deepcopy(data))],
            raising=True,
        )
        outside = tmp_path.parent / f"{tmp_path.name}-outside"
        try:
            with caplog.at_level(logging.WARNING, logger="rebrew.coverage.toml"):
                write_coverage_toml(tmp_path, outside)
            assert "outside the project tree" in caplog.text
            assert str(outside.resolve()) in caplog.text
            # The resolved path is recorded in-tree so doctor can keep
            # naming it after the export-time warning scrolls past.
            record = json.loads(
                (tmp_path / ".rebrew" / "coverage-exports.json").read_text(encoding="utf-8")
            )
            assert record["dirs"] == [str(outside.resolve())]
            caplog.clear()
            with caplog.at_level(logging.WARNING, logger="rebrew.coverage.toml"):
                write_coverage_toml(tmp_path, tmp_path / "snapshots")
            assert caplog.text == ""
        finally:
            for path in outside.glob("coverage-*.toml"):
                path.unlink()
            outside.rmdir()

    def test_target_with_a_path_separator_is_refused(
        self, write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
    ) -> None:
        """Target ids come from request paths; a filename cannot escape the
        db directory."""
        write(data)
        for bad in ("../coverage-server.dll", "sub/server.dll", "", "."):
            with pytest.raises(CoverageTomlError, match="is not a target name"):
                load_coverage_from(tmp_path / "db", bad)


def test_load_coverage_from_accepts_nfd_target_spelling(
    write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
) -> None:
    """An NFD target argument names the NFC file the writer stored.

    ``snapshot_from_document`` compared NFC but ``load_coverage_from``'s
    filename lookup did not, missing decomposing volumes' listings.
    """
    write(data)
    nfd = unicodedata.normalize("NFD", TARGET.replace("server", "café"))
    nfc = unicodedata.normalize("NFC", nfd)
    assert nfd != nfc
    # Store under the writer's NFC spelling, then load by NFD.
    stored = tmp_path / "db" / f"coverage-{TARGET}.toml"
    atomic_write_text(stored, render_coverage_toml(nfc, data, previous={}), encoding="utf-8")
    stored.rename(tmp_path / "db" / f"coverage-{nfc}.toml")
    snap = load_coverage_from(tmp_path / "db", nfd)
    assert snap.target == nfc


def test_lone_surrogate_in_a_name_still_renders_a_parsable_document() -> None:
    """A cp1252 byte read with surrogateescape must not poison the whole file.

    ``json.dumps`` escapes U+DC80 as ``\\udc80``, which TOML cannot express,
    so every reader would reject the document.
    """
    from rebrew.coverage.toml import render_coverage_toml

    data = copy.deepcopy(SAMPLE_DATA)
    fns = data["functions"]
    key = next(iter(fns))
    fns[key] = {**fns[key], "name": "Caf\udc80"}
    doc = tomllib.loads(render_coverage_toml(TARGET, data, previous={}))
    assert any(fn["name"] == "Caf\ufffd" for fn in doc["functions"])


def test_lone_surrogate_in_a_list_cell_still_renders() -> None:
    """List columns serialize through msgspec, which refuses surrogates outright.

    A disk-derived ``files`` entry with surrogateescape bytes becomes U+FFFD
    (like the name column), not an aborted export.
    """
    from rebrew.coverage.toml import render_coverage_toml

    data = copy.deepcopy(SAMPLE_DATA)
    fns = data["functions"]
    key = next(iter(fns))
    fns[key] = {**fns[key], "files": ["src/caf\udce9.c"]}
    doc = tomllib.loads(render_coverage_toml(TARGET, data, previous={}))
    assert any(fn.get("files") == ["src/caf\ufffd.c"] for fn in doc["functions"])


@pytest.mark.parametrize("files", ["a.c", "123", '["x.c"]'])
def test_a_string_list_cell_renders_as_written(files: str) -> None:
    """A hand-edited ``files`` that is one string stays that string.

    It is not JSON text: decoding it raised on ``a.c`` and turned ``123``
    into a number.
    """
    from rebrew.coverage.toml import render_coverage_toml

    data = copy.deepcopy(SAMPLE_DATA)
    fns = data["functions"]
    key = next(iter(fns))
    fns[key] = {**fns[key], "files": files}
    doc = tomllib.loads(render_coverage_toml(TARGET, data, previous={}))
    assert any(fn.get("files") == files for fn in doc["functions"])


def test_text_outside_the_bmp_and_del_round_trip(
    write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
) -> None:
    """``json.dumps`` writes non-BMP characters as surrogate pairs and DEL raw,
    both invalid TOML; a second export must still read the first
    (D-engines10-2001)."""
    key = next(iter(data["functions"]))
    name = "draw_\U0001f600\x7f"
    data["functions"][key] = {**data["functions"][key], "name": name}
    data["paths"] = {**data["paths"], "orig": "src/\U00020000"}
    write(data)
    snap = load_coverage_from(tmp_path / "db", TARGET)
    assert name in [fn.name for fn in snap.functions]
    assert write(data)


def test_global_ownership_round_trips_and_old_rows_do_not_become_owners(
    write: Callable[[dict[str, Any]], list[Path]], data: dict[str, Any], tmp_path: Path
) -> None:
    row = data["globals"]["0x10030000"]
    row.update(
        owners=["owner.c", "LIBCMT:heap.obj"], referenced_in=["use.c"], declared_in=["globals.h"]
    )
    write(data)
    symbol = next(
        g for g in load_coverage_from(tmp_path / "db", TARGET).globals if g.va == 0x10030000
    )
    assert symbol.owners == ("owner.c", "LIBCMT:heap.obj")
    assert symbol.referenced_in == ("use.c",)
    assert symbol.declared_in == ("globals.h",)

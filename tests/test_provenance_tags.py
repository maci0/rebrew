"""``PROVENANCE_TAGS`` is exactly the set of tags the shipped writers stamp.

The set exists so "who last wrote this row" is answerable from the store, and
``rebrew lint`` reports W031 for a tag outside it.  A tag no writer produces is
a name a reader must still keep recognizing, and a writer whose tag is missing
from the set makes its own tool report against its own output.  Both are
silent, so the suite reads the writers rather than a hand-copied list.
"""

from __future__ import annotations

import ast
import re
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from parse_util import assert_scan_parses_once, package_py_files, package_py_text

from rebrew.metadata.functions import PROVENANCE_TAGS

_SRC = Path(__file__).resolve().parent.parent / "src" / "rebrew"

#: ``updated_by="x"`` keyword and ``"updated_by": "x"`` dict entry.  A tag
#: threaded through a variable instead is covered by the ``document-unmatched``
#: round-trip below.
_LITERAL = re.compile(r"""["']?updated_by["']?[=:]\s*["']([a-z0-9-]+)["']""")


@cache
def _src_py_texts() -> tuple[tuple[str, str], ...]:
    """``(relpath, body)`` for every package ``.py``; AST and literal scans share it."""
    return tuple(
        (path.relative_to(_SRC).as_posix(), package_py_text(path))
        for path in package_py_files(_SRC)
    )


@cache
def _stamped_tags() -> set[str]:
    """Return every literal provenance tag the shipped writers emit.

    Cached for the process. The three callers read the same tree, and the
    suite does not rewrite those sources between them.
    """
    found: set[str] = set()
    for rel, source in _src_py_texts():
        if rel == "metadata/functions.py":
            continue  # declares the vocabulary and names tags in error text
        if "updated_by" not in source:
            continue  # neither form below can appear; parsing every file dominated the cost
        tree = ast.parse(source, filename=str(_SRC / rel))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if (
                        kw.arg == "updated_by"
                        and isinstance(kw.value, ast.Constant)
                        and isinstance(kw.value.value, str)
                    ):
                        found.add(kw.value.value)
            elif isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values, strict=True):
                    if (
                        isinstance(key, ast.Constant)
                        and key.value == "updated_by"
                        and isinstance(value, ast.Constant)
                        and isinstance(value.value, str)
                    ):
                        found.add(value.value)
    return found


class TestProvenanceVocabulary:
    def test_tag_scan_parses_each_file_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A second call does not parse. The count does not move with load."""
        assert_scan_parses_once(monkeypatch, _stamped_tags)

    def test_every_stamped_tag_is_declared(self) -> None:
        """A writer may not stamp a tag ``rebrew lint`` would report against."""
        undeclared = sorted(_stamped_tags() - PROVENANCE_TAGS)
        assert not undeclared, (
            "these tags are stamped by a writer but absent from "
            f"metadata.PROVENANCE_TAGS: {undeclared}"
        )

    def test_every_declared_tag_is_stamped(self) -> None:
        """A tag nothing stamps is a name every reader must still carry."""
        unstamped = sorted(PROVENANCE_TAGS - _stamped_tags())
        assert not unstamped, f"declared tags no shipped writer stamps: {unstamped}"

    def test_literal_scan_agrees_with_the_ast_scan(self) -> None:
        """The AST scan is the one under test; a regex backs it up cheaply."""
        text = "\n".join(source for _, source in _src_py_texts())
        assert set(_LITERAL.findall(text)) == _stamped_tags()


class TestBatchWriterStampsProvenance:
    def test_batch_write_records_the_pair(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import set_fields_batch

        assert (
            set_fields_batch(
                tmp_path,
                [
                    {
                        "module": "APP",
                        "va": 0x24000,
                        "fields": {"blocker": "x"},
                        "updated_by": "lint",
                    }
                ],
            )
            == 1
        )
        toml_text = (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8")
        assert 'updated_by = "lint"' in toml_text
        assert "updated_at" in toml_text

    def test_unknown_tag_is_rejected(self, tmp_path: Path) -> None:
        """The write fails loud rather than producing a W031 store."""
        from rebrew.metadata.functions import set_fields_batch

        with pytest.raises(ValueError, match="unknown provenance tag"):
            set_fields_batch(
                tmp_path,
                [
                    {
                        "module": "APP",
                        "va": 0x24000,
                        "fields": {"blocker": "x"},
                        "updated_by": "not-a-tool",
                    }
                ],
            )
        assert not (tmp_path / "rebrew-functions.toml").exists()


class TestFieldWriterProvenance:
    @pytest.mark.parametrize("writer", ["one", "several"])
    @pytest.mark.parametrize("existing", [False, True])
    def test_unknown_tag_cannot_change_the_store(
        self, tmp_path: Path, writer: str, existing: bool
    ) -> None:
        from rebrew.metadata.functions import get_entry, set_fields, update_field

        path = tmp_path / "rebrew-functions.toml"
        if existing:
            update_field(tmp_path, 0x24000, "note", "keep", "APP", updated_by="lint")
        before = path.read_bytes() if path.exists() else None
        with pytest.raises(ValueError, match="Unknown provenance tag"):
            if writer == "one":
                update_field(tmp_path, 0x24000, "note", "changed", "APP", updated_by="not-a-tool")
            else:
                set_fields(
                    tmp_path,
                    0x24000,
                    {"note": "changed", "size": 17},
                    "APP",
                    updated_by="not-a-tool",
                )
        assert (path.read_bytes() if path.exists() else None) == before
        assert get_entry(tmp_path, 0x24000, "APP").get("note") == ("keep" if existing else None)

    def test_unknown_stamp_keeps_the_open_entry_unchanged(self) -> None:
        from rebrew.metadata.functions import stamp_provenance

        entry = {"note": "keep", "updated_by": "lint", "updated_at": "2026-01-01T00:00:00+00:00"}
        before = dict(entry)
        with pytest.raises(ValueError, match="Unknown provenance tag"):
            stamp_provenance(entry, "not-a-tool")
        assert entry == before


class TestStampTimezone:
    def test_naive_now_is_read_as_utc_offsets(self) -> None:
        from datetime import datetime, timedelta, timezone

        from rebrew.metadata.document import stamp_now
        from rebrew.metadata.functions import stamp_provenance

        entry: dict[str, Any] = {}
        stamp_provenance(entry, "verify", now=datetime(2026, 1, 2, 3, 4, 5))  # ruff: ignore[call-datetime-without-tzinfo] -- naive datetime is the stamp input under test
        assert entry["updated_at"] == "2026-01-02T03:04:05+00:00"
        # An offset-aware caller instant is re-rendered in UTC, not leaked as-is.
        aware = datetime(2026, 1, 2, 5, 4, 5, tzinfo=timezone(timedelta(hours=2)))
        assert stamp_now(aware) == "2026-01-02T03:04:05+00:00"

    def test_the_default_stamp_ignores_the_build_epoch(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # updated_at records when the write happened; the build epoch pins
        # build outputs only.
        from datetime import UTC, datetime

        from rebrew.metadata.document import stamp_now

        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        before = datetime.now(UTC).replace(microsecond=0)
        stamped = datetime.fromisoformat(stamp_now(None, timespec="seconds"))
        assert stamped.timestamp() >= before.timestamp()


class TestUtcFromEpochNs:
    def test_nanosecond_stamp_rounds_down_not_up_through_float(self) -> None:
        # ns/1e9 as a float renders .123457 here; the stored instant is
        # .123456789, so the exact integer path must not round up.
        from rebrew.metadata.document import utc_from_epoch_ns

        assert utc_from_epoch_ns(1786003200123456789).isoformat() == (
            "2026-08-06T08:00:00.123456+00:00"
        )

    def test_last_representable_instant_does_not_overflow(self) -> None:
        # The float path overflows datetime at this stamp; integer
        # divmod renders the final microsecond of year 9999.
        from rebrew.metadata.document import utc_from_epoch_ns

        assert utc_from_epoch_ns(253402300799999999999).isoformat() == (
            "9999-12-31T23:59:59.999999+00:00"
        )

    def test_epoch_and_negative_instants(self) -> None:
        from rebrew.metadata.document import utc_from_epoch_ns

        assert utc_from_epoch_ns(0).isoformat() == "1970-01-01T00:00:00+00:00"
        assert utc_from_epoch_ns(-1).isoformat() == "1969-12-31T23:59:59.999999+00:00"


class TestParseStamp:
    @pytest.mark.parametrize("spelling", ["2026-01-02T03:04:05Z", "2026-01-02T03:04:05z"])
    def test_z_spellings_normalize_to_utc(self, spelling: str) -> None:
        from rebrew.metadata.document import parse_stamp

        assert parse_stamp(spelling, field="changed_at").isoformat() == "2026-01-02T03:04:05+00:00"

    @pytest.mark.parametrize("bad", ["garbage", "2026-01-02T03:04:05", ""])
    def test_unparseable_or_zoneless_raises_field_error(self, bad: str) -> None:
        from rebrew.metadata.document import parse_stamp

        with pytest.raises(ValueError, match="changed_at requires a timezone|ISO 8601"):
            parse_stamp(bad, field="changed_at")

    def test_unparseable_stamp_names_the_parse_failure_not_the_zone(self) -> None:
        from rebrew.metadata.document import parse_stamp

        for bad in ("garbage", "2026-13-02T03:04:05+00:00", "2026-01-02T03:04:05+00:00junk"):
            with pytest.raises(ValueError, match="changed_at is not an ISO 8601 timestamp"):
                parse_stamp(bad, field="changed_at")

    def test_history_event_accepts_lowercase_z(self) -> None:
        from rebrew.metadata.functions import _history_event

        row = {"old_status": "UNKNOWN", "new_status": "STUB", "updated_by": "x"}
        assert _history_event({**row, "changed_at": "2026-01-02T03:04:05z"})["changed_at"] == (
            "2026-01-02T03:04:05+00:00"
        )
        with pytest.raises(ValueError, match="status history changed_at is not an ISO 8601"):
            _history_event({**row, "changed_at": "garbage"})

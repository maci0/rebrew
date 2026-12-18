"""Rebinding checks other rows' claims without tomlkit-parsing every record."""

lazy from pathlib import Path

import pytest

from rebrew.metadata import lazydoc
from rebrew.metadata.binding_history import change_source_binding
from rebrew.metadata.functions import load_metadata, save_metadata

#: Enough rows that the store is segmented lazily under the patched threshold.
_ROWS = 80
_TARGET_VA = 0x1000
_OWNER_VA = 0x1010
_LAZY_MIN_CHARS = 4 * 1024


def _row(index: int) -> dict[str, object]:
    return {
        "file": f"f{index}.c",
        "name": f"fn{index}",
        "symbol": f"_fn{index}",
        "kind": "FUNCTION",
        "status": "RELOC",
        "size": 8,
    }


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(lazydoc, "LAZY_MIN_CHARS", _LAZY_MIN_CHARS)
    rows = {("S", _TARGET_VA + index * 0x10): _row(index) for index in range(_ROWS)}
    save_metadata(tmp_path, rows, expected_hash=None)
    assert (tmp_path / "rebrew-functions.toml").stat().st_size >= _LAZY_MIN_CHARS
    return tmp_path


def _identity(index: int) -> dict[str, str]:
    row = _row(index)
    return {key: str(row[key]) for key in ("file", "name", "symbol", "kind")}


def _count_parsed_records(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    parsed: list[int] = []
    original = lazydoc._Chunk.parsed

    def counting(self: lazydoc._Chunk) -> object:
        if self.doc is None:
            parsed.append(1)
        return original(self)

    monkeypatch.setattr(lazydoc._Chunk, "parsed", counting)
    return parsed


def test_rebind_parses_only_the_rows_it_edits(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parsed = _count_parsed_records(monkeypatch)
    report = change_source_binding(
        project,
        "S",
        _TARGET_VA,
        reason="reviewed",
        identity={"file": "new.c", "name": "renamed", "symbol": "_renamed", "kind": "FUNCTION"},
        project_root=project,
    )
    assert report["action"] == "rebind"
    assert len(parsed) == 1
    row = load_metadata(project)[("S", _TARGET_VA)]
    assert (row["file"], row["name"]) == ("new.c", "renamed")


@pytest.mark.parametrize(
    "stolen", [{"name": "fn1"}, {"symbol": "_fn1"}], ids=["same-name", "same-symbol"]
)
def test_rebind_refuses_a_definition_another_row_owns(
    project: Path, monkeypatch: pytest.MonkeyPatch, stolen: dict[str, str]
) -> None:
    identity = {**_identity(1), "name": "other", "symbol": "_other", **stolen}
    parsed = _count_parsed_records(monkeypatch)
    with pytest.raises(ValueError, match=rf"already belongs to S\.0x{_OWNER_VA:x}"):
        change_source_binding(
            project, "S", _TARGET_VA, reason="reviewed", identity=identity, project_root=project
        )
    assert len(parsed) == 1
    # Refusal must be atomic: target row unchanged, owner row still owns fn1.
    rows = load_metadata(project)
    assert (rows[("S", _TARGET_VA)]["file"], rows[("S", _TARGET_VA)]["name"]) == ("f0.c", "fn0")
    assert (rows[("S", _OWNER_VA)]["file"], rows[("S", _OWNER_VA)]["name"]) == ("f1.c", "fn1")


def test_rebind_may_reuse_the_definition_of_a_retired_row(project: Path) -> None:
    change_source_binding(project, "S", _OWNER_VA, reason="wrong claim", project_root=project)
    change_source_binding(
        project,
        "S",
        _TARGET_VA,
        reason="reviewed",
        identity=_identity(1),
        project_root=project,
    )
    row = load_metadata(project)[("S", _TARGET_VA)]
    assert (row["file"], row["name"]) == ("f1.c", "fn1")


def test_history_predicates_reuse_prevalidated_history(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.metadata import binding_history

    calls: list[int] = []
    original = binding_history.validated_history

    def counting(entry: dict[str, object]) -> list[dict[str, object]]:
        calls.append(1)
        return original(entry)

    monkeypatch.setattr(binding_history, "validated_history", counting)
    change_source_binding(project, "S", _OWNER_VA, reason="wrong claim", project_root=project)
    entry = load_metadata(project)[("S", _OWNER_VA)]
    calls.clear()
    validated = original(entry)
    assert binding_history.historical_source_anchor(
        entry, project / "f1.c", "fn1", project, project, validated=validated
    )
    assert not binding_history.retired_source_elsewhere(
        entry, "fn1", project / "f1.c", project, project, validated=validated
    )
    assert calls == []


def test_fast_history_memo_misses_on_in_place_row_mutation() -> None:
    """A writer mutating the shared row's history must not serve stale memo.

    ``_fast_binding_history_for_anchor`` keys its memo on ``id(stored)``;
    without a content fingerprint, replacing/appending
    ``stored["binding_history"]`` (what binding-history writers do)
    returned the pre-mutation validated copy for the snapshot's life.
    """
    from rebrew.metadata.binding_history import validate_binding_history, validated_history
    from rebrew.metadata.bindings import _fast_binding_history_for_anchor, clear_metadata_indexes

    def event(reason: str) -> dict[str, object]:
        return {
            "action": "retire",
            "reason": reason,
            "changed_at": "2026-01-01T00:00:00Z",
            "previous": {},
            "replacement": {},
            "counterpart_va": 0,
        }

    clear_metadata_indexes()
    stored: dict[str, object] = {"binding_history": validate_binding_history([event("first")])}
    functions: dict[tuple[str, int], dict[str, object]] = {}
    assert len(_fast_binding_history_for_anchor(stored, functions, validated_history)) == 1
    stored["binding_history"] = validate_binding_history([event("first"), event("second")])
    assert len(_fast_binding_history_for_anchor(stored, functions, validated_history)) == 2
    hist = stored["binding_history"]
    assert isinstance(hist, list)
    hist.append(validate_binding_history([event("third")])[0])
    assert len(_fast_binding_history_for_anchor(stored, functions, validated_history)) == 3
    clear_metadata_indexes()


class TestHistoricalSourcePaths:
    """Per-target batch callers share one validation of an unchanged store."""

    @staticmethod
    def _event(file: str) -> dict[str, object]:
        return {
            "action": "retire",
            "reason": "reviewed",
            "changed_at": "2026-10-31T00:00:00+00:00",
            "previous": {"file": file},
            "replacement": {},
            "counterpart_va": 0,
        }

    def test_unchanged_store_validates_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata import binding_history

        rows: dict[tuple[str, int], dict[str, object]] = {
            ("S", 1): {"binding_history": [self._event("old.c")]},
            ("S", 2): {},
        }
        calls: list[object] = []
        original = binding_history.validated_history

        def counted(row: dict[str, object]) -> object:
            calls.append(row)
            return original(row)

        monkeypatch.setattr(binding_history, "validated_history", counted)
        first = binding_history.historical_source_paths(rows, tmp_path, tmp_path)
        second = binding_history.historical_source_paths(rows, tmp_path, tmp_path)
        assert first == second == {tmp_path.resolve() / "old.c"}
        assert len(calls) == 1

        rows[("S", 2)]["binding_history"] = [self._event("new.c")]
        third = binding_history.historical_source_paths(rows, tmp_path, tmp_path)
        assert third == {tmp_path.resolve() / "old.c", tmp_path.resolve() / "new.c"}
        assert len(calls) == 3

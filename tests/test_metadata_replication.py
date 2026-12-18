"""Ordered read failover, replicated writes and durable recovery contracts."""

import json
import sqlite3
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing, contextmanager
from multiprocessing import get_context
from pathlib import Path
from typing import Any, Never
lazy from collections.abc import Generator

import pytest
import tomlkit

from rebrew.config import load_config
from rebrew.metadata.functions import get_entry, update_field
from rebrew.metadata.replication import JOURNAL_PATH, MetadataConflictError
from rebrew.metadata.sqlite import (
    MetadataStorageError,
    MetadataUnavailableError,
    SqliteStore,
    reading,
)
from rebrew.metadata.storage import backend_routes, metadata_store, project_metadata_stores
from rebrew.metadata_transfer import reconcile_metadata


def _project(root: Path, reads: list[str] | None = None, writes: list[str] | None = None) -> Any:
    root.mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(exist_ok=True)
    doc = {
        "project": {"default_target": "game", "shared_dir": ""},
        "targets": {"game": {"binary": "game.exe", "reversed_dir": "src", "module": "GAME"}},
        "metadata": {
            "read_backends": reads or ["sqlite", "toml"],
            "write_backends": writes or ["sqlite", "toml"],
        },
    }
    (root / "rebrew-project.toml").write_text(tomlkit.dumps(doc))
    return load_config(root)


def _raw(root: Path, backend: str, name: str = "rebrew-functions.toml") -> Any:
    return metadata_store(root / name, backend=backend, root=root)


def _reconcile_process(root: str) -> dict[str, Any]:
    return reconcile_metadata(load_config(Path(root)))


def _require_spawn_pool() -> None:
    # A spawn ProcessPoolExecutor builds its call queue on a named semaphore
    # (/dev/shm); restricted containers deny it (PermissionError) though
    # spawn Processes still run. Probe the pool itself and skip, not fail.
    try:
        with ProcessPoolExecutor(1, mp_context=get_context("spawn")):
            pass
    except PermissionError as exc:
        pytest.skip(f"spawn ProcessPoolExecutor unavailable (named semaphore denied): {exc}")


def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    # Every SQLite read path (read, text, exists, fingerprint) opens the
    # database through _reader, which raises this error for a real outage.
    @contextmanager
    def reader(self: SqliteStore) -> Generator[Never]:
        raise MetadataUnavailableError("offline")
        yield

    @contextmanager
    def transaction(self: SqliteStore) -> Generator[None]:
        raise MetadataUnavailableError("offline")
        yield

    monkeypatch.setattr(SqliteStore, "_reader", reader)
    monkeypatch.setattr(SqliteStore, "transaction", transaction)


class TestRoutingConfig:
    @pytest.mark.parametrize(
        "raw",
        [
            {"read_backends": []},
            {"write_backends": []},
            {"read_backends": ["missing"]},
            {"write_backends": ["sqlite", "sqlite"]},
            {"backend": "sqlite", "read_backends": ["toml"]},
            {"read_backends": "sqlite"},
            {"write_backends": [False]},
        ],
    )
    def test_invalid_routes_rejected(self, raw: dict[str, str | list[str] | list[bool]]) -> None:
        with pytest.raises(ValueError):
            backend_routes(raw)

    def test_read_and_write_lists_are_independent(self) -> None:
        assert backend_routes({"read_backends": ["sqlite"], "write_backends": ["toml"]}) == (
            ("sqlite",),
            ("toml",),
        )


class TestMetadataReplication:
    def test_domain_writes_reach_all_stores_and_discovery_preserves_routing(
        self, tmp_path: Path
    ) -> None:
        cfg = _project(tmp_path)
        assert cfg.metadata_read_backends == ("sqlite", "toml")
        update_field(tmp_path, 0x1000, "NOTE", "shared", "GAME")
        assert _raw(tmp_path, "sqlite").read("test") == _raw(tmp_path, "toml").read("test")
        stores = project_metadata_stores(tmp_path)
        assert [store.path.name for store in stores] == ["rebrew-functions.toml"]
        stores[0].write({"format": 3}, "test")
        assert _raw(tmp_path, "sqlite").read("test") == {"format": 3}
        assert _raw(tmp_path, "toml").read("test") == {"format": 3}

    def test_reads_fall_back_only_when_unavailable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        _raw(tmp_path, "toml").write({"format": 3, "note": "fallback"}, "test")
        # An available preferred backend lacking this document is authoritative
        # (one holding no document is unprovisioned; see the fresh-clone test).
        sqlite_data = _raw(tmp_path, "sqlite", "rebrew-data.toml")
        with sqlite_data.transaction():
            sqlite_data.write({"format": 2}, "test")
        assert metadata_store(tmp_path / "rebrew-functions.toml").read("test") == {}
        _offline(monkeypatch)
        assert metadata_store(tmp_path / "rebrew-functions.toml").read("test")["note"] == "fallback"

    def test_corruption_does_not_trigger_failover(self, tmp_path: Path) -> None:
        _project(tmp_path)
        _raw(tmp_path, "toml").write({"format": 3}, "test")
        (tmp_path / "rebrew-metadata.sqlite3").write_bytes(b"corrupt")
        with pytest.raises(MetadataStorageError):
            metadata_store(tmp_path / "rebrew-functions.toml").read("test")

    def test_failed_writer_is_queued_and_replayed_after_recovery(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _require_spawn_pool()
        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "before", "GAME")
        with monkeypatch.context() as patch:
            _offline(patch)
            update_field(tmp_path, 0x1000, "NOTE", "offline update", "GAME")
            assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "offline update"
        assert _raw(tmp_path, "sqlite").read("test")["GAME.0x00001000"]["note"] == "before"
        # Recovery reads apply the committed journal overlay instead of serving stale values.
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "offline update"
        # spawn, not the default fork server: that one is the op supervisor's (rebrew.ops.supervise).
        with ProcessPoolExecutor(1, mp_context=get_context("spawn")) as pool:
            report = pool.submit(_reconcile_process, str(tmp_path)).result(timeout=30)
        assert not any(item["pending"] for item in report["items"])
        assert _raw(tmp_path, "sqlite").read("test") == _raw(tmp_path, "toml").read("test")

    def test_next_write_automatically_replays_other_pending_documents(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        with monkeypatch.context() as patch:
            _offline(patch)
            metadata_store(tmp_path / "rebrew-data.toml").write({"format": 2}, "test")
        update_field(tmp_path, 0x1000, "NOTE", "trigger", "GAME")
        assert _raw(tmp_path, "sqlite", "rebrew-data.toml").read("test") == {"format": 2}

    def test_deleted_document_does_not_resurrect(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "old", "GAME")
        with monkeypatch.context() as patch:
            _offline(patch)
            metadata_store(tmp_path / "rebrew-functions.toml").remove()
        assert not metadata_store(tmp_path / "rebrew-functions.toml").exists()
        reconcile_metadata(cfg)
        assert not _raw(tmp_path, "sqlite").exists()
        assert not _raw(tmp_path, "toml").exists()
        assert project_metadata_stores(tmp_path) == ()

    def test_preview_creates_no_storage(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        before = set(tmp_path.rglob("*"))
        reconcile_metadata(cfg, dry_run=True)
        assert set(tmp_path.rglob("*")) == before

    def test_failed_body_rolls_back_all_documents_and_journal(self, tmp_path: Path) -> None:
        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "before", "GAME")
        journal = (tmp_path / JOURNAL_PATH).read_bytes()
        store = metadata_store(tmp_path / "rebrew-functions.toml")
        with pytest.raises(RuntimeError, match="abort"), store.transaction():
            update_field(tmp_path, 0x1000, "NOTE", "temporary", "GAME")
            metadata_store(tmp_path / "rebrew-data.toml").write({"format": 2}, "test")
            assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "temporary"
            raise RuntimeError("abort")
        assert (tmp_path / JOURNAL_PATH).read_bytes() == journal
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "before"
        for backend in ("sqlite", "toml"):
            assert not _raw(tmp_path, backend, "rebrew-data.toml").exists()

    def test_independent_changes_are_preserved_as_a_conflict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "base", "GAME")
        with monkeypatch.context() as patch:
            _offline(patch)
            update_field(tmp_path, 0x1000, "NOTE", "local", "GAME")
        sqlite = _raw(tmp_path, "sqlite")
        doc = sqlite.read("test", roundtrip=True)
        doc["GAME.0x00001000"]["note"] = "independent"
        sqlite.write(doc, "test")
        before = sqlite.snapshot()
        with pytest.raises(MetadataConflictError):
            reconcile_metadata(cfg)
        assert sqlite.snapshot() == before
        assert _raw(tmp_path, "toml").read("test")["GAME.0x00001000"]["note"] == "local"

    def test_noop_writes_do_not_advance_timestamp(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml")
        store.write({"format": 3}, "test")
        before = store.fingerprint()
        store.write({"format": 3}, "test")
        assert store.fingerprint() == before

    def test_a_build_epoch_pins_neither_the_node_nor_the_journal_stamp(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Two writers on one replica must never share a node id, and the
        journal stamp is when the write happened: ``SOURCE_DATE_EPOCH``
        (nix shells export it) pins build outputs, not these."""
        import shutil
        import time
        import tomllib

        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        start = time.time_ns()
        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "shared", "GAME")
        first = (tmp_path / JOURNAL_PATH).read_bytes()
        shutil.rmtree(tmp_path / ".rebrew")
        _raw(tmp_path, "sqlite").location.unlink(missing_ok=True)
        for name in ("rebrew-functions.toml", "rebrew-data.toml"):
            (tmp_path / name).unlink(missing_ok=True)
        # A replay is a fresh process; drop the in-process load/view caches
        # keyed by store fingerprints so run two re-reads the files it finds.
        import rebrew.metadata.replication as replication

        replication._LOADED.clear()
        replication._VIEWS.clear()
        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "shared", "GAME")
        second = (tmp_path / JOURNAL_PATH).read_bytes()
        first_doc, second_doc = tomllib.loads(first.decode()), tomllib.loads(second.decode())
        assert first_doc["node"] != second_doc["node"]
        assert max(r["updated_at_ns"] for r in first_doc["records"].values()) >= start

    def test_commit_failure_is_recovered_without_losing_the_committed_operation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "before", "GAME")
        original = SqliteStore.transaction

        @contextmanager
        def fail_commit(self: SqliteStore) -> Generator[None]:
            with original(self):
                yield
                if self.path.name == "metadata-replication.toml":
                    raise OSError("injected commit failure")

        with monkeypatch.context() as patch:
            patch.setattr(SqliteStore, "transaction", fail_commit)
            update_field(tmp_path, 0x1000, "NOTE", "after", "GAME")
        assert _raw(tmp_path, "sqlite").read("test")["GAME.0x00001000"]["note"] == "before"
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "after"
        reconcile_metadata(cfg)
        assert _raw(tmp_path, "sqlite").read("test")["GAME.0x00001000"]["note"] == "after"

    def test_read_discovery_keeps_newer_recreations_after_local_tombstone(
        self, tmp_path: Path
    ) -> None:
        cfg = _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml")
        store.write({"format": 3}, "test")
        store.remove()
        # A deliberate external recreation is newer than its backend's known tombstone.
        _raw(tmp_path, "sqlite").write({"format": 3}, "test")
        assert project_metadata_stores(tmp_path)[0].path == store.path
        reconcile_metadata(cfg)
        assert _raw(tmp_path, "toml").exists()

    def test_read_and_write_use_separate_backend_lists(self, tmp_path: Path) -> None:
        _project(tmp_path, reads=["sqlite"], writes=["toml"])
        store = metadata_store(tmp_path / "rebrew-functions.toml")
        store.write({"format": 3}, "test")
        assert store.read("test") == {"format": 3}
        assert _raw(tmp_path, "toml").exists() and not _raw(tmp_path, "sqlite").exists()

    def test_reconcile_cli_reports_unavailable_writer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.metadata_cli import app

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "base", "GAME")
        monkeypatch.chdir(tmp_path)
        _offline(monkeypatch)
        result = CliRunner().invoke(app, ["reconcile", "--json"])
        assert result.exit_code == 0, result.output
        assert '"pending":true' in result.output

    def test_replication_journal_survives_toml_backup_restore(self, tmp_path: Path) -> None:
        from rebrew.metadata.sqlite import backup_metadata_toml, restore_metadata_toml

        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "backup", "GAME")
        before = (tmp_path / JOURNAL_PATH).read_bytes()
        bundle = backup_metadata_toml(tmp_path, tmp_path.parent / f"{tmp_path.name}-backup")
        (tmp_path / JOURNAL_PATH).chmod(0o644)
        (tmp_path / JOURNAL_PATH).write_text("corrupted")
        restore_metadata_toml(bundle, tmp_path)
        assert (tmp_path / JOURNAL_PATH).read_bytes() == before
        reconcile_metadata(cfg)

    def test_coordinated_source_failure_leaves_no_replication_commit(self, tmp_path: Path) -> None:
        from rebrew.metadata.coordinated import coordinated_inputs, coordinated_transaction

        _project(tmp_path)
        source = tmp_path / "src/a.c"
        source.write_text("int a;\n")
        before = coordinated_inputs(tmp_path, [source])
        with (
            pytest.raises(RuntimeError, match="abort"),
            coordinated_transaction(tmp_path, [source], expected_inputs=before) as stage,
        ):
            stage.publish(source, b"int b;\n")
            update_field(tmp_path, 0x1000, "NOTE", "temporary", "GAME")
            raise RuntimeError("abort")
        assert source.read_text() == "int a;\n"
        assert not (tmp_path / JOURNAL_PATH).exists()
        assert project_metadata_stores(tmp_path) == ()

    def test_copying_a_checkout_does_not_reuse_its_writer_identity(self, tmp_path: Path) -> None:
        import shutil

        first, second = tmp_path / "one", tmp_path / "two"
        cfg = _project(first)
        update_field(first, 0x1000, "NOTE", "base", "GAME")
        shutil.copytree(first, second)
        update_field(first, 0x1000, "NOTE", "first", "GAME")
        update_field(second, 0x1000, "NOTE", "second", "GAME")
        first_node = tomlkit.parse((first / JOURNAL_PATH).read_text())["node"]
        second_node = tomlkit.parse((second / JOURNAL_PATH).read_text())["node"]
        assert first_node != second_node
        database = first / "rebrew-metadata.sqlite3"
        database.chmod(0o644)
        shutil.copy2(second / database.name, database)
        with pytest.raises(MetadataConflictError):
            reconcile_metadata(cfg)

    def test_an_unstamped_changed_replica_is_not_silently_overwritten(self, tmp_path: Path) -> None:
        from rebrew.metadata.replication import STATE_PATH

        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "known", "GAME")
        SqliteStore(tmp_path / STATE_PATH, tmp_path).remove()
        _raw(tmp_path, "sqlite").write({"format": 3}, "test")
        with pytest.raises(MetadataConflictError):
            reconcile_metadata(cfg)
        assert _raw(tmp_path, "sqlite").read("test") == {"format": 3}

    def test_distinct_unstamped_copies_require_review(self, tmp_path: Path) -> None:
        cfg = _project(tmp_path)
        _raw(tmp_path, "sqlite").write({"format": 3, "note": "one"}, "test")
        _raw(tmp_path, "toml").write({"format": 3, "note": "two"}, "test")
        with pytest.raises(MetadataConflictError):
            reconcile_metadata(cfg)
        assert not (tmp_path / JOURNAL_PATH).exists()


def test_session_scope_hashes_surrogateescape_root(tmp_path: Path) -> None:
    """A root named with an invalid-UTF-8 byte hashes instead of raising.

    ``Path`` text for such a name carries lone surrogates (surrogateescape);
    the scope digest's strict ``.encode()`` raised ``UnicodeEncodeError``
    before any replication could start.
    """
    import os

    from rebrew.metadata.files import TomlStore
    from rebrew.metadata.replication import RoutedStore, _Session

    bad_root = tmp_path / os.fsdecode(b"bad\xffdir")
    bad_root.mkdir()
    route = RoutedStore(
        bad_root / "rebrew-functions.toml",
        bad_root,
        ("toml",),
        ("toml",),
        {"toml": TomlStore},
    )
    session = _Session(route)
    assert len(session.scope) == 16
    other_root = tmp_path / os.fsdecode(b"bad\xfedir")
    other_root.mkdir()
    other = _Session(
        RoutedStore(
            other_root / "rebrew-functions.toml",
            other_root,
            ("toml",),
            ("toml",),
            {"toml": TomlStore},
        )
    )
    assert other.scope != session.scope


def test_failed_document_listing_marks_replica_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """``_Session.keys()`` learns a replica's unseen documents only by
    listing them; a failed listing must log and mark the replica pending
    (like ``collect``/``open``), not read as "holds nothing more"."""
    import logging

    from rebrew.metadata.files import TomlStore
    from rebrew.metadata.replication import RoutedStore, _Session

    root = tmp_path / "proj"
    root.mkdir()
    route = RoutedStore(
        root / "rebrew-functions.toml",
        root,
        ("toml",),
        ("toml",),
        {"toml": TomlStore},
    )
    session = _Session(route)
    session.states["toml"] = {}

    class _Store:
        def documents(self, recursive: bool = False) -> Never:  # type: ignore[no-untyped-def]
            raise OSError("listing wedged")

    monkeypatch.setattr(route, "store", lambda *args: _Store())
    with caplog.at_level(logging.WARNING, logger="rebrew.metadata.replication"):
        keys = session.keys()
    assert keys == set()
    assert "toml" in session.pending
    assert "document listing failed" in caplog.text


_AWKWARD = "q\"\\ back\nslash\ttab \x01ctl \x7fdel é \U0001f600 ''' end"


class TestReplicationHotPaths:
    """Large stores must not pay tomlkit round-trips on every replicated operation."""

    def test_state_render_round_trips_through_the_loader(self, tmp_path: Path) -> None:
        import rebrew.metadata.replication as replication
        from rebrew.metadata.files import TomlStore
        from rebrew.metadata.replication import _load, _Record, _save

        content = tomlkit.dumps({"a": {"s": _AWKWARD}})
        records = {
            "rebrew-functions.toml": _Record({"node:x": 3, 'odd "node"': 1}, 7, content, False),
            "rebrew-data.toml": _Record({"n": 1}, 9, "", True),
        }
        store = TomlStore(tmp_path / "state.toml", tmp_path)
        _save(store, records, 'node "id"')
        replication._LOADED.clear()
        loaded, node = _load(store)
        assert node == 'node "id"'
        assert loaded == records
        assert loaded["rebrew-functions.toml"].digest == records["rebrew-functions.toml"].digest

    def test_a_saved_state_loads_without_parsing_the_text_it_wrote(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The next commit's load of the journal and TOML state reuses what the save rendered."""
        import rebrew.metadata.replication as replication
        from rebrew.metadata.files import TomlStore
        from rebrew.metadata.replication import _load, _Record, _save

        content = tomlkit.dumps({"a": {"s": _AWKWARD}})
        records = {
            "rebrew-functions.toml": _Record({"node:x": 3, 'odd "node"': 1}, 7, content, False),
            "rebrew-data.toml": _Record({"n": 1}, 9, "", True),
        }
        store = TomlStore(tmp_path / "state.toml", tmp_path)
        _save(store, records, 'node "id"')
        real = replication._parse_state

        def refuse(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("saved state parsed again")

        monkeypatch.setattr(replication, "_parse_state", refuse)
        primed, node = _load(store)
        monkeypatch.setattr(replication, "_parse_state", real)
        replication._LOADED.clear()
        parsed = _load(store)
        assert (primed, node) == parsed
        assert list(primed) == list(parsed[0]) == list(records)
        assert [r.digest for r in primed.values()] == [r.digest for r in parsed[0].values()]
        # Another writer's text under the same path is parsed, not taken from the save.
        store.write_text(
            replication._render_state({"rebrew-data.toml": records["rebrew-data.toml"]}, ""),
        )
        assert list(_load(store)[0]) == ["rebrew-data.toml"]

    def test_state_load_trusts_the_digest_once_the_content_hash_matches(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.replication as replication
        from rebrew.metadata.files import TomlStore

        content = tomlkit.dumps({"a": {"s": _AWKWARD}})
        record = replication._Record({"node:x": 1}, 7, content, False)
        expected = record.digest
        store = TomlStore(tmp_path / "state.toml", tmp_path)
        replication._save(store, {"rebrew-functions.toml": record}, "")
        replication._LOADED.clear()

        def refuse(*args: Any, **kwargs: Any) -> str:
            raise AssertionError("semantic digest computed while loading state")

        monkeypatch.setattr(replication, "_digest", refuse)
        loaded, _ = replication._load(store)
        assert loaded["rebrew-functions.toml"].digest == expected

    def test_state_without_content_hash_still_verifies_the_digest(self, tmp_path: Path) -> None:
        import rebrew.metadata.replication as replication
        from rebrew.metadata.files import TomlStore

        content = tomlkit.dumps({"a": {"s": "x"}})
        record = replication._Record({"node:x": 1}, 7, content, False)
        rendered = replication._render_state({"rebrew-functions.toml": record}, "")
        # The layout releases before 6.59.0 wrote: format 1, no content hash.
        old = "\n".join(
            line for line in rendered.split("\n") if not line.startswith("content_sha256 = ")
        ).replace("format = 2\n", "format = 1\n", 1)
        (tmp_path / "state.toml").write_text(old)
        store = TomlStore(tmp_path / "state.toml", tmp_path)
        replication._LOADED.clear()
        loaded, _ = replication._load(store)
        assert loaded["rebrew-functions.toml"].digest == record.digest
        (tmp_path / "state.toml").write_text(old.replace('digest = "', 'digest = "0', 1))
        replication._LOADED.clear()
        with pytest.raises(MetadataStorageError, match="digest mismatch"):
            replication._load(TomlStore(tmp_path / "state.toml", tmp_path))

    def test_state_with_tampered_content_is_rejected(self, tmp_path: Path) -> None:
        import rebrew.metadata.replication as replication
        from rebrew.metadata.files import TomlStore

        content = tomlkit.dumps({"a": {"s": "x"}})
        record = replication._Record({"node:x": 1}, 7, content, False)
        rendered = replication._render_state({"rebrew-functions.toml": record}, "")
        tampered = rendered.replace('s = "x"', 's = "y"').replace('s = \\"x\\"', 's = \\"y\\"')
        assert tampered != rendered
        (tmp_path / "state.toml").write_text(tampered)
        replication._LOADED.clear()
        with pytest.raises(MetadataStorageError, match="content hash mismatch"):
            replication._load(TomlStore(tmp_path / "state.toml", tmp_path))

    def test_identical_replica_contents_share_hash_but_verify_each_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import tomllib

        import rebrew.metadata.replication as replication
        from rebrew.metadata.files import TomlStore

        key = "rebrew-functions.toml"
        journal = TomlStore(tmp_path / JOURNAL_PATH, tmp_path)
        replica = TomlStore(tmp_path / "replica.toml", tmp_path)
        content = 'note = "same"\n'
        record = replication._Record({"node:x": 1}, 7, content, False)
        replica_record = replication._Record({"node:y": 2}, 8, content, False)
        replication._save(journal, {key: record}, "journal")
        rendered = replication._render_state({key: replica_record}, "")
        replica.write_text(rendered)
        seen: list[str] = []
        raw_hash = replication._content_sha256

        def counted(text: str) -> str:
            seen.append(text)
            return raw_hash(text)

        monkeypatch.setattr(replication, "_content_sha256", counted)
        known, _ = replication._load(journal)
        loaded, _ = replication._load(replica, known)
        assert loaded == {key: replica_record}
        assert loaded[key].content is known[key].content
        assert seen == [content]

        replica.write_text(rendered.replace('content_sha256 = "', 'content_sha256 = "0'))
        with pytest.raises(MetadataStorageError, match="content hash mismatch"):
            replication._load(replica, known)
        assert seen == [content]

        # An equivalent escape still decodes, and a change with the old hash fails.
        replica.write_text(rendered.replace("same", r"s\u0061me"))
        assert replication._load(replica, known)[0] == {key: replica_record}

        replica.write_text(rendered.replace("same", "fake"))
        with pytest.raises(MetadataStorageError, match="content hash mismatch"):
            replication._load(replica, known)

        replica.write_text(rendered.replace("same", r"s\qme"))
        with pytest.raises(tomllib.TOMLDecodeError, match="Unescaped"):
            replication._load(replica, known)

    def test_store_text_and_write_text(self, tmp_path: Path) -> None:
        _project(tmp_path)
        content = tomlkit.dumps({"format": 3, "x": {"s": _AWKWARD}})
        for backend in ("toml", "sqlite"):
            store = _raw(tmp_path, backend, "rebrew-data.toml")
            assert store.text() is None
            with store.transaction():
                store.write_text(content)
            assert store.text() == content
            assert store.read("test") == tomlkit.parse(content).unwrap()

    def test_fragmented_toml_store_keeps_records_in_their_fragment(self, tmp_path: Path) -> None:
        from rebrew.metadata.files import TomlStore

        main = tmp_path / "rebrew-data.toml"
        main.write_text('format = 2\n\n["GAME.0x1000"]\nname = "a"\n')
        fragment = tmp_path / "rebrew-data.d" / "extra.toml"
        fragment.parent.mkdir()
        fragment.write_text('["GAME.0x2000"]\nname = "b"\n')
        store = TomlStore(main, tmp_path)
        merged = store.text()
        assert merged is not None
        assert tomlkit.parse(merged).unwrap()["GAME.0x2000"] == {"name": "b"}
        store.write_text(merged.replace('name = "b"', 'name = "c"'))
        assert 'name = "c"' in fragment.read_text()
        assert "0x2000" not in main.read_text()

    def test_reconcile_publishes_without_tomlkit_round_trips(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "shared", "GAME")
        edited = _raw(tmp_path, "toml").read("test", roundtrip=True)
        edited["GAME.0x00001000"]["note"] = "edited"
        _raw(tmp_path, "toml").write(edited, "external edit")

        def refuse(*args: Any, **kwargs: Any) -> Any:
            raise AssertionError("tomlkit round-trip on a replication hot path")

        monkeypatch.setattr(tomlkit, "parse", refuse)
        monkeypatch.setattr(tomlkit, "dumps", refuse)
        reconcile_metadata(cfg)
        assert "edited" in (_raw(tmp_path, "sqlite").text() or "")

    def test_repeated_fingerprint_resolves_the_view_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "first", "GAME")
        fetches: list[int] = []
        text = SqliteStore.text

        def counting(self: SqliteStore) -> str | None:
            fetches.append(1)
            return text(self)

        monkeypatch.setattr(SqliteStore, "text", counting)
        store = metadata_store(tmp_path / "rebrew-functions.toml", root=tmp_path)
        first = store.fingerprint()
        fetched = len(fetches)
        assert fetched > 0
        with monkeypatch.context() as warm:

            def unexpected_handle(self: SqliteStore, path: Path, root: Path) -> None:
                pytest.fail(f"rebuilt a warm SQLite handle for {path} in {root}")

            warm.setattr(SqliteStore, "__init__", unexpected_handle)
            assert [store.fingerprint() for _ in range(5)] == [first] * 5
        assert len(fetches) == fetched
        update_field(tmp_path, 0x1000, "NOTE", "second", "GAME")
        assert store.fingerprint() != first

    def test_named_document_token_reuses_the_builtin_store_and_checks_routing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.files import TomlStore
        from rebrew.metadata.functions import LIBRARY_METADATA_FILE
        from rebrew.metadata.sqlite import reading
        from rebrew.metadata.storage import named_documents_token

        _project(tmp_path)
        library = _raw(tmp_path, "sqlite", LIBRARY_METADATA_FILE)
        library.write({"cflags": "/O1"}, "test")
        constructions: list[Path] = []
        init = SqliteStore.__init__

        def counted(self: SqliteStore, path: Path, root: Path) -> None:
            constructions.append(path)
            init(self, path, root)

        with reading():
            before = named_documents_token(tmp_path, LIBRARY_METADATA_FILE)
            assert before is not None
            monkeypatch.setattr(SqliteStore, "__init__", counted)
            assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) == before
            assert not constructions

            TomlStore(tmp_path / JOURNAL_PATH, tmp_path).write_text("# changed\n", "test")
            assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) != before
            _project(tmp_path, reads=["toml", "sqlite"])
            assert named_documents_token(tmp_path, LIBRARY_METADATA_FILE) is None

    def test_library_override_lookup_walks_once_until_a_library_document_changes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.functions as functions
        from rebrew.metadata.functions import (
            LIBRARY_METADATA_FILE,
            clear_library_override_cache,
            library_override_fingerprint,
        )

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "provisions the database", "GAME")
        source_dir = tmp_path / "src" / "unit"
        source_dir.mkdir()
        clear_library_override_cache()
        walks: list[int] = []
        walk = functions.nearest_library_metadata_path

        def counting(start: Path | str, root: Path | str | None = None) -> Path | None:
            walks.append(1)
            return walk(start, root)

        monkeypatch.setattr(functions, "nearest_library_metadata_path", counting)
        assert library_override_fingerprint(source_dir, tmp_path) is None
        assert [library_override_fingerprint(source_dir, tmp_path) for _ in range(8)] == [None] * 8
        assert len(walks) == 1

        library = metadata_store(tmp_path / "src" / LIBRARY_METADATA_FILE, root=tmp_path)
        with library.transaction():
            library.write({"toolchain": "msvc-6.0-sp6"}, "test")
        found = library_override_fingerprint(source_dir, tmp_path)
        assert len(walks) == 2
        assert found is not None and found[0].endswith("src/" + LIBRARY_METADATA_FILE)
        assert library_override_fingerprint(source_dir, tmp_path) == found
        assert len(walks) == 2

        with library.transaction():
            library.write({"toolchain": "msvc-4.2"}, "test")
        edited = library_override_fingerprint(source_dir, tmp_path)
        assert len(walks) == 3
        assert edited is not None and edited != found

    def test_library_override_lookup_follows_a_retargeted_symlinked_directory(
        self, tmp_path: Path
    ) -> None:
        from rebrew.metadata.functions import (
            LIBRARY_METADATA_FILE,
            clear_library_override_cache,
            library_override_fingerprint,
        )

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "provisions the database", "GAME")
        for name, toolchain in (("a", "msvc-6.0-sp6"), ("b", "msvc-4.2")):
            (tmp_path / "src" / name / "unit").mkdir(parents=True)
            library = metadata_store(tmp_path / "src" / name / LIBRARY_METADATA_FILE, root=tmp_path)
            with library.transaction():
                library.write({"toolchain": toolchain}, "test")
        link = tmp_path / "src" / "unit"
        link.symlink_to(tmp_path / "src" / "a" / "unit", target_is_directory=True)
        clear_library_override_cache()
        first = library_override_fingerprint(link, tmp_path)
        assert first is not None and first[0].endswith(f"src/a/{LIBRARY_METADATA_FILE}")

        link.unlink()
        link.symlink_to(tmp_path / "src" / "b" / "unit", target_is_directory=True)
        retargeted = library_override_fingerprint(link, tmp_path)
        assert retargeted is not None
        assert retargeted[0].endswith(f"src/b/{LIBRARY_METADATA_FILE}")

    def test_library_override_follows_a_replaced_database_with_equal_revisions(
        self, tmp_path: Path
    ) -> None:
        """A restore or copy of the database can hold other text under the same revisions."""
        from rebrew.compiler.overrides import resolve_compile_overrides_cached
        from rebrew.metadata.functions import LIBRARY_METADATA_FILE, clear_library_override_cache
        from rebrew.metadata.sqlite import DATABASE_FILENAME, reading

        roots = {"msvc-6.0-sp6": tmp_path / "live", "msvc-4.2": tmp_path / "restored"}
        for profile, root in roots.items():
            _project(root, reads=["sqlite"], writes=["sqlite"])
            update_field(root, 0x1000, "NOTE", "provisions the database", "GAME")
            (root / "src" / "unit").mkdir()
            library = metadata_store(root / "src" / LIBRARY_METADATA_FILE, root=root)
            with library.transaction():
                library.write({"toolchain": profile}, "test")
        live = roots["msvc-6.0-sp6"]
        cfg = load_config(live)
        clear_library_override_cache()

        def toolchain() -> str | None:
            return resolve_compile_overrides_cached(cfg, live / "src" / "unit", None, None, "GAME")[
                0
            ]

        with reading():
            assert toolchain() == "msvc-6.0-sp6"
            (roots["msvc-4.2"] / DATABASE_FILENAME).replace(live / DATABASE_FILENAME)
            assert toolchain() == "msvc-4.2"


def _replicated_documents(root: Path) -> list[Path]:
    """The TOML journal and replication-state files of a replicated project."""
    return [root / JOURNAL_PATH, root / ".rebrew" / "metadata-replication.toml"]


def _rewrite(path: Path, old: str, new: str) -> None:
    path.chmod(0o644)
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


class TestStateFormat:
    """The journal and replication-state ``format`` names the record fields an older reader refuses."""

    def test_records_with_a_content_hash_are_written_as_format_2(self, tmp_path: Path) -> None:
        import tomllib

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "shared", "GAME")
        for path in _replicated_documents(tmp_path):
            doc = tomllib.loads(path.read_text())
            assert doc["format"] == 2, path
            assert doc["records"]
            assert all("content_sha256" in row for row in doc["records"].values()), path

    def test_format_1_with_content_hash_is_read_and_rewritten_as_format_2(
        self, tmp_path: Path
    ) -> None:
        import tomllib

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "first", "GAME")
        # rebrew 6.59.0 wrote this exact layout under format 1.
        for path in _replicated_documents(tmp_path):
            _rewrite(path, "format = 2\n", "format = 1\n")
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "first"
        update_field(tmp_path, 0x1000, "NOTE", "second", "GAME")
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "second"
        for path in _replicated_documents(tmp_path):
            assert tomllib.loads(path.read_text())["format"] == 2, path

    def test_format_2_record_without_content_hash_is_invalid(self, tmp_path: Path) -> None:
        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "first", "GAME")
        journal = tmp_path / JOURNAL_PATH
        journal.chmod(0o644)
        journal.write_text(
            "\n".join(
                line
                for line in journal.read_text().split("\n")
                if not line.startswith("content_sha256 = ")
            )
        )
        with pytest.raises(MetadataStorageError, match="invalid metadata replication record"):
            update_field(tmp_path, 0x1000, "NOTE", "second", "GAME")

    def test_newer_format_is_refused_by_name(self, tmp_path: Path) -> None:
        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "first", "GAME")
        _rewrite(tmp_path / JOURNAL_PATH, "format = 2\n", "format = 3\n")
        with pytest.raises(
            MetadataStorageError, match=r"format 3 is newer than this rebrew reads \(2\); upgrade"
        ):
            get_entry(tmp_path, 0x1000, "GAME")


def test_rendered_state_parser_matches_tomllib() -> None:
    import tomllib

    from rebrew.metadata.replication import _parse_rendered, _Record, _render_state

    content = tomlkit.dumps({"a": {"s": _AWKWARD}})
    records = {
        "rebrew-functions.toml": _Record({"node:x": 3, 'odd "node"': 1}, 7, content, False),
        "rebrew-data.toml": _Record({}, 9, "", True),
    }
    text = _render_state(records, "")
    for rendered in (text, _render_state(records, 'node "id"')):
        assert _parse_rendered(rendered) == tomllib.loads(rendered)
        # 6.59.0 wrote the same layout under format 1.
        released = rendered.replace("format = 2\n", "format = 1\n", 1)
        assert _parse_rendered(released) == tomllib.loads(released)
    assert _parse_rendered(_render_state({}, "")) == tomllib.loads(_render_state({}, ""))
    # Any valid TOML parses identically to tomllib; malformed TOML returns None for fallback.
    other = {"format": 1, "records": {"rebrew-data.toml": {"clock": {"n": 1}, "updated_at_ns": 1}}}
    assert _parse_rendered(tomlkit.dumps(other)) == other
    assert _parse_rendered(text.replace("deleted = false", "deleted=false")) == tomllib.loads(
        text.replace("deleted = false", "deleted=false")
    )
    for invalid in ('"" "extra"', '"unterminated'):
        assert _parse_rendered(text.replace('content = ""', f"content = {invalid}")) is None


@pytest.mark.parametrize("initializing", [False, True])
def test_fresh_clone_reads_and_keeps_the_toml_replica(tmp_path: Path, initializing: bool) -> None:
    """Read tracked TOML while SQLite is missing or its first transaction is still open.

    An empty preferred backend is authoritative, so a never-created database
    used to answer every read with {} and the next write published a document
    holding only the new record to both backends, dropping the rest.
    """
    _project(tmp_path)
    update_field(tmp_path, 0x1000, "NOTE", "kept", "GAME")
    update_field(tmp_path, 0x2000, "NOTE", "also kept", "GAME")
    database = tmp_path / "rebrew-metadata.sqlite3"
    database.unlink()
    for state in (tmp_path / ".rebrew").glob("metadata-*"):
        state.unlink()
    with reading():
        if initializing:
            with closing(sqlite3.connect(database)) as writer:
                writer.execute("BEGIN IMMEDIATE")
                writer.execute("CREATE TABLE metadata_documents (content TEXT)")
                writer.execute("PRAGMA user_version = 2")
                assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "kept"
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "kept"
        update_field(tmp_path, 0x3000, "NOTE", "new", "GAME")
        assert get_entry(tmp_path, 0x3000, "GAME")["note"] == "new"
    toml = _raw(tmp_path, "toml").read("test")
    assert {key: row["note"] for key, row in toml.items() if key != "format"} == {
        "GAME.0x00001000": "kept",
        "GAME.0x00002000": "also kept",
        "GAME.0x00003000": "new",
    }
    assert _raw(tmp_path, "sqlite").read("test") == toml


class TestReplicaDivergence:
    def _reverted_toml(self, root: Path) -> Any:
        """Dual-backend project whose TOML replica was reset outside the router."""
        cfg = _project(root)
        update_field(root, 0x1000, "NOTE", "old", "GAME")
        replica = root / "rebrew-functions.toml"
        before = replica.read_text()
        update_field(root, 0x1000, "NOTE", "new", "GAME")
        replica.chmod(0o644)
        replica.write_text(before)
        replica.chmod(0o444)
        return cfg

    def test_reconcile_reports_the_replica_that_differs(self, tmp_path: Path) -> None:
        cfg = self._reverted_toml(tmp_path)

        preview = reconcile_metadata(cfg, dry_run=True)
        by_backend = {item["backend"]: item for item in preview["items"]}
        assert by_backend["sqlite"]["diverged"] == ["rebrew-functions.toml"]
        assert by_backend["toml"]["diverged"] == []
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "old"
        assert _raw(tmp_path, "sqlite").read("test")["GAME.0x00001000"]["note"] == "new"

        applied = reconcile_metadata(cfg)
        assert {i["backend"]: i["diverged"] for i in applied["items"]}["sqlite"] == [
            "rebrew-functions.toml"
        ]
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "old"
        assert all(not i["diverged"] for i in reconcile_metadata(cfg, dry_run=True)["items"])

    def test_checkout_invalidates_cached_read_and_refuses_independent_sqlite_edit(
        self, tmp_path: Path
    ) -> None:
        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "base", "GAME")
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "base"
        replica = tmp_path / "rebrew-functions.toml"
        replacement = tmp_path / "checkout.toml"
        replacement.write_text(replica.read_text().replace('"base"', '"checkout"'))
        replacement.replace(replica)
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "checkout"

        sqlite = _raw(tmp_path, "sqlite")
        doc = sqlite.read("test", roundtrip=True)
        doc["GAME.0x00001000"]["note"] = "independent"
        sqlite.write(doc, "test")
        with pytest.raises(MetadataConflictError, match="rebrew metadata reconcile"):
            get_entry(tmp_path, 0x1000, "GAME")
        assert sqlite.read("test")["GAME.0x00001000"]["note"] == "independent"
        assert '"checkout"' in replica.read_text()

    def test_reconcile_cli_lists_diverged_documents(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.metadata_cli import app

        self._reverted_toml(tmp_path)
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["reconcile", "--dry-run"])
        assert result.exit_code == 0, result.output
        assert "sqlite: previewed (1 documents, 1 differ: rebrew-functions.toml)" in result.output

    def test_restore_leaves_both_replicas_equal(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from typer.testing import CliRunner

        from rebrew.metadata_cli import app

        cfg = _project(tmp_path / "project")
        root = cfg.root
        update_field(root, 0x1000, "NOTE", "old", "GAME")
        monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **kwargs: cfg)
        runner = CliRunner()
        made = runner.invoke(app, ["backup", "--dir", str(tmp_path / "off-tree"), "--json"])
        assert made.exit_code == 0, made.output
        backup = Path(json.loads(made.output)["file"])
        update_field(root, 0x1000, "NOTE", "new", "GAME")

        restored = runner.invoke(app, ["restore", "--file", str(backup), "--json"])
        assert restored.exit_code == 0, restored.output
        assert 'note = "old"' in (root / "rebrew-functions.toml").read_text()
        assert get_entry(root, 0x1000, "GAME")["note"] == "old"
        assert all(not i["diverged"] for i in reconcile_metadata(cfg, dry_run=True)["items"])
        reconcile_metadata(cfg)
        assert get_entry(root, 0x1000, "GAME")["note"] == "old"


#: Every escape a stored string can need, without the ``'''`` that keeps a store
#: from splitting at its records.
_SPLITTABLE_AWKWARD = 'q"\\ back\nslash\ttab \x01ctl \x7fdel é \U0001f600 end'
#: Records in :func:`_large_store`, which with ``_SMALL_LAZY_MIN_CHARS`` puts it
#: on the record-wise digest path.
_LARGE_STORE_RECORDS = 64
_SMALL_LAZY_MIN_CHARS = 4 * 1024
#: Semantic digests of :func:`_large_store` and of it with one row renamed, as
#: rebrew 6.85.0 computed them over the whole document. Journals and states
#: store these; a digest that changes makes every stored one disagree.
_LARGE_STORE_DIGEST = "a70655a0a08a98dc35b87b4323e7a8e469b771373ce25b6fddf52f19a05b1eb4"
_RENAMED_STORE_DIGEST = "be1f0672fb7ecfaf81c977f81101c8addd5ed94d3e74cb671448bfd276bd7223"


def _large_store(records: int, *, reverse: bool = False) -> str:
    """A function store holding every value kind the stores write, in either key order."""
    doc = tomlkit.document()
    doc["format"] = 3
    order = range(records - 1, -1, -1) if reverse else range(records)
    for index in order:
        entry = tomlkit.table()
        entry["name"] = f"fcn_{index:05x}"
        entry["size"] = index * 4
        entry["similarity"] = index / 8
        entry["exact"] = index % 2 == 0
        entry["note"] = _SPLITTABLE_AWKWARD if index % 5 == 0 else f"row {index}"
        entry["globals"] = [f"g_{index}", "g_shared"]
        if index % 7 == 0:
            entry["verified_at"] = tomlkit.datetime("2026-11-27T08:00:00+00:00")
        verification = tomlkit.table()
        verification["aligned_pairs"] = index
        entry["verification"] = verification
        history = tomlkit.aot()
        for step in range(index % 3):
            row = tomlkit.table()
            row["old_status"] = "STUB"
            row["new_status"] = "RELOC"
            row["step"] = step
            history.append(row)
        if history:
            entry["status_history"] = history
        doc[f"GAME.0x{0x1000 + 16 * index:08x}"] = entry
    return tomlkit.dumps(doc)


class TestRecordWiseDigest:
    """A large store is digested record by record, to the digest a whole-document parse gives."""

    @pytest.fixture(autouse=True)
    def _record_wise(self, monkeypatch: pytest.MonkeyPatch) -> None:

        import rebrew.metadata.replication as replication
        from rebrew.metadata import lazydoc

        monkeypatch.setattr(lazydoc, "LAZY_MIN_CHARS", _SMALL_LAZY_MIN_CHARS)
        from cachetools import LRUCache

        monkeypatch.setattr(replication, "_DIGESTS", LRUCache(maxsize=replication._DIGEST_MAX))
        monkeypatch.setattr(
            replication,
            "_RECORD_JSON",
            LRUCache(maxsize=replication._RECORD_JSON_MAX_CHARS, getsizeof=len),
        )

    def test_a_large_store_keeps_the_stored_digest(self) -> None:
        from cProfile import Profile

        from rebrew.metadata import lazydoc
        from rebrew.metadata.replication import _digest, _normalized

        text = _large_store(_LARGE_STORE_RECORDS)
        assert len(text) > _SMALL_LAZY_MIN_CHARS
        assert lazydoc.split_records(text) is not None
        profile = Profile()
        assert profile.runcall(_digest, text) == _LARGE_STORE_DIGEST
        # Sorting keys first uses 1,142 calls on this fixed document.
        calls = sum(
            entry.callcount
            for entry in profile.getstats()
            if getattr(entry.code, "co_filename", None) == _digest.__code__.co_filename
        )
        assert calls <= 1500
        normalized = next(
            entry for entry in profile.getstats() if entry.code == _normalized.__code__
        )
        assert not any(
            subcall.code == "<built-in method builtins.isinstance>"
            for subcall in normalized.calls or ()
        )

    def test_an_edit_after_a_digest_matches_a_fresh_digest(self) -> None:
        from rebrew.metadata.replication import _digest

        text = _large_store(_LARGE_STORE_RECORDS)
        _digest(text)
        renamed = text.replace('name = "fcn_00010"', 'name = "renamed"', 1)
        assert renamed != text
        assert _digest(renamed) == _RENAMED_STORE_DIGEST

    def test_concurrent_same_content_merge_ignores_a_skewed_wall_stamp(self) -> None:
        """Two concurrent replicas with identical content merge on the clocks.

        A host whose wall clock runs a decade fast stamps far-future
        ``updated_at_ns`` values; if the merge tiebreak read that stamp,
        the skewed value would win and then propagate through every later
        ``prior + 1`` fence on every replica.
        """
        from rebrew.metadata.replication import _Record, _winner

        content = "format = 3\n"
        honest = _Record({"node:a:1": 1}, 1_700_000_000_000_000_000, content, False)
        skewed = _Record({"node:b:1": 1}, 2_000_000_000_000_000_000, content, False)
        merged = _winner("rebrew-functions.toml", [honest, skewed])
        assert merged is not None
        assert merged.content == content
        assert merged.clock == {"node:a:1": 1, "node:b:1": 1}
        assert merged.updated_at_ns == honest.updated_at_ns

    def test_key_order_and_comments_do_not_change_the_digest(self) -> None:
        from rebrew.metadata.replication import _digest

        reordered = "# a comment\n" + _large_store(_LARGE_STORE_RECORDS, reverse=True)
        assert reordered != _large_store(_LARGE_STORE_RECORDS)
        assert _digest(reordered) == _LARGE_STORE_DIGEST

    def test_record_hashes_are_safe_under_concurrent_reads(self) -> None:
        import threading

        from thread_util import join_all

        from rebrew.metadata.replication import _content_sha256, _digest, _Record

        content = 'note = "' + "x" * 50_000 + '"\n'
        record = _Record({"node:x": 1}, 7, content, False)
        expected = (_content_sha256(content), _digest(content, False))
        seen: list[tuple[str, str]] = []
        errors: list[BaseException] = []
        observed_lock = threading.Lock()
        barrier = threading.Barrier(8)

        def read() -> None:
            try:
                barrier.wait(timeout=10)
                local = [(record.content_sha256, record.digest) for _ in range(20)]
                with observed_lock:
                    seen.extend(local)
            except BaseException as exc:
                with observed_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=read) for _ in range(8)]
        for thread in threads:
            thread.start()
        join_all(threads, timeout=30)
        assert errors == []
        assert seen and set(seen) == {expected}

    def test_untracked_routed_reads_skip_semantic_digest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.replication as replication

        _project(tmp_path)
        _raw(tmp_path, "toml").write({"format": 3, "GAME.0x00001000": {"name": "fn"}}, "test")

        def refuse(*_args: object, **_kwargs: object) -> str:
            raise AssertionError("semantic digest computed on untracked routed read")

        monkeypatch.setattr(replication, "_digest", refuse)
        store = metadata_store(tmp_path / "rebrew-functions.toml", root=tmp_path)
        assert store.exists() is True
        fp = store.fingerprint()
        assert fp
        assert store.digest() is not None
        assert store.read("test")["GAME.0x00001000"]["name"] == "fn"


class TestPersistedReplicaDigests:
    """An external edit's semantic digest is saved for later processes."""

    def test_later_process_reuses_the_saved_digest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.replication as rep

        content = "[a]\nb = 1\n"
        first = rep._digest(content, root=tmp_path)
        assert rep._digest_sidecar(tmp_path).is_file()
        rep.clear_caches()

        def _no_normalize(_content: str) -> str:
            raise AssertionError("normalized again")

        monkeypatch.setattr(rep, "_digest_normalized", _no_normalize)
        assert rep._digest(content, root=tmp_path) == first

    @pytest.mark.parametrize("sidecar", ["not json", '{"abi": 0, "digests": {}}', "[]"])
    def test_unusable_sidecar_recomputes(self, tmp_path: Path, sidecar: str) -> None:
        import rebrew.metadata.replication as rep

        content = "[a]\nb = 2\n"
        expected = rep._digest(content)
        rep.clear_caches()
        path = rep._digest_sidecar(tmp_path)
        path.parent.mkdir(parents=True)
        path.write_text(sidecar, encoding="utf-8")
        assert rep._digest(content, root=tmp_path) == expected

    def test_sidecar_keeps_the_newest_entries(self, tmp_path: Path) -> None:
        import rebrew.metadata.replication as rep

        for i in range(rep._PERSISTED_DIGEST_MAX + 3):
            rep._digest(f"[a]\nb = {i}\n", root=tmp_path)
        assert len(rep._persisted_digests(tmp_path)) == rep._PERSISTED_DIGEST_MAX


class TestParsedStateSidecar:
    """A parsed journal is saved for later processes, keyed by the journal text."""

    def _journal(self, root: Path) -> Any:
        from rebrew.metadata.files import TomlStore

        return TomlStore(root / JOURNAL_PATH, root)

    def test_later_process_skips_the_parse(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.replication as rep

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "kept", "GAME")
        first, node = rep._parse_state(self._journal(tmp_path), None)
        assert rep._state_sidecar(self._journal(tmp_path)).is_file()

        def _no_parse(*_args: Any) -> Never:
            raise AssertionError("parsed again")

        monkeypatch.setattr(rep, "_parse_state_text", _no_parse)
        again, again_node = rep._parse_state(self._journal(tmp_path), None)
        assert again_node == node
        assert {k: (r.content, r.clock, r.digest) for k, r in again.items()} == {
            k: (r.content, r.clock, r.digest) for k, r in first.items()
        }

    def test_changed_journal_text_parses_again(self, tmp_path: Path) -> None:
        import rebrew.metadata.replication as rep

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "old", "GAME")
        rep._parse_state(self._journal(tmp_path), None)
        update_field(tmp_path, 0x1000, "NOTE", "new", "GAME")
        records, _node = rep._parse_state(self._journal(tmp_path), None)
        assert 'note = "new"' in records["rebrew-functions.toml"].content

    @pytest.mark.parametrize("payload", [b"junk", b"\x94\x00\xa0\xa0\x90"])
    def test_unusable_sidecar_parses_the_journal(self, tmp_path: Path, payload: bytes) -> None:
        import rebrew.metadata.replication as rep

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "value", "GAME")
        expected, _node = rep._parse_state(self._journal(tmp_path), None)
        sidecar = rep._state_sidecar(self._journal(tmp_path))
        sidecar.write_bytes(payload)
        records, _node = rep._parse_state(self._journal(tmp_path), None)
        assert {k: r.content for k, r in records.items()} == {
            k: r.content for k, r in expected.items()
        }

    @pytest.mark.parametrize("damage", ["remove", "corrupt"])
    def test_lost_content_parses_the_journal(self, tmp_path: Path, damage: str) -> None:
        import rebrew.metadata.replication as rep

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "value", "GAME")
        journal = self._journal(tmp_path)
        expected, _node = rep._parse_state(journal, None)
        for content in (rep._state_dir(journal) / "content").glob("*.toml"):
            if damage == "remove":
                content.unlink()
            else:
                content.write_bytes(b"[tampered]\n")
        records, _node = rep._parse_state(journal, None)
        assert {k: r.content for k, r in records.items()} == {
            k: r.content for k, r in expected.items()
        }

    def test_unreferenced_content_is_pruned(self, tmp_path: Path) -> None:
        import rebrew.metadata.replication as rep

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "old", "GAME")
        journal = self._journal(tmp_path)
        rep._parse_state(journal, None)
        orphan = rep._state_dir(journal) / "content" / f"{'0' * 64}.toml"
        orphan.write_text("[orphan]\n", encoding="utf-8")
        update_field(tmp_path, 0x1000, "NOTE", "new", "GAME")
        records, _node = rep._parse_state(journal, None)
        assert not orphan.exists()
        for record in records.values():
            assert rep._state_content(journal, record.content_sha256).is_file()


class TestDocumentDiscoveryReusesViews:
    """Discovering documents resolves each one through its memoized view."""

    def test_discovery_and_exists_read_each_replica_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.files import TomlStore
        from rebrew.metadata.sqlite import SqliteStore

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "value", "GAME")
        # An external edit retires the views the write left warm.
        replica = tmp_path / "rebrew-functions.toml"
        replica.chmod(0o644)
        replica.write_text(replica.read_text(encoding="utf-8") + "# edited\n", encoding="utf-8")
        reads: list[tuple[str, str]] = []
        for cls in (TomlStore, SqliteStore):
            original = cls.text

            def _counted(self: Any, _original: Any = original, _name: str = cls.__name__) -> Any:
                reads.append((_name, self.path.name))
                return _original(self)

            monkeypatch.setattr(cls, "text", _counted)
        found = {store.path.name for store in project_metadata_stores(tmp_path, recursive=True)}
        assert "rebrew-functions.toml" in found
        assert metadata_store(replica).exists()
        functions = [read for read in reads if read[1] == "rebrew-functions.toml"]
        assert sorted(functions) == [
            ("SqliteStore", "rebrew-functions.toml"),
            ("TomlStore", "rebrew-functions.toml"),
        ]


class TestUnchangedTransaction:
    """A transaction that stages nothing new renders and publishes nothing."""

    def test_renders_no_journal_or_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.replication as rep

        _project(tmp_path)
        update_field(tmp_path, 0x1000, "NOTE", "value", "GAME")

        def _no_render(*_args: Any) -> Never:
            raise AssertionError("rendered an unchanged commit")

        monkeypatch.setattr(rep, "_render_records", _no_render)
        with metadata_store(tmp_path / "rebrew-functions.toml").transaction():
            assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "value"
        monkeypatch.undo()
        update_field(tmp_path, 0x1000, "NOTE", "changed", "GAME")
        assert get_entry(tmp_path, 0x1000, "GAME")["note"] == "changed"


class TestMergedRecordHashes:
    """Merging concurrent replicas with one content keeps its cached hashes."""

    def test_merge_carries_the_content_hash(self) -> None:
        import rebrew.metadata.replication as rep

        content = "format = 3\n"
        left = rep._Record({"a": 1}, 10, content, False)
        right = rep._Record({"b": 1}, 20, content, False)
        for record in (left, right):
            assert record.content_sha256 and record.digest
        merged = rep._winner("rebrew-functions.toml", [left, right])
        assert merged is not None
        assert merged.__dict__.get("content_sha256") == left.content_sha256
        assert merged.__dict__.get("digest") == left.digest

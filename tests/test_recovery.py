"""Backup/restore for irreplaceable state: GA log and SQLite metadata."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
from contextlib import closing, contextmanager
from types import SimpleNamespace
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from typing import Any

import pytest
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.config import load_config
from rebrew.matcher.solutions import backup_ga_runs, restore_ga_runs
from rebrew.metadata.sqlite import (
    DATABASE_FILENAME,
    MetadataStorageError,
    backup_metadata_database,
    backup_metadata_toml,
    backup_receipt_age,
    backup_receipt_bundle,
    off_tree_coverage_exports,
    prune_backup_generations,
    read_metadata_database_documents,
    restore_metadata_database,
    restore_metadata_toml,
    verify_backup_bundle,
    verify_backup_manifest,
)
from rebrew.metadata.storage import metadata_store
from rebrew.metadata_transfer import migrate_metadata


def _seed_log(root: Path) -> Path:
    (root / ".rebrew").mkdir(parents=True, exist_ok=True)
    log = root / ".rebrew" / "ga_runs.jsonl"
    log.write_text(
        json.dumps(
            {
                "ts": "2026-01-01T00:00:00+00:00",
                "target": "SERVER",
                "va": "0x1000",
                "symbol": "_malloc",
                "cflags": "/O2",
                "size": 64,
                "matched": True,
                "score": 0.0,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return log


class TestGaRunsBackup:
    def test_in_tree_backup_is_refused(self, tmp_path: Path) -> None:
        # A copy inside the project tree shares the log's failure domain:
        # losing the tree loses the only copy together with its backup.
        _seed_log(tmp_path)
        with pytest.raises(ValueError, match="inside the project tree"):
            backup_ga_runs(tmp_path, tmp_path / "backups-inside")
        assert not (tmp_path / "backups-inside").exists()
        with pytest.raises(ValueError, match="inside the project tree"):
            backup_ga_runs(tmp_path, tmp_path)

    def test_repeat_backup_rotates_previous_generation(self, tmp_path: Path) -> None:
        log = _seed_log(tmp_path)
        handed_off = _off_tree(tmp_path, "off-tree")
        dest = backup_ga_runs(tmp_path, handed_off)
        first = dest.read_bytes()
        log.write_text('{"ts": "second", "matched": true}\n', encoding="utf-8")
        backup_ga_runs(tmp_path, handed_off)
        assert dest.with_name(dest.name + ".1").read_bytes() == first
        assert dest.read_text(encoding="utf-8") == '{"ts": "second", "matched": true}\n'
        # An identical re-backup is not a new generation and must not error.
        backup_ga_runs(tmp_path, handed_off)
        assert dest.with_name(dest.name + ".1").read_bytes() == first

    def test_round_trip(self, tmp_path: Path) -> None:
        _seed_log(tmp_path)
        handed_off = _off_tree(tmp_path, "off-tree")
        dest = backup_ga_runs(tmp_path, handed_off)
        assert dest.read_bytes() == (tmp_path / ".rebrew" / "ga_runs.jsonl").read_bytes()
        assert dest.stat().st_mode & 0o777 == 0o644
        # Simulate losing the working tree.
        (tmp_path / ".rebrew" / "ga_runs.jsonl").unlink()
        restored = restore_ga_runs(dest, tmp_path)
        assert restored.read_bytes() == dest.read_bytes()

    def test_missing_log_raises_not_empty_backup(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            backup_ga_runs(tmp_path, _off_tree(tmp_path, "off-tree"))

    def test_backup_writes_manifest_and_restore_verifies_it(self, tmp_path: Path) -> None:
        # A truncated off-host copy is still valid JSONL — only the
        # manifest beside the backup proves the bytes that published.
        log = _seed_log(tmp_path)
        handed_off = _off_tree(tmp_path, "off-tree")
        dest = backup_ga_runs(tmp_path, handed_off)
        manifest = handed_off / "ga_runs.backup.manifest.json"
        assert manifest.is_file()
        dest.chmod(0o644)
        dest.write_text('{"ts": "truncated", "matched": true}\n', encoding="utf-8")
        with pytest.raises(ValueError, match="manifest verification failed"):
            restore_ga_runs(dest, tmp_path)
        assert log.read_bytes()

    def test_old_backup_without_manifest_warns_and_restores(self, tmp_path: Path) -> None:
        log = _seed_log(tmp_path)
        old = tmp_path / "old.jsonl"
        old.write_text('{"ts": "old", "matched": true}\n', encoding="utf-8")
        restore_ga_runs(old, tmp_path)
        assert log.read_text(encoding="utf-8") == '{"ts": "old", "matched": true}\n'

    def test_manifest_with_unsafe_path_is_refused(self, tmp_path: Path) -> None:
        import json as _json

        _seed_log(tmp_path)
        handed_off = _off_tree(tmp_path, "off-tree")
        dest = backup_ga_runs(tmp_path, handed_off)
        manifest = handed_off / "ga_runs.backup.manifest.json"
        doc = _json.loads(manifest.read_text(encoding="utf-8"))
        doc["files"][0]["path"] = "../escape.jsonl"
        manifest.write_text(_json.dumps(doc), encoding="utf-8")
        with pytest.raises(ValueError, match="unsafe path"):
            restore_ga_runs(dest, tmp_path)

    def test_tombstone_rides_along_and_restores(self, tmp_path: Path) -> None:
        # The pruned-key tombstone is what keeps a replayed batch from
        # re-appending pruned losses; a log-only restore resurrected them.
        log = _seed_log(tmp_path)
        tombstone = log.with_name("ga_runs.pruned-keys")
        tombstone.write_text('{"k": "pruned-loss"}\n', encoding="utf-8")
        handed_off = _off_tree(tmp_path, "off-tree")
        dest = backup_ga_runs(tmp_path, handed_off)
        tomb_backup = handed_off / "ga_runs.pruned-keys.backup"
        assert tomb_backup.read_text(encoding="utf-8") == '{"k": "pruned-loss"}\n'
        log.unlink()
        tombstone.unlink()
        restore_ga_runs(dest, tmp_path)
        assert tombstone.read_text(encoding="utf-8") == '{"k": "pruned-loss"}\n'

    def test_restore_preserves_displaced_tombstone(self, tmp_path: Path) -> None:
        log = _seed_log(tmp_path)
        handed_off = _off_tree(tmp_path, "off-tree")
        tombstone = log.with_name("ga_runs.pruned-keys")
        tombstone.write_text('{"k": "first-backup-key"}\n', encoding="utf-8")
        dest = backup_ga_runs(tmp_path, handed_off)
        tombstone.write_text('{"k": "live-key"}\n', encoding="utf-8")
        restore_ga_runs(dest, tmp_path)
        assert tombstone.read_text(encoding="utf-8") == '{"k": "first-backup-key"}\n'
        assert (
            tombstone.with_name(tombstone.name + ".before-restore").read_text(encoding="utf-8")
            == '{"k": "live-key"}\n'
        )

    def test_old_backup_without_tombstone_leaves_live_tombstone(self, tmp_path: Path) -> None:
        # Backups taken before the sidecar rode along must still restore
        # the log; live tombstones stay (a replay then re-appends, the
        # pre-pairing behavior, rather than refusing the only copy).
        log = _seed_log(tmp_path)
        tombstone = log.with_name("ga_runs.pruned-keys")
        tombstone.write_text('{"k": "live-key"}\n', encoding="utf-8")
        old = tmp_path / "old.jsonl"
        old.write_text('{"ts": "old", "matched": true}\n', encoding="utf-8")
        restore_ga_runs(old, tmp_path)
        assert log.read_text(encoding="utf-8") == '{"ts": "old", "matched": true}\n'
        assert tombstone.read_text(encoding="utf-8") == '{"k": "live-key"}\n'

    def test_restore_preserves_current_log(self, tmp_path: Path) -> None:
        log = _seed_log(tmp_path)
        dest = backup_ga_runs(tmp_path, _off_tree(tmp_path, "off-tree"))
        log.write_text('{"ts": "new", "matched": false}\n', encoding="utf-8")
        restore_ga_runs(dest, tmp_path)
        assert (tmp_path / ".rebrew" / "ga_runs.jsonl.before-restore").read_text(
            encoding="utf-8"
        ) == '{"ts": "new", "matched": false}\n'

    def test_restore_twice_preserves_current_log(self, tmp_path: Path) -> None:
        log = _seed_log(tmp_path)
        dest = backup_ga_runs(tmp_path, _off_tree(tmp_path, "off-tree"))
        log.write_text('{"ts": "new", "matched": false}\n', encoding="utf-8")
        restore_ga_runs(dest, tmp_path)
        restore_ga_runs(dest, tmp_path)
        assert (tmp_path / ".rebrew" / "ga_runs.jsonl.before-restore").read_text(
            encoding="utf-8"
        ) == '{"ts": "new", "matched": false}\n'

    def test_second_restore_keeps_the_first_displaced_log(self, tmp_path: Path) -> None:
        # Restoring a different backup must not overwrite the sidecar: it is
        # the only copy of what the first restore displaced.
        log = _seed_log(tmp_path)
        first = backup_ga_runs(tmp_path, _off_tree(tmp_path, "first"))
        log.write_text('{"ts": "second", "matched": true}\n', encoding="utf-8")
        second = backup_ga_runs(tmp_path, _off_tree(tmp_path, "second"))
        log.write_text('{"ts": "live", "matched": false}\n', encoding="utf-8")
        restore_ga_runs(first, tmp_path)
        restore_ga_runs(second, tmp_path)
        preserved = tmp_path / ".rebrew" / "ga_runs.jsonl.before-restore"
        # The second restore displaced the first backup; the first restore
        # displaced the live log, which now sits in the rotated sibling.
        assert preserved.read_bytes() == first.read_bytes()
        assert (
            preserved.with_name(preserved.name + ".1").read_text(encoding="utf-8")
            == '{"ts": "live", "matched": false}\n'
        )
        assert log.read_bytes() == second.read_bytes()

    def test_corrupt_backup_line_rides_along_and_preserves_log(self, tmp_path: Path) -> None:
        # A crash-torn backup line no longer blocks the restore: the
        # readers skip malformed lines, so the bytes install as-is and
        # the displaced log survives as ``.before-restore``.
        log = _seed_log(tmp_path)
        bad = tmp_path / "bad.jsonl"
        bad.write_text("not json\n", encoding="utf-8")
        before = log.read_bytes()
        dest = restore_ga_runs(bad, tmp_path)
        assert dest.read_bytes() == b"not json\n"
        assert log.with_name(log.name + ".before-restore").read_bytes() == before

    def test_cli_backup_and_restore(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _seed_log(tmp_path)
        monkeypatch.setattr(
            "rebrew.matching.solutions_db.require_config",
            lambda target=None, json_mode=False: SimpleNamespace(
                root=tmp_path, target_name="SERVER"
            ),
        )
        handed_off = _off_tree(tmp_path, "off-tree")
        result = CliRunner().invoke(app, ["match", "solutions", "--backup", str(handed_off)])
        assert result.exit_code == 0, result.output
        assert (handed_off / "ga_runs.backup.jsonl").is_file()
        (tmp_path / ".rebrew" / "ga_runs.jsonl").unlink()
        result = CliRunner().invoke(
            app, ["match", "solutions", "--restore", str(handed_off / "ga_runs.backup.jsonl")]
        )
        assert result.exit_code == 0, result.output
        assert (tmp_path / ".rebrew" / "ga_runs.jsonl").is_file()

    def test_cli_in_tree_backup_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _seed_log(tmp_path)
        monkeypatch.setattr(
            "rebrew.matching.solutions_db.require_config",
            lambda target=None, json_mode=False: SimpleNamespace(
                root=tmp_path, target_name="SERVER"
            ),
        )
        result = CliRunner().invoke(
            app, ["match", "solutions", "--backup", str(tmp_path / "inside")]
        )
        assert result.exit_code != 0
        assert "inside the project tree" in result.output
        assert "warning:" not in result.output
        assert not (tmp_path / "inside").exists()


def _project(root: Path, backend: str = "sqlite") -> SimpleNamespace:
    (root / "src").mkdir(exist_ok=True)
    (root / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game"\nshared_dir = ""\n'
        '[targets.game]\nbinary = "game.exe"\nreversed_dir = "src"\nmodule = "GAME"\n'
        f'[metadata]\nbackend = "{backend}"\n'
    )
    return load_config(root)


def _off_tree(tmp_path: Path, name: str = "off-tree") -> Path:
    """Genuine off-tree backup destination: beside, never inside, the project root."""
    return tmp_path.parent / f"{tmp_path.name}-{name}"


def _kill_writer_mid_transaction(database: Path) -> Path:
    """Leave *database* as a writer killed before COMMIT does: a hot rollback journal."""
    journal = database.with_name(database.name + "-journal")
    aside = database.parent / "killed-writer"
    aside.mkdir()
    database.chmod(0o644)
    with closing(sqlite3.connect(database, isolation_level=None)) as writer:
        writer.execute("PRAGMA journal_mode = DELETE")
        writer.execute("PRAGMA cache_size = 1")
        writer.execute("BEGIN IMMEDIATE")
        for index in range(200):
            writer.execute(
                "INSERT INTO metadata_documents(path, revision, content) VALUES (?, 1, ?)",
                (f"uncommitted-{index}.toml", "x" * 2000),
            )
        shutil.copyfile(database, aside / database.name)
        shutil.copyfile(journal, aside / journal.name)
        writer.rollback()
    shutil.copyfile(aside / database.name, database)
    shutil.copyfile(aside / journal.name, journal)
    assert journal.stat().st_size
    return journal


class TestPreserveDisplacedConcurrency:
    def test_concurrent_preserve_keeps_every_displaced_copy(self, tmp_path: Path) -> None:
        # Two restores racing on one sidecar must not lose each other's
        # displaced bytes or crash on the sidecar one of them rotated away.
        import threading

        from thread_util import join_all

        from rebrew.matcher.solutions import record_ga_run
        from rebrew.metadata.sqlite import preserve_displaced

        dest = tmp_path / "ga_runs.jsonl"
        dest.write_text("orig\n", encoding="utf-8")
        values = [f"current-{index}\n".encode() for index in range(8)]
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def _preserve(value: bytes) -> None:
            try:
                preserve_displaced(dest, value, 0o644)
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_preserve, args=(value,)) for value in values]
        for thread in threads:
            thread.start()
        join_all(threads)
        assert errors == []
        kept = {path.read_bytes() for path in tmp_path.iterdir() if path.name != dest.name}
        assert all(value in kept for value in values)

        # Restore under the append lock: concurrent wins land after the
        # restored bytes instead of between replace and verification.
        log = _seed_log(tmp_path)
        backup = backup_ga_runs(tmp_path, _off_tree(tmp_path, "ga-race"))

        def _record(index: int) -> None:
            try:
                record_ga_run(
                    tmp_path,
                    target="SERVER",
                    va=f"0x{0x2000 + index:x}",
                    symbol=f"_race_{index}",
                    matched=True,
                    cflags="/O2",
                    size=64,
                )
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_record, args=(index,)) for index in range(8)]
        for thread in threads:
            thread.start()
        restore_ga_runs(backup, tmp_path)
        join_all(threads)
        assert errors == []
        # A win before the restore lands in the sidecar, one after on the
        # restored log; either way it survives in the tree.
        final = log.read_text(encoding="utf-8")
        sidecar = (tmp_path / ".rebrew" / "ga_runs.jsonl.before-restore").read_text(
            encoding="utf-8"
        )
        for index in range(8):
            assert f"_race_{index}" in final or f"_race_{index}" in sidecar

    def test_concurrent_before_prune_snapshots_do_not_collide(self, tmp_path: Path) -> None:
        # Two prunes racing on one SQLite store snapshot onto the same
        # 0444 ``.before-prune`` destination: without the sidecar
        # transaction they fail with "attempt to write a readonly
        # database" or rotate/write interleaved.
        import threading

        from thread_util import join_all

        from rebrew.metadata.sqlite import preserve_sqlite_before_prune

        _project(tmp_path, backend="sqlite")
        metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path).write(
            {"format": 3, "GAME.0x1000": {"size": 4}}, "test"
        )
        database = tmp_path / DATABASE_FILENAME
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def _snap() -> None:
            try:
                preserve_sqlite_before_prune(database)
            except BaseException as exc:
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_snap) for _ in range(4)]
        for thread in threads:
            thread.start()
        join_all(threads)
        assert errors == []
        dest = tmp_path / (DATABASE_FILENAME + ".before-prune")
        assert dest.is_file()

    def test_repeated_before_prune_snapshot_is_a_noop(self, tmp_path: Path) -> None:
        # A retried prune against an unchanged store must leave the same
        # state as one run: no rewrite, no rotated sibling per retry.
        from rebrew.metadata.sqlite import preserve_sqlite_before_prune

        _project(tmp_path, backend="sqlite")
        metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path).write(
            {"format": 3, "GAME.0x1000": {"size": 4}}, "test"
        )
        database = tmp_path / DATABASE_FILENAME
        dest = tmp_path / (DATABASE_FILENAME + ".before-prune")
        preserve_sqlite_before_prune(database)
        held = dest.read_bytes()
        held_mtime = dest.stat().st_mtime_ns
        for _ in range(3):
            preserve_sqlite_before_prune(database)
        assert dest.read_bytes() == held
        assert dest.stat().st_mtime_ns == held_mtime
        assert not (tmp_path / (DATABASE_FILENAME + ".before-prune.1")).exists()
        assert not (tmp_path / (DATABASE_FILENAME + ".before-prune.fresh")).exists()

    def test_concurrent_ga_backups_to_one_dir_keep_generations(self, tmp_path: Path) -> None:
        # Two projects backing up to one directory: the destination
        # rotation/write/verify must be atomic, or one project's
        # generation overwrites the other's or fails verification.
        import threading

        from thread_util import join_all

        other = tmp_path.parent / f"{tmp_path.name}-other"
        # Beside tmp_path (outside the tree pytest collects) and removed after: a
        # leftover sibling leaks into the shared parent and fails a rerun's bare
        # ``mkdir`` of the same name.
        handed_off = _off_tree(tmp_path, "shared-backup")
        try:
            other.mkdir()
            _seed_log(tmp_path)
            _seed_log(other)
            (tmp_path / ".rebrew" / "ga_runs.jsonl").write_text(
                '{"v":"a"}\n' * 100, encoding="utf-8"
            )
            (other / ".rebrew" / "ga_runs.jsonl").write_text('{"v":"b"}\n' * 100, encoding="utf-8")
            errors: list[BaseException] = []
            errors_lock = threading.Lock()

            def _backup(root: Path) -> None:
                try:
                    for _ in range(5):
                        backup_ga_runs(root, handed_off)
                except BaseException as exc:
                    with errors_lock:
                        errors.append(exc)

            threads = [threading.Thread(target=_backup, args=(root,)) for root in (tmp_path, other)]
            for thread in threads:
                thread.start()
            join_all(threads)
            assert errors == []
            kept = b"".join(path.read_bytes() for path in handed_off.iterdir() if path.is_file())
            assert b'"a"' in kept
            assert b'"b"' in kept
        finally:
            shutil.rmtree(other, ignore_errors=True)
            shutil.rmtree(handed_off, ignore_errors=True)


class TestSqliteBackup:
    def test_empty_tree_restore_recovers_config_binary_and_binsync(self, tmp_path: Path) -> None:
        _project(tmp_path)
        config = tmp_path / "rebrew-project.toml"
        config.write_text(
            config.read_text().replace(
                'module = "GAME"', 'module = "GAME"\nbinsync_state_dir = "sync/binsync"'
            ),
            encoding="utf-8",
        )
        config.chmod(0o600)
        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ-reference")
        state = tmp_path / "sync" / "binsync"
        files = {
            ".git/HEAD": b"ref: refs/heads/binsync/rebrew\n",
            "functions/0x1000.toml": b'name = "f"\naddr = 4096\n',
        }
        for relative, payload in files.items():
            path = state / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3, "GAME.0x1000": {"size": 4}}, "test")
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        restored = tmp_path / "restored"
        restore_metadata_database(backup, restored)
        assert (restored / "game.exe").read_bytes() == binary.read_bytes()
        for relative, payload in files.items():
            path = restored / "sync" / "binsync" / relative
            assert path.read_bytes() == payload
            assert path.stat().st_mode & 0o777 == 0o644
        assert (restored / "rebrew-project.toml").read_bytes() == config.read_bytes()
        assert (restored / "rebrew-project.toml").stat().st_mode & 0o777 == 0o600
        assert (backup.parent / "rebrew-project.toml").stat().st_mode & 0o777 == 0o600
        restored_store = metadata_store(restored / "rebrew-functions.toml")
        assert restored_store.read("test")["GAME.0x1000"]["size"] == 4
        assert "rebrew-project.toml" in verify_backup_manifest(backup.parent)

    def test_toml_empty_tree_restore_recovers_everything(self, tmp_path: Path) -> None:
        # TOML disaster case: the tree is gone and restore starts empty. The
        # SQLite case is covered above; without this, a TOML restore-order
        # regression (config, stores, binary, BinSync, extras) would surface
        # only in a real tree loss.
        _project(tmp_path, backend="toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        binary = tmp_path / "game.exe"
        binary.write_bytes(b"MZ-reference")
        ledger = tmp_path / ".rebrew" / "decompme-uploads.json"
        ledger.parent.mkdir(parents=True)
        ledger.write_text(
            '{"abc": {"slug": "s", "claim_token": "t", "api": "https://api", '
            '"at": "2026-01-01T00:00:00Z"}}\n',
            encoding="utf-8",
        )
        ledger.chmod(0o600)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        restored = tmp_path / "restored"
        installed = restore_metadata_toml(bundle, restored)
        assert (restored / "rebrew-project.toml").is_file()
        assert (restored / "rebrew-functions.toml").read_text(encoding="utf-8") == "format=3\n"
        assert (restored / "game.exe").read_bytes() == b"MZ-reference"
        restored_ledger = restored / ".rebrew" / "decompme-uploads.json"
        assert restored_ledger.read_text(encoding="utf-8") == ledger.read_text(encoding="utf-8")
        assert restored_ledger.stat().st_mode & 0o777 == 0o600
        assert restored / "rebrew-project.toml" in installed

    def test_ga_checkpoint_and_champion_survive_toml_backup_restore(self, tmp_path: Path) -> None:
        # GA resume state (checkpoints + champion sources) is hours of
        # search with no other copy; a bundle that drops it restarts the
        # search from scratch on the restored tree.
        _project(tmp_path, backend="toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        run_dir = tmp_path / "output" / "ga_runs" / "SYM"
        (run_dir / "checkpoints").mkdir(parents=True)
        (run_dir / "checkpoints" / "SYM.json").write_text('{"population": []}\n', encoding="utf-8")
        (run_dir / "best.c").write_text("best-source\n", encoding="utf-8")
        (run_dir / "SYM.best.c").write_text("stub-champion\n", encoding="utf-8")
        (run_dir / "scratch.txt").write_text("not carried\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "ga-off-tree"))
        assert "output/ga_runs/SYM/checkpoints/SYM.json" in verify_backup_manifest(bundle)
        restored = tmp_path / "restored-ga"
        restore_metadata_toml(bundle, restored)
        rel = run_dir.relative_to(tmp_path)
        assert (restored / rel / "checkpoints" / "SYM.json").read_text(
            encoding="utf-8"
        ) == '{"population": []}\n'
        assert (restored / rel / "best.c").read_text(encoding="utf-8") == "best-source\n"
        assert (restored / rel / "SYM.best.c").read_text(encoding="utf-8") == "stub-champion\n"
        assert not (restored / rel / "scratch.txt").exists()

    def test_ga_checkpoint_under_custom_output_dir_is_carried(self, tmp_path: Path) -> None:
        _project(tmp_path, backend="toml")
        config = tmp_path / "rebrew-project.toml"
        config.write_text(
            config.read_text(encoding="utf-8").replace(
                "[project]", '[project]\noutput_dir = "runs"', 1
            ),
            encoding="utf-8",
        )
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        ckpt = tmp_path / "runs" / "ga_runs" / "SYM" / "checkpoints" / "SYM.json"
        ckpt.parent.mkdir(parents=True)
        ckpt.write_text('{"population": [1]}\n', encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "ga-custom"))
        restored = tmp_path / "restored-ga-custom"
        restore_metadata_toml(bundle, restored)
        assert (restored / "runs" / "ga_runs" / "SYM" / "checkpoints" / "SYM.json").read_text(
            encoding="utf-8"
        ) == '{"population": [1]}\n'

    def test_ga_checkpoint_dir_case_is_carried(self, tmp_path: Path) -> None:
        # A ``Checkpoints`` dir (renamed on a case-insensitive mount)
        # must ride like ``checkpoints``: the suffix check already
        # folds case, so the parent check does too.
        from rebrew.metadata.sqlite import extra_durable_sources

        run_dir = tmp_path / "output" / "ga_runs" / "SYM"
        (run_dir / "Checkpoints").mkdir(parents=True)
        (run_dir / "Checkpoints" / "SYM.json").write_text('{"population": []}\n', encoding="utf-8")
        rels = [str(p.relative_to(tmp_path)) for p in extra_durable_sources(tmp_path)]
        assert "output/ga_runs/SYM/Checkpoints/SYM.json" in rels

    def test_absolute_output_dir_warns_at_backup_time(self, tmp_path: Path, caplog) -> None:
        # An absolute [project].output_dir cannot ride in the bundle;
        # the backup must name the loss loudly, not record a receipt
        # as if the GA checkpoints were covered.
        import logging

        _project(tmp_path, backend="toml")
        absout = tmp_path / "absout"
        config = tmp_path / "rebrew-project.toml"
        config.write_text(
            config.read_text(encoding="utf-8").replace(
                "[project]", f'[project]\noutput_dir = "{absout}"', 1
            ),
            encoding="utf-8",
        )
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        run_dir = absout / "ga_runs" / "SYM"
        run_dir.mkdir(parents=True)
        (run_dir / "best.c").write_text("best-source\n", encoding="utf-8")
        with caplog.at_level(logging.WARNING, logger="rebrew.metadata.sqlite"):
            bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "ga-abs"))
        assert "not in this backup" in caplog.text
        assert str(absout) in caplog.text
        assert "output/ga_runs" not in verify_backup_manifest(bundle)

    def test_corrupt_bundle_config_is_rejected_before_restore(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        config = backup.parent / "rebrew-project.toml"
        config.chmod(0o644)
        config.write_text("[broken", encoding="utf-8")
        _reseal_manifest(backup.parent)
        restored = tmp_path / "restored"
        with pytest.raises(MetadataStorageError, match="corrupt backup"):
            restore_metadata_database(backup, restored)
        assert not (restored / DATABASE_FILENAME).exists()
        assert not (restored / "rebrew-project.toml").exists()

    @pytest.mark.parametrize("failure", ["copy", "publish", "sync"])
    def test_database_publication_failure_keeps_project_files_consistent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
    ) -> None:
        from rebrew import utils
        from rebrew.metadata import sqlite as sqlite_store

        source = tmp_path / "source"
        target = tmp_path / "target"
        source.mkdir()
        target.mkdir()
        for root, size in ((source, 4), (target, 8)):
            _project(root)
            store = metadata_store(root / "rebrew-functions.toml", backend="sqlite", root=root)
            store.write({"format": 3, "GAME.0x1000": {"size": size}}, "test")
        (source / "game.exe").write_bytes(b"new-reference")
        (target / "game.exe").write_bytes(b"old-reference")
        config = target / "rebrew-project.toml"
        original_config = config.read_bytes() + b"# destination config\n"
        config.write_bytes(original_config)
        config.chmod(0o600)
        backup = backup_metadata_database(source, _off_tree(tmp_path, "backup"))
        real_replace = sqlite_store.os.replace
        real_fsync = sqlite_store.os.fsync
        real_write = utils.atomic_write_bytes
        published = False

        def _write(dest: Path, payload: bytes, **kwargs: Any) -> None:
            real_write(dest, payload, **kwargs)
            if failure == "copy" and dest == target / "game.exe" and payload == b"new-reference":
                raise OSError("database companion copy failed")

        def _replace(src: Path | str, dest: Path | str) -> None:
            nonlocal published
            if Path(dest) == target / DATABASE_FILENAME:
                if failure == "publish":
                    raise OSError("database publish failed")
                real_replace(src, dest)
                published = True
            else:
                real_replace(src, dest)

        def _sync(fd: int) -> None:
            if published and failure == "sync":
                raise OSError("database directory sync failed")
            real_fsync(fd)

        monkeypatch.setattr(sqlite_store.os, "replace", _replace)
        monkeypatch.setattr(sqlite_store.os, "fsync", _sync)
        monkeypatch.setattr(utils, "atomic_write_bytes", _write)
        # Directory fsync after publish is best-effort (Windows cannot open
        # a directory): a sync failure must not fail or roll back a restore
        # whose replace already landed. File fsyncs still fail the restore.
        if failure == "sync":
            restore_metadata_database(backup, target)
        else:
            with pytest.raises(OSError, match="database"):
                restore_metadata_database(backup, target)
        assert config.with_name(config.name + ".before-restore").stat().st_mode & 0o777 == 0o600
        if failure != "sync":
            assert config.read_bytes() == original_config
            assert config.stat().st_mode & 0o777 == 0o600
            assert (target / "game.exe").read_bytes() == b"old-reference"
            expected_size = 8
        else:
            assert config.read_bytes() == (source / "rebrew-project.toml").read_bytes()
            assert (target / "game.exe").read_bytes() == b"new-reference"
            expected_size = 4
        store = metadata_store(target / "rebrew-functions.toml", backend="sqlite", root=target)
        assert store.read("test")["GAME.0x1000"]["size"] == expected_size

    def test_restore_locks_config_before_database(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata import locking

        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "backup"))
        acquired: list[str] = []
        real_transaction = locking.file_transaction

        @contextmanager
        def _transaction(directory: Path, filename: str) -> Generator[None]:
            acquired.append(filename)
            with real_transaction(directory, filename):
                yield

        monkeypatch.setattr(locking, "file_transaction", _transaction)
        restore_metadata_database(backup, tmp_path)
        assert acquired[:2] == ["rebrew-project.toml", DATABASE_FILENAME]

    def test_round_trip_and_verify(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert dest.stat().st_mode & 0o777 == 0o444
        store.write({"format": 2, "GAME.0x1000": {"size": 8}}, "test")
        restore_metadata_database(dest, tmp_path)
        assert store.read("test")["GAME.0x1000"]["size"] == 4
        assert (tmp_path / (DATABASE_FILENAME + ".before-restore")).is_file()

    def test_restore_after_a_killed_writer_preserves_the_live_rows(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        store.write({"format": 2, "GAME.0x1000": {"size": 4}, "GAME.0x2000": {"size": 8}}, "test")
        journal = _kill_writer_mid_transaction(store.location)

        restore_metadata_database(dest, tmp_path)

        assert not journal.exists()
        assert "GAME.0x2000" not in store.read("test")
        preserved = tmp_path / (DATABASE_FILENAME + ".before-restore")
        documents = read_metadata_database_documents(preserved)
        assert documents["rebrew-functions.toml"]["GAME.0x2000"] == {"size": 8}
        assert not any(name.startswith("uncommitted-") for name in documents)

    def test_restore_fsyncs_preserved_database_before_displacing_live(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The .before-restore sidecar is the only copy of the live rows this
        # restore displaces: its staged bytes must be fsynced before the
        # replace publishes them (and the directory after), or a power loss
        # in that window loses exactly the rows the restore preserved.
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        store.write({"format": 2, "GAME.0x1000": {"size": 8}}, "test")
        synced: list[str] = []
        real_fsync = os.fsync

        def _spy(fd: int) -> None:
            synced.append(str(Path(f"/proc/self/fd/{fd}").readlink()))
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _spy)
        restore_metadata_database(dest, tmp_path)
        staging = DATABASE_FILENAME + ".before-restore.staging"
        assert any(path.endswith(staging) for path in synced)
        assert any(path == str(tmp_path) for path in synced)
        assert (tmp_path / (DATABASE_FILENAME + ".before-restore")).is_file()

    def test_restore_refuses_an_unreadable_live_database(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        store.location.chmod(0o644)
        store.location.write_bytes(b"not a database, but the only copy")

        with pytest.raises(MetadataStorageError, match="cannot read the live database"):
            restore_metadata_database(dest, tmp_path)

        assert store.location.read_bytes() == b"not a database, but the only copy"

    def test_restore_preserves_live_database_with_decoy_digest(self, tmp_path: Path) -> None:
        # A hand-paired decoy ``content_sha256`` (the backup content's hash on
        # tampered live content) must not snapshot-equal the backup: restore
        # compares hashes of content, so the live database is preserved.
        import hashlib

        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        store.write_text("format = 4\n")
        decoy = hashlib.sha256(b"format = 3\n").hexdigest()
        store.location.chmod(0o644)
        with sqlite3.connect(store.location) as connection:
            connection.execute(
                "UPDATE metadata_documents SET content = ?, content_sha256 = ? "
                "WHERE path = 'rebrew-functions.toml'",
                ("format = 3\n# tampered\n", decoy),
            )
        restore_metadata_database(dest, tmp_path)
        preserved = tmp_path / (DATABASE_FILENAME + ".before-restore")
        with sqlite3.connect(f"file:{preserved}?mode=ro", uri=True) as connection:
            kept = connection.execute("SELECT content FROM metadata_documents").fetchall()
        assert kept == [("format = 3\n# tampered\n",)]
        assert store.read("test") == {"format": 3}

    def test_read_after_a_killed_writer_rolls_the_journal_back(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        journal = _kill_writer_mid_transaction(store.location)

        assert store.read("test") == {"format": 2, "GAME.0x1000": {"size": 4}}

        assert not journal.exists() or not journal.stat().st_size
        assert store.location.stat().st_mode & 0o777 == 0o444

    def test_restore_refuses_when_sidecar_cannot_be_removed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Opening the live database recovers -journal and -wal; a stray -shm stays.
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        store.write({"format": 2, "GAME.0x1000": {"size": 8}}, "test")
        shm = tmp_path / (DATABASE_FILENAME + "-shm")
        shm.write_bytes(b"old-shm")
        real = Path.unlink

        def _unlink(self: Path, missing_ok: bool = False) -> None:
            if self.name.endswith("-shm"):
                raise OSError("busy")
            real(self, missing_ok=missing_ok)

        monkeypatch.setattr(Path, "unlink", _unlink)
        with pytest.raises(MetadataStorageError, match="stale SQLite sidecar"):
            restore_metadata_database(dest, tmp_path)
        assert shm.read_bytes() == b"old-shm"
        real(shm)
        assert store.read("test")["GAME.0x1000"]["size"] == 8

    def test_second_restore_refuses_when_preserved_copy_stays_readonly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        store.write({"format": 2, "GAME.0x1000": {"size": 8}}, "test")
        restore_metadata_database(dest, tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 9}}, "test")
        preserved = tmp_path / (DATABASE_FILENAME + ".before-restore")
        real = Path.chmod

        def _chmod(self: Path, mode: int) -> None:
            if self == preserved and mode == 0o644:
                raise OSError("operation not permitted")
            real(self, mode)

        monkeypatch.setattr(Path, "chmod", _chmod)
        with pytest.raises(
            MetadataStorageError, match="cannot make the preserved database writable"
        ):
            restore_metadata_database(dest, tmp_path)
        assert preserved.stat().st_mode & 0o777 == 0o444
        assert store.read("test")["GAME.0x1000"]["size"] == 9

    def test_restore_twice_keeps_first_preserved_copy(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        store.write({"format": 2, "GAME.0x1000": {"size": 8}}, "test")
        restore_metadata_database(dest, tmp_path)
        restore_metadata_database(dest, tmp_path)
        assert store.read("test")["GAME.0x1000"]["size"] == 4
        import sqlite3

        preserved = tmp_path / (DATABASE_FILENAME + ".before-restore")
        con = sqlite3.connect(f"file:{preserved}?mode=ro", uri=True)
        try:
            content = con.execute(
                "SELECT content FROM metadata_documents WHERE path = 'rebrew-functions.toml'"
            ).fetchone()[0]
        finally:
            con.close()
        assert "size = 8" in content

    def test_second_restore_keeps_the_first_displaced_database(self, tmp_path: Path) -> None:
        # Restoring a different backup must rotate the sidecar aside instead
        # of overwriting the only copy of what the first restore displaced.
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        first = backup_metadata_database(tmp_path, _off_tree(tmp_path, "first"))
        store.write({"format": 2, "GAME.0x1000": {"size": 8}}, "test")
        second = backup_metadata_database(tmp_path, _off_tree(tmp_path, "second"))
        store.write({"format": 2, "GAME.0x1000": {"size": 9}}, "test")
        restore_metadata_database(first, tmp_path)
        restore_metadata_database(second, tmp_path)
        assert store.read("test")["GAME.0x1000"]["size"] == 8
        import sqlite3

        preserved = tmp_path / (DATABASE_FILENAME + ".before-restore")
        rotated = preserved.with_name(preserved.name + ".1")

        def _size(path: Path) -> str:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                return con.execute(
                    "SELECT content FROM metadata_documents WHERE path = 'rebrew-functions.toml'"
                ).fetchone()[0]
            finally:
                con.close()

        assert "size = 4" in _size(preserved)
        assert "size = 9" in _size(rotated)

    def test_backup_carries_uploads_ledger_owner_only(self, tmp_path: Path) -> None:
        _project(tmp_path)
        _store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        _store.write({"format": 2}, "test")
        _ledger = _write_uploads_ledger(tmp_path)
        _dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        _backed = _off_tree(tmp_path) / ".rebrew" / "decompme-uploads.json"
        assert _backed.read_bytes() == _ledger.read_bytes()
        assert _backed.stat().st_mode & 0o777 == 0o600
        _ledger.unlink()
        restore_metadata_database(_dest, tmp_path)
        _restored = tmp_path / ".rebrew" / "decompme-uploads.json"
        assert _restored.read_bytes() == _backed.read_bytes()
        assert _restored.stat().st_mode & 0o777 == 0o600

    def test_sqlite_backup_roundtrips_verify_cache_and_ghidra_state(self, tmp_path: Path) -> None:
        # SQLite backup carries the verify cache/baseline (root and
        # per-target) and the Ghidra sync state, and restore brings
        # them back: a hand-rolled restore list once dropped them.
        _project(tmp_path)
        _store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        _store.write({"format": 2}, "test")
        _cache = tmp_path / ".rebrew" / "verify_cache.toml"
        _baseline = tmp_path / ".rebrew" / "verify_baseline.toml"
        _tgt_cache = tmp_path / ".rebrew" / "targets" / "abc123" / "verify_cache.toml"
        _tgt_baseline = tmp_path / ".rebrew" / "targets" / "abc123" / "verify_baseline.toml"
        _ghidra = tmp_path / ".rebrew" / "ghidra_sync_state.json"
        _tgt_cache.parent.mkdir(parents=True, exist_ok=True)
        _cache.write_text("entries = {}\n", encoding="utf-8")
        _baseline.write_text("target = 'game'\n", encoding="utf-8")
        _tgt_cache.write_text("entries = {}\n", encoding="utf-8")
        _tgt_baseline.write_text("target = 'game'\n", encoding="utf-8")
        _ghidra.write_text('{"a": "b"}\n', encoding="utf-8")
        for p in (_cache, _baseline, _tgt_cache, _tgt_baseline, _ghidra):
            p.chmod(0o444)
        _dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        for p in (_cache, _baseline, _tgt_cache, _tgt_baseline, _ghidra):
            p.unlink()
        restore_metadata_database(_dest, tmp_path)
        assert _cache.read_text(encoding="utf-8") == "entries = {}\n"
        assert _baseline.read_text(encoding="utf-8") == "target = 'game'\n"
        assert _tgt_cache.read_text(encoding="utf-8") == "entries = {}\n"
        assert _tgt_baseline.read_text(encoding="utf-8") == "target = 'game'\n"
        assert _ghidra.read_text(encoding="utf-8") == '{"a": "b"}\n'

    def test_sqlite_backup_roundtrips_stray_toml_stores(self, tmp_path: Path) -> None:
        # A hand-written/pre-migration rebrew-libraries.toml beside the
        # SQLite database is ignored on the routed read path, but it is
        # the bytes a later TOML switch would read and the only copy of
        # an edit the database never absorbed. The bundle must carry and
        # restore it instead of silently discarding it.
        _project(tmp_path)
        _store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        _store.write({"format": 2}, "test")
        _libraries = tmp_path / "rebrew-libraries.toml"
        _types = tmp_path / "rebrew-types.toml"
        _libraries.write_text("# libraries\n", encoding="utf-8")
        _types.write_text("# types\n", encoding="utf-8")
        _dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert "rebrew-libraries.toml" in verify_backup_manifest(_dest.parent)
        assert "rebrew-types.toml" in verify_backup_manifest(_dest.parent)
        _libraries.unlink()
        _types.unlink()
        restore_metadata_database(_dest, tmp_path)
        assert _libraries.read_text(encoding="utf-8") == "# libraries\n"
        assert _types.read_text(encoding="utf-8") == "# types\n"

    def test_sqlite_backup_roundtrips_pgsql_before_transfer_snapshots(self, tmp_path: Path) -> None:
        # The before-transfer snapshot is the only copy of the destination
        # a migrate pgsql replaced; the metadata bundle must carry it.
        _project(tmp_path)
        _store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        _store.write({"format": 2}, "test")
        _snapshot = tmp_path / ".rebrew" / "pgsql-before-transfer" / "rebrew-functions.toml"
        _snapshot.parent.mkdir(parents=True, exist_ok=True)
        _snapshot.write_text("format = 2\n", encoding="utf-8")
        _snapshot.chmod(0o444)
        # A later transfer rotates the previous snapshot aside; that copy is
        # the only record of the earlier destination, so it rides along too.
        _rotated = _snapshot.with_name(_snapshot.name + ".1")
        _rotated.write_text("format = 1\n", encoding="utf-8")
        _rotated.chmod(0o444)
        _dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        _snapshot.unlink()
        _rotated.unlink()
        restore_metadata_database(_dest, tmp_path)
        assert _snapshot.read_text(encoding="utf-8") == "format = 2\n"
        assert _rotated.read_text(encoding="utf-8") == "format = 1\n"

    def test_hidden_coverage_export_and_baseline_sidecars_ride_along(self, tmp_path: Path) -> None:
        # `coverage export --output .rebrew` puts history-carrying
        # snapshots in a hidden dir the coverage walk skips; they must
        # still ride the bundle (their `.lock` flock sidecars must not).
        # A baseline JSON sidecar (`verify_baseline.toml.json`) likewise
        # rides: restore clears a stale one beside a restored baseline,
        # so a sidecar only cleared would never come back.
        _project(tmp_path, backend="toml")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        export = tmp_path / ".rebrew" / "coverage-SERVER.toml"
        export.parent.mkdir(parents=True, exist_ok=True)
        export.write_text("format = 1\n", encoding="utf-8")
        (tmp_path / ".rebrew" / "coverage-SERVER.toml.lock").write_text("", encoding="utf-8")
        baseline = tmp_path / ".rebrew" / "targets" / "abc123" / "verify_baseline.toml"
        baseline.parent.mkdir(parents=True, exist_ok=True)
        baseline.write_text("target = 'game'\n", encoding="utf-8")
        sidecar = baseline.with_name("verify_baseline.toml.json")
        sidecar.write_text('{"stale": 1}\n', encoding="utf-8")
        root_baseline = tmp_path / ".rebrew" / "verify_baseline.toml"
        root_baseline.write_text("target = 'game'\n", encoding="utf-8")
        root_sidecar = tmp_path / ".rebrew" / "verify_baseline.toml.json"
        root_sidecar.write_text('{"stale": 2}\n', encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        manifest = verify_backup_manifest(bundle)
        assert ".rebrew/coverage-SERVER.toml" in manifest
        assert ".rebrew/coverage-SERVER.toml.lock" not in manifest
        assert ".rebrew/targets/abc123/verify_baseline.toml.json" in manifest
        assert ".rebrew/verify_baseline.toml.json" in manifest
        export.unlink()
        sidecar.unlink()
        root_sidecar.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert export.read_text(encoding="utf-8") == "format = 1\n"
        assert sidecar.read_text(encoding="utf-8") == '{"stale": 1}\n'
        assert root_sidecar.read_text(encoding="utf-8") == '{"stale": 2}\n'
        checked = verify_backup_bundle(bundle)["checked"]
        assert ".rebrew/coverage-SERVER.toml" in checked

    def test_restore_clears_stale_journal_and_verify_sidecar(self, tmp_path: Path) -> None:
        # A killed writer's rollback journal belongs to the pre-restore
        # database; left beside the restored file SQLite would replay it
        # against the new page image.  The verify-cache JSON sidecar is
        # likewise stale once the TOML is replaced.
        _project(tmp_path)
        _store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        _store.write({"format": 2, "GAME.0x1000": {"size": 4}}, "test")
        _cache = tmp_path / ".rebrew" / "verify_cache.toml"
        _cache.parent.mkdir(parents=True, exist_ok=True)
        _cache.write_text("entries = {}\n", encoding="utf-8")
        _dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        _journal = tmp_path / (DATABASE_FILENAME + "-journal")
        _journal.write_bytes(b"stale")
        _sidecar = tmp_path / ".rebrew" / "verify_cache.json"
        _sidecar.write_text('{"version": 1, "fingerprint": [1,2,3,4], "document": {}}')
        _store.write({"format": 2, "GAME.0x1000": {"size": 8}}, "test")
        _journal.write_bytes(b"stale2")
        restore_metadata_database(_dest, tmp_path)
        assert not _journal.exists()
        assert not _sidecar.exists()
        assert _store.read("test")["GAME.0x1000"]["size"] == 4

    def test_backup_accepts_a_stamped_json_cache_and_refuses_a_damaged_one(
        self, tmp_path: Path
    ) -> None:
        from rebrew.verify.cache import _VERIFY_JSON_MAGIC

        _project(tmp_path)
        metadata_store(tmp_path / "rebrew-functions.toml").write({"format": 3}, "test")
        directory = tmp_path / ".rebrew"
        directory.mkdir()
        (directory / "verify_cache.toml").write_text("entries = {}\n", encoding="utf-8")
        cache = directory / "verify_cache.json"
        cache.write_bytes(_VERIFY_JSON_MAGIC + b" 0\n{}\n")
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "good"))
        assert ".rebrew/verify_cache.json" in verify_backup_manifest(backup.parent)
        for damaged in (b"{", b"[]"):
            cache.write_bytes(_VERIFY_JSON_MAGIC + b" 0\n" + damaged)
            with pytest.raises(MetadataStorageError, match="corrupt backup"):
                backup_metadata_database(tmp_path, _off_tree(tmp_path, "bad"))

    def test_restore_keeps_the_json_cache_when_it_was_backed_up(self, tmp_path: Path) -> None:
        _project(tmp_path)
        metadata_store(tmp_path / "rebrew-functions.toml").write({"format": 3}, "test")
        directory = tmp_path / ".rebrew"
        directory.mkdir()
        (directory / "verify_cache.toml").write_text("entries = {}\n", encoding="utf-8")
        cache = directory / "verify_cache.json"
        cache.write_text('{"schema": 1}\n', encoding="utf-8")
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert ".rebrew/verify_cache.json" in verify_backup_manifest(backup.parent)

        restored = tmp_path / "restored"
        restore_metadata_database(backup, restored)
        assert (restored / ".rebrew" / cache.name).read_bytes() == cache.read_bytes()

    def test_missing_database_raises(self, tmp_path: Path) -> None:
        _project(tmp_path)
        with pytest.raises(FileNotFoundError):
            backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))

    def test_collect_pairs_corpus_rides_along_and_restores_writable(self, tmp_path: Path) -> None:
        # A --collect-pairs corpus under .rebrew/ is the only copy of the
        # pairs a training run collected (fsynced per record); losing the
        # tree lost it while doctor still reported the backup ready. The
        # torn tail a crash can leave rides opaque, the append-lock
        # sidecar is not state, and the restored corpus stays writable
        # because the writer keeps appending to it in place.
        _project(tmp_path)
        _store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        _store.write({"format": 2}, "test")
        corpus = tmp_path / ".rebrew" / "training-pairs.jsonl"
        corpus.parent.mkdir(parents=True, exist_ok=True)
        payload = '{"source": "int f(void) { return 1; }", "compiled_bytes": "aa"}\n{"torn"'
        corpus.write_text(payload, encoding="utf-8")
        (corpus.parent / "training-pairs.jsonl.lock").write_text("", encoding="utf-8")
        _write_extra_durable(tmp_path)
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        manifest = verify_backup_manifest(dest.parent)
        assert ".rebrew/training-pairs.jsonl" in manifest
        assert ".rebrew/training-pairs.jsonl.lock" not in manifest
        assert manifest.count(".rebrew/ga_runs.jsonl") == 1
        corpus.unlink()
        (tmp_path / ".rebrew" / "ga_runs.jsonl").unlink()
        restore_metadata_database(dest, tmp_path)
        assert corpus.read_text(encoding="utf-8") == payload
        assert corpus.stat().st_mode & 0o777 == 0o644

    def test_collect_pairs_uppercase_suffix_rides_along(self, tmp_path: Path) -> None:
        # The validators fold suffix case, so discovery must too: a
        # ``.JSONL`` corpus silently dropped by a case-sensitive glob
        # is the same loss as no backup for that file.
        from rebrew.metadata.sqlite import extra_durable_sources

        (tmp_path / ".rebrew").mkdir(parents=True)
        (tmp_path / ".rebrew" / "Pairs.JSONL").write_text("{}\n", encoding="utf-8")
        rels = [str(p.relative_to(tmp_path)) for p in extra_durable_sources(tmp_path)]
        assert ".rebrew/Pairs.JSONL" in rels

    def test_nested_collect_pairs_corpus_rides_along(self, tmp_path: Path) -> None:
        # ``--collect-pairs .rebrew/data/train.jsonl`` is accepted (any path
        # under .rebrew/), and its pairs are the only copy; a top-level-only
        # scan silently drops the corpus from every backup.
        from rebrew.metadata.sqlite import extra_durable_sources

        nested = tmp_path / ".rebrew" / "data" / "train.jsonl"
        nested.parent.mkdir(parents=True)
        nested.write_text("{}\n", encoding="utf-8")
        # Transient workdirs stay excluded even when nested.
        excluded = tmp_path / ".rebrew" / "data" / "probe" / "scratch.jsonl"
        excluded.parent.mkdir(parents=True)
        excluded.write_text("{}\n", encoding="utf-8")
        rels = [str(p.relative_to(tmp_path)) for p in extra_durable_sources(tmp_path)]
        assert ".rebrew/data/train.jsonl" in rels
        assert ".rebrew/data/probe/scratch.jsonl" not in rels

    def test_corrupt_backup_rejected(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2}, "test")
        bad = tmp_path / "bad.sqlite3"
        bad.write_bytes(b"not a database")
        with pytest.raises(MetadataStorageError):
            restore_metadata_database(bad, tmp_path)
        assert store.read("test") == {"format": 2}


class TestTransferSnapshot:
    def test_sqlite_transfer_closes_snapshot_read_connections(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sqlite3

        cfg = _project(tmp_path, "toml")
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        migrate_metadata(cfg, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        doc = store.read("test")
        doc["GAME.0x00001000"]["size"] = 7
        store.write(doc, "test")
        migrate_metadata(load_config(tmp_path), "toml")

        opened: list[sqlite3.Connection] = []
        closed: set[sqlite3.Connection] = set()
        real_connect = sqlite3.connect

        class TrackedConnection(sqlite3.Connection):
            def close(self) -> None:
                closed.add(self)
                super().close()

        def connect(*args: Any, **kwargs: Any) -> sqlite3.Connection:
            kwargs["factory"] = TrackedConnection
            connection = real_connect(*args, **kwargs)
            opened.append(connection)
            return connection

        monkeypatch.setattr(sqlite3, "connect", connect)
        migrate_metadata(load_config(tmp_path), "sqlite")
        assert opened
        assert set(opened) <= closed

    def test_sqlite_destination_snapshotted_before_overwrite(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import tempfile

        # The copy is staged inside the project, never in the system temp dir (D-engines10-1003).
        monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "no-system-temp"))
        cfg = _project(tmp_path, "toml")
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        migrate_metadata(cfg, "sqlite")
        # Inactive sqlite destination now holds v1; edit the sqlite copy, so
        # the next transfer back to sqlite overwrites a different destination.
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        doc = store.read("test")
        doc["GAME.0x00001000"]["size"] = 7
        store.write(doc, "test")
        migrate_metadata(load_config(tmp_path), "toml")
        migrate_metadata(load_config(tmp_path), "sqlite")
        snapshot = tmp_path / ".rebrew" / (DATABASE_FILENAME + ".before-transfer")
        # The database copy holds every store; no per-store TOML copy takes its name.
        assert sorted(
            str(p.relative_to(tmp_path))
            for p in tmp_path.rglob(DATABASE_FILENAME + ".before-transfer*")
        ) == [str(snapshot.relative_to(tmp_path))]
        assert (
            sorted(p.name for p in (tmp_path / ".rebrew").iterdir() if "snapshot" in p.name) == []
        )
        # The snapshot holds the pre-transfer destination, not the new content.
        import sqlite3

        con = sqlite3.connect(f"file:{snapshot}?mode=ro", uri=True)
        try:
            content = con.execute(
                "SELECT content FROM metadata_documents WHERE path = 'rebrew-functions.toml'"
            ).fetchone()[0]
        finally:
            con.close()
        assert "size = 7" in content  # pre-transfer destination held size 7, not 4
        assert "size = 4" not in content

    def test_second_transfer_keeps_the_first_displaced_destination(self, tmp_path: Path) -> None:
        # A later transfer displaces different bytes.  The first snapshot is
        # the only copy of what the first transfer replaced, so the rerun
        # must rotate it aside instead of leaving it stale or dropping it.
        cfg = _project(tmp_path, "toml")
        from rebrew.metadata.functions import update_field

        update_field(tmp_path, 0x1000, "SIZE", 4, "GAME")
        migrate_metadata(cfg, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        doc = store.read("test")
        doc["GAME.0x00001000"]["size"] = 7
        store.write(doc, "test")
        migrate_metadata(load_config(tmp_path), "toml")
        migrate_metadata(load_config(tmp_path), "sqlite")

        # Second displacement: the sqlite destination now holds size 7 while
        # the toml source still holds size 4, so the transfer overwrites a
        # destination the existing snapshot does not record.
        doc = store.read("test")
        doc["GAME.0x00001000"]["size"] = 9
        store.write(doc, "test")
        migrate_metadata(load_config(tmp_path), "toml")
        migrate_metadata(load_config(tmp_path), "sqlite")

        import sqlite3

        snapshot = tmp_path / ".rebrew" / (DATABASE_FILENAME + ".before-transfer")
        rotated = snapshot.with_name(snapshot.name + ".1")
        assert snapshot.is_file() and rotated.is_file()

        def _content(path: Path) -> str:
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                return con.execute(
                    "SELECT content FROM metadata_documents WHERE path = 'rebrew-functions.toml'"
                ).fetchone()[0]
            finally:
                con.close()

        assert "size = 9" in _content(snapshot)
        assert "size = 7" in _content(rotated)

        # A rerun that displaces the same bytes again reuses the snapshot.
        migrate_metadata(load_config(tmp_path), "toml")
        migrate_metadata(load_config(tmp_path), "sqlite")
        assert not snapshot.with_name(snapshot.name + ".2").exists()
        assert "size = 9" in _content(snapshot)


def _write_extra_durable(root: Path) -> None:
    """GA log + a BinSync baseline, the gitignored durable state."""
    (root / ".rebrew" / "sync").mkdir(parents=True, exist_ok=True)
    (root / ".rebrew" / "ga_runs.jsonl").write_text('{"ts":"r","matched":true}\n', encoding="utf-8")
    (root / ".rebrew" / "sync" / "baseline.toml").write_text(
        "format = 1\nrecords = {}\n", encoding="utf-8"
    )
    (root / ".rebrew" / "decompme-uploads.json").write_text(
        json.dumps({"digest1": {"slug": "abc", "claim_token": "tok", "api": "x", "at": "123"}}),
        encoding="utf-8",
    )


def _write_uploads_ledger(root: Path) -> Path:
    """The decomp.me claim-token ledger, as record_upload writes it: one JSON object."""
    path = root / ".rebrew" / "decompme-uploads.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "abc": {
                    "slug": "xyz",
                    "claim_token": "secret-token-123",
                    "api": "https://decomp.me",
                    "at": "123.0",
                }
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    return path


def _reseal_manifest(bundle: Path) -> None:
    """Recompute the manifest hashes for a bundle whose payload was corrupted.

    Restore verifies the manifest before the payload validators, so a
    test that corrupts a payload and expects the payload validator's
    message must re-seal the manifest or the manifest check fires first.
    """
    import hashlib

    manifest = bundle / "rebrew-backup.manifest.json"
    manifest.chmod(0o644)
    document = json.loads(manifest.read_text(encoding="utf-8"))
    for entry in document["files"]:
        target = bundle / entry["path"]
        payload = target.read_bytes()
        entry["size"] = len(payload)
        entry["sha256"] = hashlib.sha256(payload).hexdigest()
    manifest.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _downgrade_to_v14(database: Path) -> None:
    """Rewrite *database* in the schema-v14 layout an earlier release's backup carries.

    v14 is v15 without the revision cap, so the downgrade swaps only the
    table DDL (same columns, indexes and rows); the v14->v15 rebuild
    enforces the cap on copy.  Indexes are recreated after the table:
    ALTER ... RENAME carries them onto the backup name and DROP TABLE
    removes them, which would leave a bare table the v14 probe refuses.
    The v15 indexes are dropped with the backup table, freeing the names.
    """
    from rebrew.metadata.sqlite import (
        _INDEX_DDLS,
        _NULL_SHA_INDEX_DDL,
        _PATH_SHA_INDEX_DDL,
        _ROOT_INDEX_DDL,
        _SHA256_TRIGGER_DDL,
        _V14_DDL,
    )

    database.chmod(0o644)
    with closing(sqlite3.connect(database, isolation_level=None)) as connection:
        connection.execute("ALTER TABLE metadata_documents RENAME TO v15")
        connection.execute(_V14_DDL)
        connection.execute(
            "INSERT INTO metadata_documents(id, path, revision, content_sha256, content) "
            "SELECT id, path, revision, content_sha256, content FROM v15 ORDER BY id"
        )
        connection.execute("DROP TABLE v15")
        for ddl in (
            *_INDEX_DDLS,
            _ROOT_INDEX_DDL,
            _NULL_SHA_INDEX_DDL,
            _PATH_SHA_INDEX_DDL,
            _SHA256_TRIGGER_DDL,
        ):
            connection.execute(ddl)
        connection.execute("PRAGMA user_version = 14")
    database.chmod(0o444)


def test_schema_v14_backup_verifies_and_restores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The top of the accepted range: a v14 bundle (the release just
    # before the current schema) must verify and restore, or the
    # documented "schema 1 to 14" range silently shrinks at its edge.
    project = tmp_path / "project"
    project.mkdir()
    config = _project(project, "sqlite")
    (project / "game.exe").write_bytes(b"MZ")
    metadata_store(project / "rebrew-functions.toml", backend="sqlite", root=project).write(
        {"format": 3, "GAME.0x1000": {"size": 4}}, "test"
    )
    monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **kwargs: config)
    runner = CliRunner()
    made = runner.invoke(app, ["metadata", "backup", "--dir", str(tmp_path / "bk"), "--json"])
    assert made.exit_code == 0, made.output
    backup = Path(json.loads(made.output)["file"])
    _downgrade_to_v14(backup)
    _reseal_manifest(backup.parent)

    verified = runner.invoke(app, ["metadata", "verify-backup", "--file", str(backup), "--json"])
    assert verified.exit_code == 0, verified.output
    assert json.loads(verified.output)["documents"] == 1
    documents = read_metadata_database_documents(backup)
    assert documents["rebrew-functions.toml"]["GAME.0x1000"]["size"] == 4
    with closing(sqlite3.connect(backup.as_uri() + "?mode=ro", uri=True)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 14

    restored = tmp_path / "restored"
    config = SimpleNamespace(root=restored, metadata_backend="sqlite")
    result = runner.invoke(app, ["metadata", "restore", "--file", str(backup), "--json"])
    assert result.exit_code == 0, result.output
    database = restored / DATABASE_FILENAME
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
        # Restore upgrades the v14 backup to the current schema.
        from rebrew.metadata.sqlite import _SCHEMA_VERSION

        assert connection.execute("PRAGMA user_version").fetchone()[0] == _SCHEMA_VERSION
    store = metadata_store(restored / "rebrew-functions.toml", backend="sqlite", root=restored)
    assert store.read("test")["GAME.0x1000"]["size"] == 4


@pytest.mark.parametrize("backend", ["sqlite", "toml"])
def test_reused_backup_directory_preserves_earlier_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
) -> None:
    source = _project(tmp_path, backend)
    functions = tmp_path / "rebrew-functions.toml"
    metadata_store(functions, backend=backend, root=tmp_path).write({"format": 3}, "test")
    if backend == "sqlite":
        retired = tmp_path / ".rebrew" / "ghidra_sync_state.json"
        retired.parent.mkdir(parents=True, exist_ok=True)
        retired.write_text('{"old_operation": "accepted"}\n', encoding="utf-8")
    else:
        retired = functions.with_suffix(".d") / "old.toml"
        retired.parent.mkdir()
        retired.write_text('format = 3\n["GAME.0x1000"]\nname = "old"\n', encoding="utf-8")

    restored = tmp_path / "restored"
    config = source
    monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **kwargs: config)
    runner = CliRunner()
    args = ["metadata", "backup", "--dir", str(_off_tree(tmp_path)), "--json"]
    first = runner.invoke(app, args)
    assert first.exit_code == 0, first.output
    first_backup = Path(json.loads(first.output)["file"])
    first_bundle = first_backup if backend == "toml" else first_backup.parent
    retired.unlink()
    metadata_store(functions, backend=backend, root=tmp_path).write(
        {"format": 3, "GAME.0x2000": {"name": "added"}}, "test"
    )

    def fail_manifest(*_args: Any) -> None:
        raise OSError("failed before publication")

    with monkeypatch.context() as failed:
        failed.setattr("rebrew.metadata.sqlite._write_backup_manifest", fail_manifest)
        failure = runner.invoke(app, args)
        assert failure.exit_code != 0
        assert "failed before publication" in failure.output

    relative = retired.relative_to(tmp_path)
    assert relative.as_posix() in verify_backup_manifest(first_bundle)
    second = runner.invoke(app, args)
    assert second.exit_code == 0, second.output
    backup = Path(json.loads(second.output)["file"])
    bundle = backup if backend == "toml" else backup.parent
    assert bundle != first_bundle
    assert relative.as_posix() in verify_backup_manifest(first_bundle)
    assert relative.as_posix() not in verify_backup_manifest(bundle)

    config = SimpleNamespace(root=restored, metadata_backend=backend)
    result = runner.invoke(app, ["metadata", "restore", "--file", str(backup), "--json"])
    assert result.exit_code == 0, result.output
    assert not (restored / relative).exists()


def test_backup_refuses_inside_project_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # An in-tree destination shares the tree's failure domain; the CLI
    # refuses it (the library guard names the off-tree requirement).
    project = tmp_path / "project"
    project.mkdir()
    config = _project(project, "toml")
    metadata_store(project / "rebrew-functions.toml", backend="toml", root=project).write(
        {"format": 3}, "test"
    )
    monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **kwargs: config)
    from typer.testing import CliRunner

    runner = CliRunner()
    result = runner.invoke(app, ["metadata", "backup", "--dir", str(project / "inside")])
    assert result.exit_code != 0, result.output
    assert "inside the project tree" in result.output
    assert "warning:" not in result.output
    assert not (project / "inside").exists()


@pytest.mark.parametrize("backend", ["sqlite", "toml"])
def test_backup_and_restore_accept_relative_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    config = _project(project, backend)
    metadata_store(project / "rebrew-functions.toml", backend=backend, root=project).write(
        {"format": 3}, "test"
    )
    monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **kwargs: config)
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    made = runner.invoke(app, ["metadata", "backup", "--dir", "off-tree", "--json"])
    assert made.exit_code == 0, made.output
    backup = Path(json.loads(made.output)["file"])
    assert backup.is_absolute() and backup.exists()
    relative = backup.relative_to(tmp_path)
    restored = runner.invoke(app, ["metadata", "restore", "--file", str(relative), "--json"])
    assert restored.exit_code == 0, restored.output


def _downgrade_to_v7(database: Path) -> None:
    """Rewrite *database* in the schema-v7 layout an earlier release's backup carries."""
    from rebrew.metadata.sqlite import _ROOT_INDEX_DDL, _V6_DDL, _V10_TAIL_DDLS

    database.chmod(0o644)
    with closing(sqlite3.connect(database, isolation_level=None)) as connection:
        connection.execute("ALTER TABLE metadata_documents RENAME TO v8")
        connection.execute(_V6_DDL)
        connection.execute(
            "INSERT INTO metadata_documents(id, path, revision, content) "
            "SELECT id, path, revision, content FROM v8"
        )
        connection.execute("DROP TABLE v8")
        for ddl in (*_V10_TAIL_DDLS, _ROOT_INDEX_DDL):
            connection.execute(ddl)
        connection.execute("PRAGMA user_version = 7")
    database.chmod(0o444)


def test_schema_v7_backup_verifies_and_restores(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    config = _project(project, "sqlite")
    (project / "game.exe").write_bytes(b"MZ")
    metadata_store(project / "rebrew-functions.toml", backend="sqlite", root=project).write(
        {"format": 3, "GAME.0x1000": {"size": 4}}, "test"
    )
    monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **kwargs: config)
    runner = CliRunner()
    made = runner.invoke(app, ["metadata", "backup", "--dir", str(tmp_path / "bk"), "--json"])
    assert made.exit_code == 0, made.output
    backup = Path(json.loads(made.output)["file"])
    _downgrade_to_v7(backup)
    _reseal_manifest(backup.parent)

    verified = runner.invoke(app, ["metadata", "verify-backup", "--file", str(backup), "--json"])
    assert verified.exit_code == 0, verified.output
    assert json.loads(verified.output)["documents"] == 1
    documents = read_metadata_database_documents(backup)
    assert documents["rebrew-functions.toml"]["GAME.0x1000"]["size"] == 4
    with closing(sqlite3.connect(backup.as_uri() + "?mode=ro", uri=True)) as connection:
        assert connection.execute("PRAGMA user_version").fetchone()[0] == 7

    restored = tmp_path / "restored"
    config = SimpleNamespace(root=restored, metadata_backend="sqlite")
    result = runner.invoke(app, ["metadata", "restore", "--file", str(backup), "--json"])
    assert result.exit_code == 0, result.output
    database = restored / DATABASE_FILENAME
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as connection:
        # Restore upgrades the v7 backup through to the current schema.
        from rebrew.metadata.sqlite import _SCHEMA_VERSION

        assert connection.execute("PRAGMA user_version").fetchone()[0] == _SCHEMA_VERSION
    store = metadata_store(restored / "rebrew-functions.toml", backend="sqlite", root=restored)
    assert store.read("test")["GAME.0x1000"]["size"] == 4


def test_prune_backup_generations_keeps_newest_and_canonical(tmp_path: Path) -> None:
    # Changed backups accumulate generations beside the canonical bundle;
    # pruning keeps the canonical bundle and the newest generation.  The
    # excluded (just published) generation survives even though it is not
    # among the kept set.
    dest = _off_tree(tmp_path, "backups")
    published = []
    for version in range(4):
        (tmp_path / "rebrew-functions.toml").write_text(
            f"format=3\n# v{version}\n", encoding="utf-8"
        )
        published.append(backup_metadata_toml(tmp_path, dest))
    canonical, older, newer, newest = published
    for index, generation in enumerate(published):
        # Publication order, independent of filesystem timestamp granularity.
        os.utime(generation, (1_700_000_000 + index * 10, 1_700_000_000 + index * 10))
    removed = prune_backup_generations(dest, "toml", 1, exclude=newest)
    assert removed == [older]
    assert not older.exists()
    assert newer.is_dir()
    assert canonical.is_dir()
    assert newest.is_dir()
    # The surviving generation still verifies as a bundle.
    verify_backup_manifest(newest)


def test_prune_keeps_verifiable_fallback_when_newest_kept_is_corrupt(tmp_path: Path) -> None:
    # With --keep 1 the kept generation is the only fallback if the newest
    # bundle proves corrupt. Pruning before verifying deleted the last good
    # generation to retain a corrupt one; verify first, widen to the next
    # verifiable generation, and delete the corrupt kept one instead.
    dest = _off_tree(tmp_path, "backups")
    published = []
    for version in range(4):
        (tmp_path / "rebrew-functions.toml").write_text(
            f"format=3\n# v{version}\n", encoding="utf-8"
        )
        published.append(backup_metadata_toml(tmp_path, dest))
    canonical, older, newer, newest = published
    for index, generation in enumerate(published):
        os.utime(generation, (1_700_000_000 + index * 10, 1_700_000_000 + index * 10))
    corrupt = newer / "rebrew-functions.toml"
    corrupt.chmod(0o644)
    corrupt.write_text("not toml [[[\n", encoding="utf-8")
    removed = prune_backup_generations(dest, "toml", 1, exclude=newest)
    assert removed == [newer]
    assert older.is_dir()
    assert not newer.exists()
    assert canonical.is_dir()
    assert newest.is_dir()
    verify_backup_manifest(older)


def test_prune_warns_when_destination_unlistable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # An unreadable destination must warn, not read as "nothing to prune":
    # generations would accumulate unseen until the next backup fails.
    dest = tmp_path / "missing-backups"
    real_iterdir = Path.iterdir

    def _denied(self: Path) -> Any:
        if self == dest.resolve():
            raise PermissionError("denied")
        return real_iterdir(self)

    monkeypatch.setattr(Path, "iterdir", _denied)
    with caplog.at_level("WARNING"):
        assert prune_backup_generations(dest, "toml", 1) == []
    assert "could not list backup generations" in caplog.text


def test_prune_backup_generations_sqlite(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    _project(project, "sqlite")
    dest = _off_tree(tmp_path, "backups")
    store = metadata_store(project / "rebrew-functions.toml", backend="sqlite", root=project)
    published = []
    for value in range(4):
        store.write({"format": 2, "GAME.0x1000": {"size": value}}, "test")
        published.append(backup_metadata_database(project, dest).parent)
    for index, generation in enumerate(published):
        os.utime(generation, (1_700_000_000 + index * 10, 1_700_000_000 + index * 10))
    removed = prune_backup_generations(dest, "sqlite", 1, exclude=published[-1])
    assert removed == [published[1]]
    assert not published[1].exists()
    assert published[2].is_dir()
    assert published[-1].is_dir()
    assert published[0] == dest
    assert list(dest.glob("*.sqlite3"))


@pytest.mark.parametrize("backend", ["sqlite", "toml"])
def test_backup_keep_prunes_older_generations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    config = _project(project, backend)
    store = metadata_store(project / "rebrew-functions.toml", backend=backend, root=project)
    monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **kwargs: config)
    dest = _off_tree(tmp_path, "backups")
    runner = CliRunner()
    args = ["metadata", "backup", "--dir", str(dest), "--json"]
    for size in (1, 2, 3):
        store.write({"format": 3, "GAME.0x1000": {"size": size}}, "test")
        assert runner.invoke(app, args).exit_code == 0
    store.write({"format": 3, "GAME.0x1000": {"size": 4}}, "test")
    kept = runner.invoke(app, ["metadata", "backup", "--dir", str(dest), "--keep", "1", "--json"])
    assert kept.exit_code == 0, kept.output
    report = json.loads(kept.output)
    assert len(report["pruned"]) == 1
    assert not Path(report["pruned"][0]).exists()
    # --keep 0 is refused rather than deleting every generation.
    refused = runner.invoke(
        app, ["metadata", "backup", "--dir", str(dest), "--keep", "0", "--json"]
    )
    assert refused.exit_code != 0


@pytest.mark.parametrize("backend", ["sqlite", "toml"])
def test_backup_refuses_keep_zero_before_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    config = _project(project, backend)
    store = metadata_store(project / "rebrew-functions.toml", backend=backend, root=project)
    store.write({"format": 3, "GAME.0x1000": {"size": 1}}, "test")
    monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **kwargs: config)
    dest = _off_tree(tmp_path, "backups")
    refused = CliRunner().invoke(
        app, ["metadata", "backup", "--dir", str(dest), "--keep", "0", "--json"]
    )
    assert refused.exit_code == 2, refused.output
    assert "--keep must be at least 1" in refused.output
    assert not dest.exists() or not any(dest.iterdir())


@pytest.mark.parametrize("backend", ["sqlite", "toml"])
def test_backup_without_keep_warns_generations_accumulate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, backend: str
) -> None:
    """A scheduled backup with no ``--keep`` grows the destination without
    bound; the failure that eventually surfaces is disk-full, so the CLI
    names the accumulation while the operator can still choose a keep."""
    project = tmp_path / "project"
    project.mkdir()
    config = _project(project, backend)
    store = metadata_store(project / "rebrew-functions.toml", backend=backend, root=project)
    store.write({"format": 3, "GAME.0x1000": {"size": 1}}, "test")
    monkeypatch.setattr("rebrew.metadata_cli.require_config", lambda **kwargs: config)
    dest = _off_tree(tmp_path, "backups")
    runner = CliRunner()
    warned = runner.invoke(app, ["metadata", "backup", "--dir", str(dest)])
    assert warned.exit_code == 0, warned.output
    assert "every run adds a backup" in warned.output
    kept = runner.invoke(app, ["metadata", "backup", "--dir", str(dest), "--keep", "3"])
    assert kept.exit_code == 0, kept.output
    assert "every run adds a backup" not in kept.output


class TestBackupManifest:
    """The bundle manifest proves a backup is complete before restore."""

    def test_toml_backup_writes_manifest_covering_every_file(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        _write_extra_durable(tmp_path)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        checked = verify_backup_manifest(bundle)
        assert "rebrew-functions.toml" in checked
        assert ".rebrew/ga_runs.jsonl" in checked
        assert ".rebrew/decompme-uploads.json" in checked
        assert ".rebrew/sync/baseline.toml" in checked

    def test_restore_refuses_bundle_with_corrupted_payload(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        bad = bundle / "rebrew-functions.toml"
        bad.chmod(0o644)
        bad.write_text("format=3\nchanged=1\n", encoding="utf-8")
        with pytest.raises(MetadataStorageError, match="manifest verification failed"):
            restore_metadata_toml(bundle, tmp_path)
        assert (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8") == "format=3\n"

    def test_restore_refuses_bundle_with_missing_file(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        _write_extra_durable(tmp_path)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        (bundle / ".rebrew" / "ga_runs.jsonl").unlink()
        with pytest.raises(MetadataStorageError, match="missing file"):
            restore_metadata_toml(bundle, tmp_path)

    def test_restore_refuses_bundle_without_manifest(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        (bundle / "rebrew-backup.manifest.json").unlink()
        with pytest.raises(MetadataStorageError, match="no manifest"):
            restore_metadata_toml(bundle, tmp_path)

    def test_restore_refuses_symlinked_payload(self, tmp_path: Path) -> None:
        # A symlinked bundle payload verifies by following the link
        # outside the bundle: bytes the operator never backed up would
        # restore as if carried. A legitimate bundle holds no symlinks
        # (staging writes regular files), so the manifest check refuses.
        import hashlib
        import json as _json

        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        outside = tmp_path / "outside.toml"
        outside.write_bytes(b'[functions."0x1000"]\nname="x"\n')
        bad = bundle / "rebrew-functions.toml"
        bad.chmod(0o644)
        bad.unlink()
        bad.symlink_to(outside)
        data = outside.read_bytes()
        manifest_path = bundle / "rebrew-backup.manifest.json"
        manifest_path.chmod(0o644)
        manifest_path.write_text(
            _json.dumps(
                {
                    "version": 1,
                    "files": [
                        {
                            "path": "rebrew-functions.toml",
                            "size": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(),
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(MetadataStorageError, match="symlinked"):
            restore_metadata_toml(bundle, tmp_path)

    def test_sqlite_backup_writes_manifest_and_restore_verifies_it(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        checked = verify_backup_manifest(_off_tree(tmp_path))
        assert "rebrew-metadata.backup.sqlite3" in checked
        # A corrupted database copy (same size, flipped byte) is refused
        # by the manifest before sqlite ever opens it.
        bad = _off_tree(tmp_path) / "rebrew-metadata.backup.sqlite3"
        bad.chmod(0o644)
        payload = bytearray(bad.read_bytes())
        payload[-1] ^= 0xFF
        bad.write_bytes(bytes(payload))
        with pytest.raises(MetadataStorageError, match="manifest verification failed"):
            restore_metadata_database(dest, tmp_path)

    def test_root_scan_caches_ride_along(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        cover = tmp_path / ".rebrew" / "name-map-cover.json"
        roles = tmp_path / ".rebrew" / "data-scan-roles" / "0123456789abcdef.json"
        roles.parent.mkdir()
        cover.write_text('{"version": 2, "stamp": [], "files": {}}\n', encoding="utf-8")
        roles.write_text(
            '{"version": 1, "stamp": [], "identity": "", "files": {}}\n', encoding="utf-8"
        )
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        checked = verify_backup_manifest(bundle)
        assert ".rebrew/name-map-cover.json" in checked
        assert ".rebrew/data-scan-roles/0123456789abcdef.json" in checked
        cover.unlink()
        roles.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert cover.read_text(encoding="utf-8") == '{"version": 2, "stamp": [], "files": {}}\n'
        assert roles.read_text(encoding="utf-8") == (
            '{"version": 1, "stamp": [], "identity": "", "files": {}}\n'
        )

    def test_include_closures_sidecar_rides_along(self, tmp_path: Path) -> None:
        # Written by compiler.cache.include_closure_cache (stamp/checksum/body),
        # not by the data-scan caches beside metadata_dir; leaving it out
        # silently dropped it from every bundle. Rides along now, restored
        # 0600 like its writer; a corrupt copy fails the backup up front.
        import hashlib

        import msgspec

        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        sidecar = tmp_path / ".rebrew" / "include-closures.json"
        body = msgspec.json.encode({"a.c": [[["x.h"], False, [[1, 2, 3, 4, "s"]], [], []]]})
        raw = b"\n".join((b"v1:posix:deadbeef", hashlib.sha256(body).hexdigest().encode(), body))
        sidecar.write_bytes(raw)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert ".rebrew/include-closures.json" in verify_backup_manifest(bundle)
        sidecar.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert sidecar.read_bytes() == raw
        assert sidecar.stat().st_mode & 0o777 == 0o600
        sidecar.write_bytes(b"v1:posix:deadbeef\nbad\n{}")
        with pytest.raises(MetadataStorageError, match="corrupt backup"):
            backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree-2"))

    def test_per_target_verify_json_sidecar_rides_along(self, tmp_path: Path) -> None:
        # The per-target parsed-JSON sidecar belongs with its TOML cache,
        # exactly as the root sidecar does; backing up only the TOML
        # left a restored per-target cache to re-parse.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        namespace = tmp_path / ".rebrew" / "targets" / "abc123"
        namespace.mkdir(parents=True)
        (namespace / "verify_cache.toml").write_text("entries = {}\n", encoding="utf-8")
        sidecar = namespace / "verify_cache.json"
        sidecar.write_text('{"version": 2}\n', encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        rel = ".rebrew/targets/abc123/verify_cache.json"
        assert rel in verify_backup_manifest(bundle)
        sidecar.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert sidecar.read_text(encoding="utf-8") == '{"version": 2}\n'

    def test_nested_metadata_dir_caches_ride_along(self, tmp_path: Path) -> None:
        # Scan/document caches live beside the stores (metadata_dir), which
        # may nest below root; root-only collection left them unbacked.
        nested = tmp_path / "src" / "game"
        (nested / ".rebrew" / "metadata-doc").mkdir(parents=True)
        (nested / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        cover = nested / ".rebrew" / "name-map-cover.json"
        roles = nested / ".rebrew" / "data-scan-roles" / "0123456789abcdef.json"
        roles.parent.mkdir()
        cover.write_text('{"version": 2, "stamp": [], "files": {}}\n', encoding="utf-8")
        roles.write_text(
            '{"version": 1, "stamp": [], "identity": "", "files": {}}\n', encoding="utf-8"
        )
        doc = nested / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.json"
        doc.write_text('{"version": 1, "fingerprint": []}\n', encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        checked = verify_backup_manifest(bundle)
        assert "src/game/.rebrew/name-map-cover.json" in checked
        assert "src/game/.rebrew/data-scan-roles/0123456789abcdef.json" in checked
        assert "src/game/.rebrew/metadata-doc/rebrew-functions.toml.json" in checked
        cover.unlink()
        roles.unlink()
        doc.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert cover.read_text(encoding="utf-8") == '{"version": 2, "stamp": [], "files": {}}\n'
        assert roles.read_text(encoding="utf-8") == (
            '{"version": 1, "stamp": [], "identity": "", "files": {}}\n'
        )
        assert doc.read_text(encoding="utf-8") == '{"version": 1, "fingerprint": []}\n'

    def test_nested_metadata_dir_durable_extras_ride_along(self, tmp_path: Path) -> None:
        # Writers keyed by metadata_dir (extern-names) and by the route root
        # (journal, replication, verify caches, sync baselines, uploads,
        # prune snapshots) sit beside a nested store, not at the project
        # root. Root-only collection left a nested tree's pending-write
        # journal and verify state unbacked while its stores rode along.
        nested = tmp_path / "src" / "game"
        (nested / ".rebrew" / "sync").mkdir(parents=True)
        (nested / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        journal = nested / ".rebrew" / "metadata-journal.toml"
        journal.write_text("x = 1\n", encoding="utf-8")
        replication = nested / ".rebrew" / "metadata-replication.toml"
        replication.write_text("x = 1\n", encoding="utf-8")
        extern = nested / ".rebrew" / "extern-names.json"
        extern.write_text('{"version": 1}\n', encoding="utf-8")
        verify_cache = nested / ".rebrew" / "verify_cache.toml"
        verify_cache.write_text("entries = {}\n", encoding="utf-8")
        baseline = nested / ".rebrew" / "verify_baseline.toml"
        baseline.write_text("entries = {}\n", encoding="utf-8")
        target_cache = nested / ".rebrew" / "targets" / "abc123" / "verify_cache.toml"
        target_cache.parent.mkdir(parents=True, exist_ok=True)
        target_cache.write_text("entries = {}\n", encoding="utf-8")
        sync_baseline = nested / ".rebrew" / "sync" / "foo.toml"
        sync_baseline.write_text("x = 1\n", encoding="utf-8")
        uploads = nested / ".rebrew" / "decompme-uploads.json"
        uploads.write_text(
            '{"a": {"slug": "s", "claim_token": "t", "api": "a", "at": "1"}}\n',
            encoding="utf-8",
        )
        prune_snapshot = (
            nested / ".rebrew" / "prune-snapshots" / "rebrew-functions.toml.before-prune"
        )
        prune_snapshot.parent.mkdir(parents=True, exist_ok=True)
        prune_snapshot.write_text("format=3\n", encoding="utf-8")
        corpus = nested / ".rebrew" / "custom-corpus.jsonl"
        corpus.write_text("{}\n", encoding="utf-8")
        ga_log = nested / ".rebrew" / "ga_runs.jsonl"
        ga_log.write_text("{}\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        checked = verify_backup_manifest(bundle)
        for rel in (
            "src/game/.rebrew/metadata-journal.toml",
            "src/game/.rebrew/metadata-replication.toml",
            "src/game/.rebrew/extern-names.json",
            "src/game/.rebrew/verify_cache.toml",
            "src/game/.rebrew/verify_baseline.toml",
            "src/game/.rebrew/targets/abc123/verify_cache.toml",
            "src/game/.rebrew/sync/foo.toml",
            "src/game/.rebrew/decompme-uploads.json",
            "src/game/.rebrew/prune-snapshots/rebrew-functions.toml.before-prune",
            "src/game/.rebrew/custom-corpus.jsonl",
            "src/game/.rebrew/ga_runs.jsonl",
        ):
            assert rel in checked, rel
        for path in (
            journal,
            replication,
            extern,
            verify_cache,
            baseline,
            target_cache,
            sync_baseline,
            uploads,
            prune_snapshot,
            corpus,
            ga_log,
        ):
            path.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert journal.read_text(encoding="utf-8") == "x = 1\n"
        assert verify_cache.read_text(encoding="utf-8") == "entries = {}\n"
        assert uploads.stat().st_mode & 0o777 == 0o600

    def test_nested_sqlite_metadata_dir_extras_ride_along(self, tmp_path: Path) -> None:
        # A pure-SQLite nested metadata_dir has no TOML tree, so the TOML-walk
        # bases missed its journal/extern-names; the rows live in the DB at
        # the root while writers keyed by metadata_dir sit beside the store.
        _project(tmp_path, backend="sqlite")
        nested_store = metadata_store(
            tmp_path / "src" / "rebrew-functions.toml", backend="sqlite", root=tmp_path
        )
        nested_store.write({"format": 3, "GAME.0x1000": {"size": 4}}, "test")
        nested = tmp_path / "src"
        journal = nested / ".rebrew" / "metadata-journal.toml"
        journal.parent.mkdir(parents=True, exist_ok=True)
        journal.write_text("x = 1\n", encoding="utf-8")
        extern = nested / ".rebrew" / "extern-names.json"
        extern.write_text('{"version": 1}\n', encoding="utf-8")
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        checked = verify_backup_manifest(backup.parent)
        assert "src/.rebrew/metadata-journal.toml" in checked
        assert "src/.rebrew/extern-names.json" in checked
        restored = tmp_path / "restored"
        restore_metadata_database(backup, restored)
        assert (restored / "src" / ".rebrew" / "metadata-journal.toml").read_text(
            encoding="utf-8"
        ) == "x = 1\n"
        assert (restored / "src" / ".rebrew" / "extern-names.json").read_text(
            encoding="utf-8"
        ) == '{"version": 1}\n'

    def test_corrupt_durable_extra_fails_backup_before_publish(self, tmp_path: Path) -> None:
        # A bundle that restore would refuse must not be published as if
        # it were a good backup: the backup names the corrupt extra.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        state = tmp_path / ".rebrew" / "ghidra_sync_state.json"
        state.parent.mkdir(parents=True, exist_ok=True)
        state.write_text("not json\n", encoding="utf-8")
        with pytest.raises(MetadataStorageError, match="ghidra_sync_state"):
            backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert not _off_tree(tmp_path, "off-tree").exists()

    def test_metadata_doc_cache_rides_along(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        cache_dir = tmp_path / ".rebrew" / "metadata-doc"
        cache_dir.mkdir(parents=True, exist_ok=True)
        cached = cache_dir / "rebrew-functions.toml.json"
        cached.write_text('{"version": 1, "fingerprint": []}\n', encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        backed = bundle / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.json"
        assert backed.read_text(encoding="utf-8") == '{"version": 1, "fingerprint": []}\n'
        assert ".rebrew/metadata-doc/rebrew-functions.toml.json" in verify_backup_manifest(bundle)
        cached.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert cached.read_text(encoding="utf-8") == '{"version": 1, "fingerprint": []}\n'

    @pytest.mark.parametrize("legacy", [False, True])
    def test_slim_metadata_cache_rides_along(self, tmp_path: Path, *, legacy: bool) -> None:
        from rebrew.metadata.functions import load_metadata, save_metadata

        root = tmp_path / "project"
        nested = root / "src" / "game"
        nested.mkdir(parents=True)
        save_metadata(nested, {("GAME", 0x401000): {"name": "start", "kind": "FUNCTION"}})
        load_metadata(nested, deepcopy=False, slim=True)
        rel = "src/game/.rebrew/metadata-doc/rebrew-functions.toml.slim.json"
        cache = root / rel
        raw = cache.read_bytes()
        assert raw.startswith(b"RBM1")
        if legacy:
            raw = cache.with_name("rebrew-functions.toml.json").read_bytes()
            cache.write_bytes(raw)
        bundle = backup_metadata_toml(root, tmp_path / "backup")
        assert rel in verify_backup_bundle(bundle)["checked"]
        cache.unlink()
        restore_metadata_toml(bundle, root)
        assert cache.read_bytes() == raw

    @pytest.mark.parametrize("bad", [b"RBM1", b"RBM1\x02\0\0\0[]\x80", b"RBM1\x06\0\0\0[2,[]]\x81"])
    def test_corrupt_slim_metadata_cache_refuses_backup(self, tmp_path: Path, bad: bytes) -> None:
        from rebrew.metadata.functions import save_metadata

        save_metadata(tmp_path, {("GAME", 0x401000): {"name": "start"}})
        cache = tmp_path / ".rebrew" / "metadata-doc" / "rebrew-functions.toml.slim.json"
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_bytes(bad)
        dest = _off_tree(tmp_path)
        with pytest.raises(MetadataStorageError, match="slim.json: corrupt backup"):
            backup_metadata_toml(tmp_path, dest)
        assert not dest.exists()

    def test_flirt_install_record_rides_along(self, tmp_path: Path) -> None:
        # The install record is the only evidence which copies are stock:
        # without it a restored tree cannot tell a stock copy from a local
        # edit, so withdrawal handling preserves records it should replace.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        sigs = tmp_path / "flirt_sigs"
        sigs.mkdir()
        ledger = sigs / ".rebrew-installed.json"
        payload = '{"libc.sig": {"sha256": "abc", "arch": "x86"}}\n'
        ledger.write_text(payload, encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        rel = "flirt_sigs/.rebrew-installed.json"
        assert rel in verify_backup_manifest(bundle)
        assert (bundle / rel).read_text(encoding="utf-8") == payload
        ledger.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert ledger.read_text(encoding="utf-8") == payload

    def test_flirt_signature_bytes_ride_along(self, tmp_path: Path) -> None:
        # flirt_sigs/ is gitignored in scaffolded projects, so the bundle
        # is the only off-tree copy of the .sig/.pat bytes; a restored
        # install ledger without them claims stock copies that are gone.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        sig_dir = tmp_path / "flirt_sigs" / "msvc"
        sig_dir.mkdir(parents=True)
        sig = sig_dir / "libcmt.sig"
        pat = sig_dir / "libcmt.pat"
        sig.write_bytes(b"\x00SIG\xff\xfe")
        pat.write_text("pattern bytes\n", encoding="utf-8")
        (tmp_path / "flirt_sigs" / ".rebrew-installed.json").write_text(
            '{"msvc/libcmt.sig": {"sha256": "abc"}}\n', encoding="utf-8"
        )
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        checked = verify_backup_manifest(bundle)
        assert "flirt_sigs/msvc/libcmt.sig" in checked
        assert "flirt_sigs/msvc/libcmt.pat" in checked
        sig.unlink()
        pat.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert sig.read_bytes() == b"\x00SIG\xff\xfe"
        assert pat.read_text(encoding="utf-8") == "pattern bytes\n"

    def test_corrupt_flirt_install_record_fails_backup_before_publish(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        sigs = tmp_path / "flirt_sigs"
        sigs.mkdir()
        (sigs / ".rebrew-installed.json").write_text('{"libc.sig": {"arch": "x86"}}\n')
        with pytest.raises(MetadataStorageError, match="install record"):
            backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert not _off_tree(tmp_path, "off-tree").exists()

    def test_kept_source_preimage_rides_along(self, tmp_path: Path) -> None:
        # A shared import or skeleton --force leaves the only copy of the
        # removed bytes under .rebrew/source-backups/.  Losing the tree
        # must not lose that copy.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        backups = tmp_path / ".rebrew" / "source-backups"
        backups.mkdir(parents=True)
        kept = backups / "f1.c.shared-import.1.abc.orig"
        kept.write_bytes(b"int f(void) { return 1; }\n")
        displaced = backups / "f1.c.shared-import.1.abc.orig.before-restore"
        displaced.write_bytes(b"not a source pre-image\n")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        rel = ".rebrew/source-backups/f1.c.shared-import.1.abc.orig"
        assert rel in verify_backup_manifest(bundle)
        assert (bundle / rel).read_bytes() == b"int f(void) { return 1; }\n"
        assert ".rebrew/source-backups/f1.c.shared-import.1.abc.orig.before-restore" not in (
            verify_backup_manifest(bundle)
        )
        kept.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert kept.read_bytes() == b"int f(void) { return 1; }\n"

    def test_toml_backup_carries_target_binary(self, tmp_path: Path) -> None:
        # The target binary is the non-regenerable input: a bundle that
        # omits it leaves a restored tree that cannot verify.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n'
            '[targets.game]\nbinary = "original/game.exe"\n'
            'reversed_dir = "src"\nmodule = "GAME"\n'
            '[metadata]\nbackend = "toml"\n',
            encoding="utf-8",
        )
        binary = tmp_path / "original" / "game.exe"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"MZ\x00\x01\x02")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert "original/game.exe" in verify_backup_manifest(bundle)
        backed = bundle / "original" / "game.exe"
        assert backed.read_bytes() == b"MZ\x00\x01\x02"
        # Restore reinstalls it after the live copy is lost.
        binary.unlink()
        assert not binary.exists()
        restore_metadata_toml(bundle, tmp_path)
        assert binary.read_bytes() == b"MZ\x00\x01\x02"


class TestTomlBackup:
    def test_backup_refuses_unparseable_config_instead_of_dropping_binary(
        self, tmp_path: Path
    ) -> None:
        # A corrupt rebrew-project.toml must fail the backup loudly: an
        # empty relpath list would publish a bundle silently missing the
        # target binary and BinSync state it claims to carry.
        _project(tmp_path, "toml")
        (tmp_path / "rebrew-project.toml").write_text("not valid [[[toml\n", encoding="utf-8")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "game.exe").write_bytes(b"MZ-reference")
        with pytest.raises(MetadataStorageError, match="rebrew-project.toml"):
            backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))

    def test_round_trip_covers_all_stores_and_dropins(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        dropins = tmp_path / "rebrew-functions.d"
        dropins.mkdir()
        (dropins / "game.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "rebrew-data.toml").write_text("format=2\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert (bundle / "rebrew-functions.toml").is_file()
        assert (bundle / "rebrew-functions.d" / "game.toml").is_file()
        dest = tmp_path / "rebrew-functions.toml"
        dest.chmod(0o644)
        dest.write_text("format=3\nchanged=1\n", encoding="utf-8")
        installed = restore_metadata_toml(bundle, tmp_path)
        assert dest in installed
        assert dest.read_text(encoding="utf-8") == "format=3\n"
        assert (
            dest.with_name(dest.name + ".before-restore").read_text(encoding="utf-8")
            == "format=3\nchanged=1\n"
        )

    def test_backup_carries_before_transfer_and_coverage_exports(self, tmp_path: Path) -> None:
        # metadata_transfer._snapshot_destination parks the only copy of a
        # displaced TOML destination beside the store; coverage exports to
        # any in-tree --output dir (default snapshots/, legacy db/) hold
        # history import-history has not imported. Both must ride the bundle.
        _project(tmp_path, "toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "rebrew-functions.toml.before-transfer").write_text(
            "format=3\n", encoding="utf-8"
        )
        (tmp_path / "rebrew-functions.toml.before-transfer.1").write_text(
            "format=3\n", encoding="utf-8"
        )
        for rel in ("db/coverage-game.toml", "exports/coverage-game.toml"):
            cov = tmp_path / rel
            cov.parent.mkdir(parents=True, exist_ok=True)
            cov.write_text("version=1\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert (bundle / "rebrew-functions.toml.before-transfer").is_file()
        assert (bundle / "rebrew-functions.toml.before-transfer.1").is_file()
        assert (bundle / "db" / "coverage-game.toml").is_file()
        assert (bundle / "exports" / "coverage-game.toml").is_file()
        dest = tmp_path / "restore-target"
        dest.mkdir()
        restore_metadata_toml(bundle, dest)
        assert (dest / "rebrew-functions.toml.before-transfer").is_file()
        assert (dest / "db" / "coverage-game.toml").is_file()

    def test_backup_carries_ga_pruned_keys_tombstones(self, tmp_path: Path) -> None:
        # ``matcher.solutions._record_pruned_keys`` writes one run-key per
        # line to ``ga_runs.pruned-keys`` beside the GA log, and
        # ``extra_durable_sources`` carries it. Every backup on a tree
        # that pruned losses must still publish: the validator has to
        # accept the sidecar (and refuse a NUL-bearing one) instead of
        # rejecting it as unrecognized, which left the stores unprotected.
        _project(tmp_path, "toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "game.exe").write_bytes(b"MZ-reference")
        _seed_log(tmp_path)
        sidecar = tmp_path / ".rebrew" / "ga_runs.pruned-keys"
        sidecar.write_text('{"symbol": "_malloc"}\n{"symbol": "_free"}\n', encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        carried = bundle / ".rebrew" / "ga_runs.pruned-keys"
        assert carried.read_text(encoding="utf-8") == sidecar.read_text(encoding="utf-8")
        assert carried.stat().st_mode & 0o777 == 0o644
        assert ".rebrew/ga_runs.pruned-keys" in verify_backup_bundle(bundle)["checked"]
        dest = tmp_path / "restore-target"
        dest.mkdir()
        restore_metadata_toml(bundle, dest)
        assert (dest / ".rebrew" / "ga_runs.pruned-keys").read_text(
            encoding="utf-8"
        ) == sidecar.read_text(encoding="utf-8")
        sidecar.chmod(0o644)
        sidecar.write_bytes(b"key\x00with-nul\n")
        with pytest.raises(MetadataStorageError, match="corrupt backup"):
            backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree-2"))

    def test_backup_copies_under_the_restore_locks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path, "toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        dropins = tmp_path / "rebrew-functions.d"
        dropins.mkdir()
        (dropins / "crt.toml").write_text("format=3\n", encoding="utf-8")
        locks = ("rebrew-project.toml.lock", "rebrew-functions.toml.lock")
        held: dict[str, list[bool]] = {}
        from rebrew import utils

        real_write = utils.atomic_write_bytes

        def _write(dest: Path, payload: bytes, **kwargs: Any) -> None:
            # fcntl is POSIX-only; on Windows the utils lock is msvcrt-based
            # and this probe cannot run, so only record held locks there.
            if os.name == "posix":
                import fcntl

                for name in locks:
                    with (tmp_path / name).open("a") as probe:
                        try:
                            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except BlockingIOError:
                            held.setdefault(dest.name, []).append(True)
                        else:
                            fcntl.flock(probe, fcntl.LOCK_UN)
                            held.setdefault(dest.name, []).append(False)
            real_write(dest, payload, **kwargs)

        monkeypatch.setattr(utils, "atomic_write_bytes", _write)
        backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))

        if os.name != "posix":
            return
        assert held["rebrew-functions.toml"] == [True, True]
        assert held["crt.toml"] == [True, True]
        assert held["rebrew-project.toml"] == [True, True]

    def test_restore_twice_keeps_first_preserved_copy(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\norig=1\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        dest = tmp_path / "rebrew-functions.toml"
        dest.chmod(0o644)
        dest.write_text("format=3\norig=2\n", encoding="utf-8")
        restore_metadata_toml(bundle, tmp_path)
        restore_metadata_toml(bundle, tmp_path)
        assert dest.read_text(encoding="utf-8") == "format=3\norig=1\n"
        assert (
            dest.with_name(dest.name + ".before-restore").read_text(encoding="utf-8")
            == "format=3\norig=2\n"
        )

    def test_restore_preserves_and_deactivates_new_dropins(self, tmp_path: Path) -> None:
        root = tmp_path / "project"
        store = metadata_store(root / "rebrew-functions.toml", backend="toml", root=root)
        row = {"name": "original"}
        store.write({"format": 3, "GAME.0x1000": row}, "functions")
        backup = backup_metadata_toml(root, _off_tree(tmp_path, "backups"))
        store.write({"format": 3}, "functions")
        dropin = root / "rebrew-functions.d" / "new.toml"
        metadata_store(dropin, backend="toml", root=root).write(
            {"format": 3, "GAME.0x1000": row}, "functions"
        )
        old_bytes = dropin.read_bytes()

        restore_metadata_toml(backup, root)

        assert store.read("functions")["GAME.0x1000"] == row
        assert not dropin.exists()
        assert dropin.with_suffix(".toml.before-restore").read_bytes() == old_bytes

    def test_second_restore_keeps_the_first_displaced_store(self, tmp_path: Path) -> None:
        # Restoring a different bundle must rotate the sidecar aside instead
        # of overwriting the only copy of what the first restore displaced.
        dest = tmp_path / "rebrew-functions.toml"
        dest.write_text("format=3\norig=1\n", encoding="utf-8")
        first = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "first"))
        dest.chmod(0o644)
        dest.write_text("format=3\norig=2\n", encoding="utf-8")
        second = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "second"))
        dest.chmod(0o644)
        dest.write_text("format=3\norig=3\n", encoding="utf-8")
        restore_metadata_toml(first, tmp_path)
        restore_metadata_toml(second, tmp_path)
        assert dest.read_text(encoding="utf-8") == "format=3\norig=2\n"
        preserved = dest.with_name(dest.name + ".before-restore")
        assert preserved.read_text(encoding="utf-8") == "format=3\norig=1\n"
        assert (
            preserved.with_name(preserved.name + ".1").read_text(encoding="utf-8")
            == "format=3\norig=3\n"
        )

    def test_missing_stores_raise_not_empty_bundle(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))

    def test_staged_backup_cleanup_failure_releases_the_guard(self, tmp_path: Path) -> None:
        # A busy staging tree must not strand the file-transaction lock:
        # cleanup records the failure, always exits the guard, and (on a
        # clean exit) surfaces it; with a body error already in flight it
        # logs instead of masking that error.
        from rebrew.metadata.sqlite import _StagedBackup

        staged = _StagedBackup(tmp_path / "bundle")
        # Manual __enter__: the test drives _cleanup directly; a `with`
        # block would publish the (manifest-less) staging tree on exit.
        stage, _ = staged.__enter__()  # ruff: ignore[unnecessary-dunder-call] -- test drives __enter__ without a with-block publish
        assert stage.is_dir()
        guard = staged._guard
        assert guard is not None

        def busy_cleanup() -> None:
            raise OSError("device busy")

        assert staged._temp is not None
        staged._temp.cleanup = busy_cleanup
        with pytest.raises(OSError, match="device busy"):
            staged._cleanup()
        assert staged._guard is None
        assert staged._temp is None
        # The guard was exited exactly once: a second cleanup is a no-op.
        staged._cleanup()

    def test_staged_backup_cleanup_failure_does_not_mask_body_error(
        self, tmp_path: Path, caplog: Any
    ) -> None:
        import logging

        from rebrew.metadata.sqlite import _StagedBackup

        def busy_cleanup() -> None:
            raise OSError("device busy")

        with (
            caplog.at_level(logging.WARNING, logger="rebrew.metadata.sqlite"),
            pytest.raises(RuntimeError, match="body blew up"),
            _StagedBackup(tmp_path / "bundle") as (stage, staged),
        ):
            assert stage.is_dir()
            assert staged._temp is not None
            staged._temp.cleanup = busy_cleanup
            raise RuntimeError("body blew up")
        assert "device busy" in caplog.text
        assert staged._guard is None

    def test_identical_toml_backup_rerun_publishes_no_new_generation(self, tmp_path: Path) -> None:
        # A scheduled backup (or retry after a crash) with unchanged
        # sources must converge on the existing bundle, not accumulate a
        # ``-<uuid>`` copy per run.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        dest = _off_tree(tmp_path, "off-tree")
        first = backup_metadata_toml(tmp_path, dest)
        second = backup_metadata_toml(tmp_path, dest)
        assert second == first
        generations = [
            p for p in dest.iterdir() if p.name.startswith("rebrew-metadata.backup.toml")
        ]
        assert generations == [first]
        # Changed sources do publish a new generation beside the old one.
        (tmp_path / "rebrew-functions.toml").chmod(0o644)
        (tmp_path / "rebrew-functions.toml").write_text("format=3\nchanged=1\n", encoding="utf-8")
        third = backup_metadata_toml(tmp_path, dest)
        assert third != first
        assert third.is_dir() and first.is_dir()

    def test_identical_sqlite_backup_rerun_publishes_no_new_generation(
        self, tmp_path: Path
    ) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2}, "test")
        dest = _off_tree(tmp_path, "off-tree")
        first = backup_metadata_database(tmp_path, dest)
        second = backup_metadata_database(tmp_path, dest)
        assert second == first
        nested = [p for p in dest.iterdir() if p.name.startswith(".rebrew-backup-") and p.is_dir()]
        assert nested == []

    def test_in_tree_destination_refused(self, tmp_path: Path) -> None:
        # An in-tree bundle shares the tree's failure domain; refuse it
        # for both backends instead of silently succeeding.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        with pytest.raises(ValueError, match="inside the project tree"):
            backup_metadata_toml(tmp_path, tmp_path / "backups")
        _project(tmp_path, "sqlite")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2}, "test")
        with pytest.raises(ValueError, match="inside the project tree"):
            backup_metadata_database(tmp_path, tmp_path / "backups")

    def test_sqlite_before_transfer_snapshots_ride_along(self, tmp_path: Path) -> None:
        # The inactive destination a transfer displaced is held only by
        # the .before-transfer snapshot; it must ride in bundles (and a
        # corrupt one must refuse restore) like the pgsql snapshots.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        rebrew_dir = tmp_path / ".rebrew"
        rebrew_dir.mkdir(exist_ok=True)
        snapshot = rebrew_dir / (DATABASE_FILENAME + ".before-transfer")
        _project(tmp_path, "sqlite")
        metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path).write(
            {"format": 2}, "test"
        )
        from rebrew.metadata.sqlite import snapshot_metadata_database

        snapshot_metadata_database(tmp_path, snapshot)
        snapshot.chmod(0o444)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path))
        assert f".rebrew/{DATABASE_FILENAME}.before-transfer" in verify_backup_manifest(bundle)
        restore_metadata_toml(bundle, tmp_path)
        assert (tmp_path / ".rebrew" / (DATABASE_FILENAME + ".before-transfer")).is_file()

    def test_backup_rerun_reuses_generation(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import record_function_rows

        record_function_rows(
            tmp_path, [{"module": "GAME", "va": 0x1000, "identity": {"file": "src/a.c"}}]
        )
        off = _off_tree(tmp_path)
        first = backup_metadata_toml(tmp_path, off)
        names_after_first = sorted(p.name for p in off.iterdir())
        again = backup_metadata_toml(tmp_path, off)
        assert again == first
        assert sorted(p.name for p in off.iterdir()) == names_after_first
        record_function_rows(
            tmp_path, [{"module": "GAME", "va": 0x2000, "identity": {"file": "src/b.c"}}]
        )
        changed = backup_metadata_toml(tmp_path, off)
        assert changed != first
        assert changed.is_dir() and first.is_dir()
        stable = backup_metadata_toml(tmp_path, off)
        assert stable == changed
        generations = sorted(p.name for p in off.iterdir() if p.is_dir())
        assert first.name in generations and changed.name in generations

    def test_file_digests_streamed_rows_match_content(self, tmp_path: Path) -> None:
        # ``_file_digests`` hashes via a streamed digest; its rows must stay
        # exactly ``(relative path, size, sha256)`` for bundle reuse checks.
        import hashlib

        from rebrew.metadata.sqlite import _file_digests

        bundle = tmp_path / "bundle"
        (bundle / "sub").mkdir(parents=True)
        (bundle / "a.toml").write_bytes(b"alpha")
        (bundle / "sub" / "b.bin").write_bytes(bytes(range(256)) * 64)
        assert _file_digests(bundle) == (
            ("a.toml", 5, hashlib.sha256(b"alpha").hexdigest()),
            ("sub/b.bin", 256 * 64, hashlib.sha256(bytes(range(256)) * 64).hexdigest()),
        )

    def test_nested_bundle_matches_size_and_content(self, tmp_path: Path) -> None:
        # The manifest-less reuse check: identical trees match, a same-size
        # content change and a size change both refuse reuse.
        import hashlib
        import json

        from rebrew.metadata.sqlite import _nested_bundle_matches

        def stage(name: str, payload: bytes) -> Path:
            root = tmp_path / name
            root.mkdir()
            (root / "doc.toml").write_bytes(payload)
            manifest = {
                "version": 1,
                "files": [
                    {
                        "path": "doc.toml",
                        "size": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                ],
            }
            (root / "rebrew-backup.manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            return root

        identical = stage("identical", b"same-bytes")
        existing = tmp_path / "existing"
        existing.mkdir()
        (existing / "doc.toml").write_bytes(b"same-bytes")
        assert _nested_bundle_matches(existing, identical)
        (existing / "doc.toml").write_bytes(b"diff-bytes")
        assert not _nested_bundle_matches(existing, identical)
        (existing / "doc.toml").write_bytes(b"same-bytes-longer")
        assert not _nested_bundle_matches(existing, identical)

    def test_extern_and_name_map_caches_ride_along(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        rebrew_dir = tmp_path / ".rebrew"
        rebrew_dir.mkdir(exist_ok=True)
        extern = rebrew_dir / "extern-names.json"
        name_map = rebrew_dir / "name_to_va_cache.json"
        extern.write_text(
            '{"version": 1, "files": {"a.c": {"stamp": [1, 2, 3, 4], "names": ["f"]}}}\n',
            encoding="utf-8",
        )
        name_map.write_text(
            '{"version": 3, "key": "abc", "map": {"_helper": 1234}}\n', encoding="utf-8"
        )
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        checked = verify_backup_manifest(bundle)
        assert ".rebrew/extern-names.json" in checked
        assert ".rebrew/name_to_va_cache.json" in checked
        extern.unlink()
        name_map.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert extern.read_text(encoding="utf-8") == (
            '{"version": 1, "files": {"a.c": {"stamp": [1, 2, 3, 4], "names": ["f"]}}}\n'
        )
        assert name_map.read_text(encoding="utf-8") == (
            '{"version": 3, "key": "abc", "map": {"_helper": 1234}}\n'
        )

    def test_corrupt_new_caches_refuse_restore(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        extern = tmp_path / ".rebrew" / "extern-names.json"
        extern.write_text('{"version": 1, "files": {}}\n', encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        bad = bundle / ".rebrew" / "extern-names.json"
        bad.chmod(0o644)
        bad.write_text("not json\n", encoding="utf-8")
        _reseal_manifest(bundle)
        with pytest.raises(MetadataStorageError, match="corrupt backup"):
            restore_metadata_toml(bundle, tmp_path)

    def test_backup_carries_ga_log_and_sync_baselines(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        _write_extra_durable(tmp_path)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert (bundle / ".rebrew" / "ga_runs.jsonl").read_text() == ('{"ts":"r","matched":true}\n')
        assert (bundle / ".rebrew" / "sync" / "baseline.toml").is_file()
        uploads = bundle / ".rebrew" / "decompme-uploads.json"
        assert json.loads(uploads.read_text())["digest1"]["claim_token"] == "tok"  # ruff: ignore[hardcoded-password-string] -- fixture claim_token value, not a credential
        assert uploads.stat().st_mode & 0o777 == 0o600

    def test_restore_roundtrips_ga_log_and_baselines(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        _write_extra_durable(tmp_path)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        (tmp_path / ".rebrew" / "ga_runs.jsonl").unlink()
        (tmp_path / ".rebrew" / "sync" / "baseline.toml").unlink()
        (tmp_path / ".rebrew" / "decompme-uploads.json").unlink()
        installed = restore_metadata_toml(bundle, tmp_path)
        assert tmp_path / ".rebrew" / "ga_runs.jsonl" in installed
        assert (tmp_path / ".rebrew" / "ga_runs.jsonl").read_text() == (
            '{"ts":"r","matched":true}\n'
        )
        assert (tmp_path / ".rebrew" / "sync" / "baseline.toml").read_text() == (
            "format = 1\nrecords = {}\n"
        )
        uploads = tmp_path / ".rebrew" / "decompme-uploads.json"
        assert json.loads(uploads.read_text())["digest1"]["claim_token"] == "tok"  # ruff: ignore[hardcoded-password-string] -- fixture claim_token value, not a credential
        assert uploads.stat().st_mode & 0o777 == 0o600

    def test_restore_roundtrips_uploads_ledger_owner_only(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        ledger = _write_uploads_ledger(tmp_path)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        backed = bundle / ".rebrew" / "decompme-uploads.json"
        assert backed.read_bytes() == ledger.read_bytes()
        assert backed.stat().st_mode & 0o777 == 0o600
        ledger.unlink()
        installed = restore_metadata_toml(bundle, tmp_path)
        assert tmp_path / ".rebrew" / "decompme-uploads.json" in installed
        restored = tmp_path / ".rebrew" / "decompme-uploads.json"
        assert restored.read_bytes() == backed.read_bytes()
        assert restored.stat().st_mode & 0o777 == 0o600

    def test_restore_rejects_corrupt_uploads_ledger_and_leaves_stores_alone(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        _write_uploads_ledger(tmp_path)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        bad = bundle / ".rebrew" / "decompme-uploads.json"
        bad.chmod(0o644)
        bad.write_text('{"abc": {"slug": "xyz"}\n', encoding="utf-8")
        _reseal_manifest(bundle)
        with pytest.raises(MetadataStorageError, match="corrupt backup"):
            restore_metadata_toml(bundle, tmp_path)
        assert (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8") == "format=3\n"

    def test_restore_tolerates_corrupt_ga_log_line(self, tmp_path: Path) -> None:
        # A crash mid-append tears the GA log's tail; the log's reader
        # skips malformed lines, so the bundle carries the bytes instead
        # of refusing a restore (and backup) over the fragment.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        _write_extra_durable(tmp_path)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        ga = bundle / ".rebrew" / "ga_runs.jsonl"
        ga.chmod(0o644)
        ga.write_text("not json\n", encoding="utf-8")
        _reseal_manifest(bundle)
        restore_metadata_toml(bundle, tmp_path)
        assert (tmp_path / ".rebrew" / "ga_runs.jsonl").read_text() == "not json\n"

    def test_torn_ga_tail_backs_up_and_restores(self, tmp_path: Path) -> None:
        # The crash shape: one fsynced record, then a partial line with
        # no newline.  Backup must publish (the stores need protection
        # after the crash), the drill must pass, and the roundtrip must
        # hand the reader a log whose good records still parse.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        log = tmp_path / ".rebrew" / "ga_runs.jsonl"
        log.write_bytes(b'{"ts":"r","matched":true}\n{"ts":"2026","matched":tr')
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert (bundle / ".rebrew" / "ga_runs.jsonl").read_bytes() == log.read_bytes()
        verify_backup_bundle(bundle)
        log.unlink()
        restore_metadata_toml(bundle, tmp_path)
        from rebrew.matcher.solutions import _iter_run_records

        assert list(_iter_run_records(log)) == [{"ts": "r", "matched": True}]

    def test_restore_rejects_corrupt_uploads_and_leaves_stores_alone(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        _write_extra_durable(tmp_path)
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        uploads = bundle / ".rebrew" / "decompme-uploads.json"
        uploads.chmod(0o644)
        uploads.write_text('{"a": 5}', encoding="utf-8")
        _reseal_manifest(bundle)
        with pytest.raises(MetadataStorageError, match="corrupt backup"):
            restore_metadata_toml(bundle, tmp_path)
        assert (
            json.loads((tmp_path / ".rebrew" / "decompme-uploads.json").read_text())["digest1"][
                "claim_token"
            ]
            == "tok"  # ruff: ignore[hardcoded-password-string] -- fixture claim_token value, not a credential
        )

    def test_sqlite_backup_roundtrips_uploads(self, tmp_path: Path) -> None:
        _project(tmp_path)
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2}, "test")
        _write_extra_durable(tmp_path)
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        uploads = tmp_path / ".rebrew" / "decompme-uploads.json"
        uploads.unlink()
        restore_metadata_database(dest, tmp_path)
        ledger = json.loads(uploads.read_text())
        assert ledger["digest1"]["claim_token"] == "tok"  # ruff: ignore[hardcoded-password-string] -- fixture claim_token value, not a credential
        assert uploads.stat().st_mode & 0o777 == 0o600

    def test_sqlite_backup_carries_target_binary(self, tmp_path: Path) -> None:
        # The target binary is irreplaceable; a SQLite backup that omits
        # it leaves a restored tree that cannot verify, same as TOML.
        _project(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\nshared_dir = ""\n'
            '[targets.game]\nbinary = "original/game.exe"\nreversed_dir = "src"\nmodule = "GAME"\n'
            '[metadata]\nbackend = "sqlite"\n',
            encoding="utf-8",
        )
        binary = tmp_path / "original" / "game.exe"
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"MZ\x00\x01\x02")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 2}, "test")
        dest = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert "original/game.exe" in verify_backup_manifest(_off_tree(tmp_path))
        binary.unlink()
        restore_metadata_database(dest, tmp_path)
        assert binary.read_bytes() == b"MZ\x00\x01\x02"

    def test_corrupt_bundle_leaves_stores_alone(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        bad = bundle / "rebrew-functions.toml"
        bad.chmod(0o644)
        bad.write_text("not toml [[[\n", encoding="utf-8")
        _reseal_manifest(bundle)
        with pytest.raises(MetadataStorageError):
            restore_metadata_toml(bundle, tmp_path)
        assert (tmp_path / "rebrew-functions.toml").read_text(encoding="utf-8") == "format=3\n"


class TestRestoreDrill:
    """A backup never restored is a hypothesis; pin the drill."""

    def test_pgsql_project_backup_and_drill_refused(self, tmp_path: Path) -> None:
        # A pgsql project's documents live in the database; the local
        # TOML files are inactive. Publishing a TOML bundle for such a
        # project would manifest+receipt a backup that never held the
        # documents, and the drill would report it restorable while a
        # restore installs files the restored config never reads. Both
        # the backup and the drill must refuse, naming pg_dump.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n'
            '[targets.game]\nbinary = "game.exe"\n'
            'reversed_dir = "src"\nmodule = "GAME"\n'
            '[metadata]\nbackend = "pgsql"\n',
            encoding="utf-8",
        )
        (tmp_path / "game.exe").write_bytes(b"MZ")
        with pytest.raises(MetadataStorageError, match="pg_dump"):
            backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        with pytest.raises(MetadataStorageError, match="pg_dump"):
            backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree-db"))
        assert backup_receipt_age(tmp_path) is None
        # A hand-assembled old-shape bundle (taken before the refusal)
        # carrying a pgsql config fails the drill, not green.
        bundle = _off_tree(tmp_path, "off-tree") / "rebrew-metadata.backup.toml"
        bundle.mkdir(parents=True)
        files = []
        for name in ("rebrew-project.toml", "rebrew-functions.toml", "game.exe"):
            payload = (tmp_path / name).read_bytes()
            (bundle / name).write_bytes(payload)
            import hashlib as _hashlib

            files.append(
                {"path": name, "size": len(payload), "sha256": _hashlib.sha256(payload).hexdigest()}
            )
        (bundle / "rebrew-backup.manifest.json").write_text(
            json.dumps({"version": 1, "files": files}), encoding="utf-8"
        )
        with pytest.raises(MetadataStorageError, match="pg_dump"):
            verify_backup_bundle(bundle)

    def test_full_round_trip_covers_snapshots_and_extras(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "rebrew-project.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
        snap = tmp_path / "snapshots" / "coverage-game.toml"
        snap.parent.mkdir()
        snap.write_text("version=1\ntarget='game'\n", encoding="utf-8")
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        (tmp_path / ".rebrew" / "ga_runs.jsonl").write_text('{"a":1}\n', encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        from rebrew.metadata.sqlite import verify_backup_manifest

        assert "snapshots/coverage-game.toml" in verify_backup_manifest(bundle)
        assert ".rebrew/ga_runs.jsonl" in verify_backup_manifest(bundle)
        snap.unlink()
        (tmp_path / ".rebrew" / "ga_runs.jsonl").unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert snap.read_text(encoding="utf-8") == "version=1\ntarget='game'\n"
        assert (tmp_path / ".rebrew" / "ga_runs.jsonl").read_text(encoding="utf-8") == '{"a":1}\n'

    def test_corrupt_salvage_rides_along_unparsed(self, tmp_path: Path) -> None:
        # ``preserve_corrupt`` moves an unparseable store aside before a
        # write rebuilds it; that ``.corrupt`` copy is the only copy of
        # the discarded bytes.  It must ride the bundle as opaque bytes:
        # parsing it (the TOML branch of ``_validate_extra``) would refuse
        # the very file it exists to save.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "rebrew-project.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
        salvage = tmp_path / "rebrew-functions.toml.corrupt"
        salvage.write_text("not toml [[[\n", encoding="utf-8")
        stamped = tmp_path / "rebrew-functions.toml.12345.corrupt"
        stamped.write_text("also not toml [[[\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        manifest = verify_backup_manifest(bundle)
        assert "rebrew-functions.toml.corrupt" in manifest
        assert "rebrew-functions.toml.12345.corrupt" in manifest
        salvage.unlink()
        stamped.unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert salvage.read_text(encoding="utf-8") == "not toml [[[\n"
        assert stamped.read_text(encoding="utf-8") == "also not toml [[[\n"

    def test_store_less_backup_refused(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
        (tmp_path / ".rebrew").mkdir(exist_ok=True)
        (tmp_path / ".rebrew" / "ga_runs.jsonl").write_text('{"a":1}\n', encoding="utf-8")
        with pytest.raises(FileNotFoundError, match="no metadata stores"):
            backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))

    def test_before_prune_snapshot_rides_along(self, tmp_path: Path) -> None:
        # ``orphans prune`` snapshots SQLite rows to ``.before-prune`` beside
        # the live DB; that file is collected by ``extra_durable_sources``
        # but was refused by ``_validate_extra`` (only ``.before-transfer``
        # was recognised), so any backup after a prune failed outright.
        _project(tmp_path, backend="sqlite")
        metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path).write(
            {"format": 3, "GAME.0x1000": {"size": 4}}, "test"
        )
        from rebrew.metadata.sqlite import snapshot_metadata_database

        # Real prune snapshots sit beside the live DB at the root
        # (``orphans.snapshot_prune_targets``), not under ``.rebrew/``.
        snap = tmp_path / (DATABASE_FILENAME + ".before-prune")
        snapshot_metadata_database(tmp_path, snap)
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert f"{DATABASE_FILENAME}.before-prune" in verify_backup_manifest(backup.parent)
        restored = tmp_path / "restored"
        restore_metadata_database(backup, restored)
        assert (restored / (DATABASE_FILENAME + ".before-prune")).is_file()

    def test_prune_snapshot_rides_along(self, tmp_path: Path) -> None:
        # A non-SQLite prune snapshots the logical document under
        # ``.rebrew/prune-snapshots/``; that copy is the only record of the
        # deleted rows, so it must ride in every bundle and survive restore.
        _project(tmp_path, backend="toml")
        from rebrew.metadata.sqlite import preserve_prune_snapshot

        logical = tmp_path / "rebrew-functions.toml"
        logical.write_text("format = 3\n", encoding="utf-8")
        snap = preserve_prune_snapshot(
            tmp_path, logical, b'format = 3\n\n["GAME.0x1000"]\nsize = 4\n'
        )
        assert snap == (
            tmp_path / ".rebrew" / "prune-snapshots" / "rebrew-functions.toml.before-prune"
        )
        # A differing re-prune rotates the earlier bytes aside, not over.
        preserve_prune_snapshot(tmp_path, logical, b"format = 3\n\n# second prune\n")
        assert snap.with_name(snap.name + ".1").is_file()
        assert b"0x1000" in snap.with_name(snap.name + ".1").read_bytes()
        backup = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        manifest = verify_backup_manifest(backup)
        rel = ".rebrew/prune-snapshots/rebrew-functions.toml.before-prune"
        assert rel in manifest
        assert rel + ".1" in manifest
        restored = tmp_path / "restored"
        restore_metadata_toml(backup, restored)
        assert (restored / rel).is_file()
        assert b"second prune" in (restored / rel).read_bytes()

    def test_backup_carries_binsync_state_dir(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        cfg = '[targets.game]\nbinary = "game.exe"\nbinsync_state_dir = "sync/binsync"\n'
        (tmp_path / "rebrew-project.toml").write_text(cfg, encoding="utf-8")
        state = tmp_path / "sync" / "binsync" / "functions"
        state.mkdir(parents=True)
        (state / "0x1000.toml").write_text("name='foo'\n", encoding="utf-8")
        git_dir = tmp_path / "sync" / "binsync" / ".git"
        git_dir.mkdir(parents=True, exist_ok=True)
        (git_dir / "HEAD").write_text("ref: refs/heads/binsync/rebrew\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        manifest = verify_backup_manifest(bundle)
        assert "sync/binsync/functions/0x1000.toml" in manifest
        assert "sync/binsync/.git/HEAD" in manifest
        (state / "0x1000.toml").unlink()
        (git_dir / "HEAD").unlink()
        restore_metadata_toml(bundle, tmp_path)
        assert (state / "0x1000.toml").read_text(encoding="utf-8") == "name='foo'\n"
        assert (git_dir / "HEAD").read_text(encoding="utf-8") == "ref: refs/heads/binsync/rebrew\n"

    def test_corrupt_database_salvage_rides_along(self, tmp_path: Path) -> None:
        # SQLite-backend twin of the TOML-store salvage: ``preserve_corrupt``
        # on the database leaves ``<db>.corrupt`` under ``.rebrew/``.
        _project(tmp_path, backend="sqlite")
        metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path).write(
            {"format": 3, "GAME.0x1000": {"size": 4}}, "test"
        )
        salvage = tmp_path / ".rebrew" / (DATABASE_FILENAME + ".corrupt")
        salvage.parent.mkdir(exist_ok=True)
        salvage.write_bytes(b"not a database")
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert f".rebrew/{DATABASE_FILENAME}.corrupt" in verify_backup_manifest(backup.parent)
        restored = tmp_path / "restored"
        restore_metadata_database(backup, restored)
        assert (restored / ".rebrew" / (DATABASE_FILENAME + ".corrupt")).read_bytes() == (
            b"not a database"
        )

    def test_verify_backup_bundle_passes_and_writes_nothing(self, tmp_path: Path) -> None:
        # The scheduled drill: a good bundle verifies restorable without
        # touching the live tree; a tampered file fails loud.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        before = (tmp_path / "rebrew-functions.toml").read_bytes()
        report = verify_backup_bundle(bundle)
        assert report["backend"] == "toml"
        assert report["stores"] == 1
        assert "rebrew-functions.toml" in report["checked"]
        assert (tmp_path / "rebrew-functions.toml").read_bytes() == before
        payload = bundle / "rebrew-functions.toml"
        payload.chmod(0o644)
        payload.write_text("format=9\n", encoding="utf-8")
        with pytest.raises(MetadataStorageError, match="verification failed"):
            verify_backup_bundle(bundle)

    def test_restored_ga_log_stays_appendable(self, tmp_path: Path) -> None:
        # The GA writer appends in place to ga_runs.jsonl, so a 0444
        # restore would make the next recorded run fail with
        # PermissionError: the restored tree could read its wins but
        # could not record new ones. The standalone GA-log
        # backup/restore writes 0644; the bundle restore must too.
        from rebrew.matcher.solutions import record_ga_run

        _project(tmp_path, backend="toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        record_ga_run(
            tmp_path, target="GAME", va="0x1000", symbol="FUN_1", matched=True, cflags="/O2", size=4
        )
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        restored = tmp_path / "restored"
        restore_metadata_toml(bundle, restored)
        log = restored / ".rebrew" / "ga_runs.jsonl"
        assert log.stat().st_mode & 0o777 == 0o644
        record_ga_run(
            restored, target="GAME", va="0x2000", symbol="FUN_2", matched=True, cflags="/O2", size=4
        )
        assert "FUN_2" in log.read_text(encoding="utf-8")

    def test_backup_leaves_receipt_never_in_bundle(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A published bundle records an in-tree receipt so doctor can
        # tell "backed up" from "back-up-able"; the receipt itself is
        # derived state and must not ride in (or restore from) a bundle.
        _project(tmp_path, backend="toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        assert backup_receipt_age(tmp_path) is None
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        receipt = backup_receipt_age(tmp_path)
        assert receipt is not None
        assert receipt[1] == "toml"
        assert receipt[0] < 60
        assert "backup-receipt.json" not in " ".join(verify_backup_manifest(bundle))
        assert not (bundle / ".rebrew" / "backup-receipt.json").exists()
        assert backup_receipt_bundle(tmp_path) == bundle

    def test_backup_receipt_is_fresh_under_a_build_epoch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A receipt records when the backup ran; the build epoch never pins it,
        or doctor reads a backup taken just now as decades old."""
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "315532800")
        _project(tmp_path, backend="toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        receipt = backup_receipt_age(tmp_path)
        assert receipt is not None
        assert receipt[0] < 60

    def test_identical_backup_rerun_keeps_receipt_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A re-run publishing the identical bundle leaves the receipt
        byte-identical, stamp included: the scheduled backup and the
        retry-after-crash rerun converge instead of churning the tree."""
        _project(tmp_path, backend="toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        off_tree = _off_tree(tmp_path, "off-tree")
        backup_metadata_toml(tmp_path, off_tree)
        receipt = tmp_path / ".rebrew" / "backup-receipt.json"
        first = receipt.read_bytes()
        backup_metadata_toml(tmp_path, off_tree)
        assert receipt.read_bytes() == first

    def test_future_receipt_beyond_skew_tolerance_ages(self, tmp_path: Path) -> None:
        # A receipt stamped a day+ ahead (wall clock stepped back after
        # the backup, or the receipt restored onto a slow-clock host)
        # must not clamp to age 0 forever: doctor's stale check reads
        # age > BACKUP_RECEIPT_STALE_SECONDS, so a clamped future stamp
        # would pass as a fresh backup indefinitely.  Within the skew
        # tolerance the stamp still reads as just taken.
        import time

        from rebrew.metadata.sqlite import (
            BACKUP_RECEIPT_CLOCK_SKEW_TOLERANCE_S,
            BACKUP_RECEIPT_REL,
            BACKUP_RECEIPT_STALE_SECONDS,
        )

        receipt = tmp_path / BACKUP_RECEIPT_REL
        receipt.parent.mkdir(parents=True, exist_ok=True)
        # Integer ns: ``/ 2 * 1e9`` goes through float and loses units past 2^53.
        skew_ns = BACKUP_RECEIPT_CLOCK_SKEW_TOLERANCE_S * 1_000_000_000 // 2
        receipt.write_text(
            json.dumps(
                {
                    "backend": "toml",
                    "files": 1,
                    "recorded_at_ns": time.time_ns() + skew_ns,
                }
            )
        )
        near = backup_receipt_age(tmp_path)
        assert near is not None and near[1] == "toml" and near[0] < 60
        far_ns = (
            BACKUP_RECEIPT_STALE_SECONDS + BACKUP_RECEIPT_CLOCK_SKEW_TOLERANCE_S + 3600
        ) * 1_000_000_000
        receipt.write_text(
            json.dumps({"backend": "toml", "files": 1, "recorded_at_ns": time.time_ns() + far_ns})
        )
        aged = backup_receipt_age(tmp_path)
        assert aged is not None
        assert aged[0] > BACKUP_RECEIPT_STALE_SECONDS

    def test_verify_refuses_bundle_missing_configured_binary(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        # A backup taken while the configured (project-relative) target
        # binary was missing publishes stores + receipt but no binary;
        # the drill must refuse it naming the binary, not pass a bundle
        # whose restore leaves a tree that cannot verify. Restore still
        # installs the stores (binary may be backed up separately) and
        # warns naming the gap instead of succeeding silently.
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "game"\n'
            '[targets.game]\nbinary = "original/game.exe"\n'
            'reversed_dir = "src"\nmodule = "GAME"\n'
            '[metadata]\nbackend = "toml"\n',
            encoding="utf-8",
        )
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert "original/game.exe" not in verify_backup_manifest(bundle)
        with pytest.raises(MetadataStorageError, match=r"original/game\.exe"):
            verify_backup_bundle(bundle)
        restored = tmp_path / "restored"
        with caplog.at_level("WARNING"):
            restore_metadata_toml(bundle, restored)
        assert (restored / "rebrew-functions.toml").is_file()
        assert not (restored / "original" / "game.exe").exists()
        assert "not in backup bundle" in caplog.text

    def test_verify_backup_bundle_sqlite(self, tmp_path: Path) -> None:
        _project(tmp_path, backend="sqlite")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path).write(
            {"format": 3, "GAME.0x1000": {"size": 4}}, "test"
        )
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        report = verify_backup_bundle(backup)
        assert report["backend"] == "sqlite"
        assert report["documents"] >= 1

    def test_verify_backup_cli_json_and_corrupt_bundle(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The CLI drill against a real project: exit 0 + JSON on a good
        # bundle, a JSON error and nonzero exit on a tampered one -- a
        # scheduled job can alert on either.
        _project(tmp_path, backend="toml")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        dest = _off_tree(tmp_path, "off-tree")
        made = CliRunner().invoke(
            app, ["metadata", "backup", "--dir", str(dest)], catch_exceptions=False
        )
        assert made.exit_code == 0, made.output
        bundle = next(d for d in dest.iterdir() if d.is_dir())
        ok = CliRunner().invoke(
            app,
            ["metadata", "verify-backup", "--file", str(bundle), "--json"],
            catch_exceptions=False,
        )
        assert ok.exit_code == 0, ok.output
        assert json.loads(ok.stdout)["ok"] is True
        tampered = bundle / "rebrew-functions.toml"
        tampered.chmod(0o644)
        tampered.write_text("format=9\n", encoding="utf-8")
        bad = CliRunner().invoke(
            app,
            ["metadata", "verify-backup", "--file", str(bundle), "--json"],
            catch_exceptions=False,
        )
        assert bad.exit_code != 0
        assert json.loads(bad.stderr.strip().splitlines()[-1])["error"]["kind"]

    def test_verify_backup_cli_works_outside_project(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Restore drill on a fresh host (live tree lost): verify-backup
        # needs only the bundle, so it must not demand a project config.
        _project(tmp_path, backend="toml")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        dest = _off_tree(tmp_path, "off-tree")
        backup_metadata_toml(tmp_path, dest)
        bundle = next(d for d in dest.iterdir() if d.is_dir())
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        monkeypatch.chdir(elsewhere)
        ok = CliRunner().invoke(
            app,
            ["metadata", "verify-backup", "--file", str(bundle), "--json"],
            catch_exceptions=False,
        )
        assert ok.exit_code == 0, ok.output
        assert json.loads(ok.stdout)["ok"] is True


class TestRestoreSidecarDurability:
    """Restore-displaced database copies and drill receipts stay durable."""

    def test_before_restore_database_snapshot_rides_along(self, tmp_path: Path) -> None:
        _project(tmp_path, backend="sqlite")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        store = metadata_store(tmp_path / "rebrew-functions.toml", backend="sqlite", root=tmp_path)
        store.write({"format": 3, "GAME.0x1000": {"size": 4}}, "test")
        first = backup_metadata_database(tmp_path, _off_tree(tmp_path, "first"))
        store.write({"format": 3, "GAME.0x1000": {"size": 8}}, "test")
        restore_metadata_database(first, tmp_path)
        # Restore displaces the live DB beside itself at the project root.
        displaced = tmp_path / (DATABASE_FILENAME + ".before-restore")
        assert displaced.is_file()
        backup = backup_metadata_database(tmp_path, _off_tree(tmp_path, "off-tree"))
        rel = f"{DATABASE_FILENAME}.before-restore"
        assert rel in verify_backup_manifest(backup.parent)
        assert rel in verify_backup_bundle(backup)["checked"]
        restored = tmp_path / "restored"
        restore_metadata_database(backup, restored)
        assert (restored / (DATABASE_FILENAME + ".before-restore")).is_file()

    def test_toml_restore_clears_stale_verify_json_sidecar(self, tmp_path: Path) -> None:
        _project(tmp_path, backend="toml")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        cache = tmp_path / ".rebrew" / "verify_cache.toml"
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_text('[entries]\n"x" = 1\n', encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        sidecar = cache.with_suffix(".json")
        sidecar.write_text('{"stale": true}\n', encoding="utf-8")
        cache.write_text('[entries]\n"y" = 2\n', encoding="utf-8")
        restore_metadata_toml(bundle, tmp_path)
        assert cache.read_text(encoding="utf-8") == '[entries]\n"x" = 1\n'
        assert not sidecar.exists()

    def test_coverage_exports_record_rides_backup_and_restore(self, tmp_path: Path) -> None:
        # The off-tree export record is the only naming of exported
        # history no bundle carries; a restored tree must keep it so
        # doctor still warns about those directories.
        _project(tmp_path, backend="toml")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        export_dir = tmp_path / "elsewhere" / "coverage"
        export_dir.mkdir(parents=True)
        record = tmp_path / ".rebrew" / "coverage-exports.json"
        record.parent.mkdir(parents=True, exist_ok=True)
        record.write_text(json.dumps({"dirs": [str(export_dir)]}), encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert ".rebrew/coverage-exports.json" in verify_backup_manifest(bundle)
        restored = tmp_path / "restored"
        restore_metadata_toml(bundle, restored)
        assert off_tree_coverage_exports(restored) == (str(export_dir),)

    def test_malformed_coverage_exports_record_does_not_refuse_backup(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        # Doctor reads a malformed record as "no off-tree exports";
        # refusing the whole backup over it would leave the stores
        # unprotected for a file nothing authoritative reads.
        _project(tmp_path, backend="toml")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        record = tmp_path / ".rebrew" / "coverage-exports.json"
        record.parent.mkdir(parents=True, exist_ok=True)
        record.write_text("{broken", encoding="utf-8")
        with caplog.at_level("WARNING"):
            bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert "coverage-export" in caplog.text
        assert ".rebrew/coverage-exports.json" in verify_backup_manifest(bundle)

    def test_verify_backup_leaves_no_receipt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A read-only drill copies nothing off-tree, so it must not mint
        # a fresh receipt: doctor would read it as fresh-backup evidence
        # for a store that may have changed since the bundle.
        _project(tmp_path, backend="toml")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        (tmp_path / ".rebrew" / "backup-receipt.json").unlink()
        assert backup_receipt_age(tmp_path) is None
        monkeypatch.chdir(tmp_path)
        verify_backup_bundle(bundle)
        assert backup_receipt_age(tmp_path) is None
        assert backup_receipt_age(bundle) is None

    def test_restore_invalidates_backup_receipt(self, tmp_path: Path) -> None:
        # An in-place restore replaces the live bytes a fresh receipt
        # proved published with the bundle's older bytes; no backup of
        # the restored content exists, so the receipt must not survive
        # to read as fresh-backup evidence in doctor. The displaced
        # receipt bytes ride beside it for hand recovery.
        _project(tmp_path, backend="toml")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        assert backup_receipt_age(tmp_path) is not None
        restore_metadata_toml(bundle, tmp_path)
        assert backup_receipt_age(tmp_path) is None
        preserved = tmp_path / ".rebrew" / "backup-receipt.json.before-restore"
        assert preserved.is_file()

    def test_corrupt_receipt_bundle_read_warns_not_silent(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        # backup_receipt_bundle mirrors backup_receipt_age: a present but
        # corrupt receipt must warn (doctor then reports age only), not
        # silently read as "no bundle recorded".
        from rebrew.metadata.sqlite import BACKUP_RECEIPT_REL

        receipt = tmp_path / BACKUP_RECEIPT_REL
        receipt.parent.mkdir(parents=True, exist_ok=True)
        receipt.write_text("{not json", encoding="utf-8")
        with caplog.at_level("WARNING"):
            assert backup_receipt_bundle(tmp_path) is None
        assert "unreadable" in caplog.text
        assert "backup-receipt.json" in caplog.text

    def test_verify_backup_refuses_unmanifested_durable_file(self, tmp_path: Path) -> None:
        # A durable extra present in the bundle but absent from its
        # manifest was never hashed at publish; the drill must fail
        # naming it rather than pass on the names it happened to check.
        _project(tmp_path, backend="toml")
        (tmp_path / "game.exe").write_bytes(b"MZ\x00\x01\x02")
        (tmp_path / "rebrew-functions.toml").write_text("format=3\n", encoding="utf-8")
        bundle = backup_metadata_toml(tmp_path, _off_tree(tmp_path, "off-tree"))
        extra = bundle / ".rebrew" / "ga_runs.jsonl"
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_text('{"ts": "2026-01-01T00:00:00+00:00"}\n', encoding="utf-8")
        with pytest.raises(MetadataStorageError, match="absent from backup manifest"):
            verify_backup_bundle(bundle)

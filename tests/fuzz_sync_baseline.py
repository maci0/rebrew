"""Atheris (libFuzzer) target: BinSync acknowledgement-baseline reader.

``rebrew.binsync.state.load_sync_baseline`` reads the per-peer sync
baseline sidecar (``.rebrew/sync/<key>.toml``, format 1) on every
push/pull/health run.  The sidecar is damaged-sidecar hostile: a
hand-edit, a truncated write, or a peer-synced checkout must surface as
the documented ``ValueError`` (callers in ``acknowledge_sync`` /
``seed_peer_baseline`` / ``sync_health`` treat it as fatal-or-discarded,
never a traceback mid-sync), a foreign ``binary_hash`` must discard
records wholesale, and the legacy member-only struct migration must
never manufacture a negative or bool extent that later size comparisons
trust.  Deeply nested TOML must reject, not blow the stack.

Same harness body and invariants as
``tests/test_property_sync_baseline.py`` (Hypothesis drives it in CI;
this file is the coverage-guided libFuzzer entry point for local /
OSSFuzz runs).  The first byte selects the expected ``binary_hash``
argument: even values match the seed hash (records load), odd values
are foreign (records discard to ``{}``).

    uv run --frozen --group fuzz --group dev python tests/fuzz_sync_baseline.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_sync_baseline.py tests/fixtures/sync_baseline -runs=1000

Seed corpus: ``tests/fixtures/sync_baseline/*.toml`` (committed real
sidecar shapes -- current, member-only legacy, damaged -- never
production traffic).
"""

from __future__ import annotations

import tempfile
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
lazy from collections.abc import Mapping

from fuzz_harness import run_main

from rebrew.binsync.state import _dump_baseline_toml, load_sync_baseline, sync_baseline_path
lazy from rebrew.config.project import ProjectConfig

_MAX_BYTES = 65536
#: The hash the committed seeds carry; even selector bytes argue for it.
_SEED_HASH = "0123456789abcdef0123456789abcdef"


def _cfg(root: Path) -> ProjectConfig:
    return cast(
        "ProjectConfig",
        SimpleNamespace(
            root=root,
            module="SERVER",
            target_name="server",
            reversed_dir=root / "src",
            target_binary=root / "server.dll",
        ),
    )


def _assert_struct_definitions(records: Mapping[str, Any]) -> None:
    """Every accepted struct extent stays a non-negative, non-bool int."""
    for key, fields in records.items():
        assert isinstance(key, str)
        assert isinstance(fields, dict)
        if not key.startswith("struct."):
            continue
        definition = fields.get("definition")
        if not isinstance(definition, dict):
            continue
        size = definition.get("size")
        assert isinstance(size, int) and not isinstance(size, bool), f"{key}: size {size!r}"
        assert size >= 0, f"{key}: negative migrated extent {size}"
        members = definition.get("members")
        if isinstance(members, dict):
            for member in members.values():
                if isinstance(member, dict) and "offset" in member and "size" in member:
                    assert isinstance(member["offset"], int) and not isinstance(
                        member["offset"], bool
                    )
                    assert isinstance(member["size"], int) and not isinstance(member["size"], bool)
                    assert member["offset"] >= 0 and member["size"] >= 0


def run_one_input(data: bytes) -> None:
    """Documented ``ValueError`` only; accepted baselines are self-consistent.

    Pair assertions across the persistence boundary: the same bytes
    loaded twice agree, a foreign hash discards to ``{}``, and an
    accepted baseline re-serialised through ``_dump_baseline_toml``
    loads back identically (write/read symmetry).
    """
    if not data or len(data) > _MAX_BYTES:
        return
    foreign = bool(data[0] & 1)
    payload = data[1:] if len(data) > 1 else data
    expected_hash = "foreign-hash-value" if foreign else _SEED_HASH
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        state = root / "state"
        state.mkdir()
        cfg = _cfg(root)
        path = sync_baseline_path(cfg, state)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        try:
            records = load_sync_baseline(cfg, state, binary_hash=expected_hash)
        except ValueError:
            # Includes TOMLDecodeError and UnicodeDecodeError (ValueError kin).
            return
        except RecursionError:
            raise AssertionError("deeply nested baseline escaped as RecursionError") from None
        assert isinstance(records, dict)
        # Pair: re-loading the same bytes is deterministic.
        assert load_sync_baseline(cfg, state, binary_hash=expected_hash) == records
        if foreign:
            # A foreign binary discards every record, whatever the shape.
            assert records == {}
            return
        _assert_struct_definitions(records)
        # Pair across write/read: an accepted baseline re-serialises and
        # reloads to the same records (migration is idempotent: a
        # migrated {size, members} definition must not re-migrate).
        try:
            doc = tomllib.loads(payload.decode("utf-8-sig"))
        except ValueError, RecursionError:
            return
        if doc.get("format") != 1 or not isinstance(doc.get("records"), dict):
            return
        path.write_text(
            _dump_baseline_toml({"format": 1, "binary_hash": _SEED_HASH, "records": records}),
            encoding="utf-8",
        )
        assert load_sync_baseline(cfg, state, binary_hash=_SEED_HASH) == records


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)

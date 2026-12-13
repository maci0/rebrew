"""Atheris (libFuzzer) target: BinSync remote-state assembly.

``rebrew.binsync.state`` assembles a peer's BinSync checkout (a remote
git directory a collaborator pushes) into the dicts ``import``/``diff``
consume: ``load_binsync_state``, ``load_binsync_comments``,
``load_binsync_structs``, ``load_binsync_enums``,
``load_binsync_typedefs`` and the declib-free ``load_manifest``.  The
serial layer below it (``rebrew.binsync.serial``) already has a harness
(``tests/fuzz_binsync_serial.py``); this assembly layer did not, so a
crash in a negative-size clamp, a stack-var fold, a struct field skip,
or a manifest field type check reached production import runs unguarded.

Same harness body and invariants as
``tests/test_property_binsync_state.py`` (Hypothesis drives it in CI;
this file is the coverage-guided libFuzzer entry point for local /
OSSFuzz runs).  The first byte selects which planted file the mutated
bytes replace, so mutations reach every artifact kind a checkout
carries.  Pair assertions across the trust boundary: the same mutated
checkout loaded a second time yields the same maps, and accepted
function/global/struct sizes are never negative extents.

    uv run --frozen --extra binsync --group fuzz --group dev python tests/fuzz_binsync_state.py <corpus_dir> [flags]
    uv run --frozen --extra binsync --group fuzz --group dev python tests/fuzz_binsync_state.py tests/fixtures/binsync_state -runs=1000

Seed corpus: tests/fixtures/binsync_state/ (one committed shape per
artifact kind, per the rule that seeds come from real committed shapes,
never production traffic).
"""

from __future__ import annotations

import random
import tempfile
from pathlib import Path

from fuzz_harness import run_main

from rebrew.binsync.state import (
    load_binsync_comments,
    load_binsync_enums,
    load_binsync_state,
    load_binsync_structs,
    load_binsync_typedefs,
    load_manifest,
)

_MAX_INPUT = 65536

#: Planted files a mutation may replace, in first-byte selector order.
_SLOTS = (
    "functions/00001000.toml",
    "structs/S.toml",
    "comments.toml",
    "global_vars.toml",
    "enums.toml",
    "typedefs.toml",
    "manifest.toml",
)

_MANIFEST_KEYS = frozenset(
    {
        "exported_at",
        "content_hash",
        "commit",
        "target",
        "binary_hash",
        "input_hash",
        "metadata_schema",
    }
)


def _plant(root: Path, data: bytes) -> None:
    """Write *data* into *root* with one slot replaced by the payload."""
    (root / "functions").mkdir(parents=True, exist_ok=True)
    (root / "structs").mkdir(parents=True, exist_ok=True)
    (root / "functions" / "00001000.toml").write_bytes(
        b'addr = 0x1000\nsize = 0x10\nname = "_f"\ntype = "int f()"\n'
    )
    (root / "structs" / "S.toml").write_bytes(
        b'name = "S"\nsize = 0x8\n\n[members.0x0]\nname = "a"\noffset = 0x0\ntype = "int"\nsize = 0x4\n'
    )
    (root / "comments.toml").write_bytes(
        b'[[comments]]\naddr = 0x1000\nfunc_addr = 0x1000\ncomment = "hi"\ndecompiled = false\n'
    )
    (root / "global_vars.toml").write_bytes(
        b'[[globals]]\naddr = 0x2000\nname = "g"\ntype = "int"\nsize = 0x4\n'
    )
    (root / "enums.toml").write_bytes(b'name = "E"\n\n[members]\nA = 0x1\n')
    (root / "typedefs.toml").write_bytes(b'name = "T"\ntype = "int"\n')
    (root / "manifest.toml").write_bytes(b'exported_at = "2026-01-01T00:00:00+00:00"\n')
    if not data:
        return
    payload = data[1:]
    (root / _SLOTS[data[0] % len(_SLOTS)]).write_bytes(payload)


def _has_declib() -> bool:
    try:
        import declib  # ruff: ignore[unused-import] -- import is the optional-dependency probe itself
    except ImportError:
        return False
    return True


def run_one_input(data: bytes) -> None:
    """Malformed checkouts fail ``ValueError`` only; accepted maps keep
    nonnegative sizes and re-load identically.

    Without the ``binsync`` extra every serial-backed loader raises its
    documented ``ValueError`` (declib required) on a present artifact
    and the declib-free manifest check still runs, so the harness is
    green with and without the extra.
    """
    if len(data) > _MAX_INPUT:
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "state"
        root.mkdir()
        _plant(root, data)
        try:
            manifest = load_manifest(root)
        except ValueError:
            manifest = None
        if manifest is not None:
            assert set(manifest) <= _MANIFEST_KEYS, f"manifest keys leak: {manifest!r}"
            assert all(isinstance(v, str) and v and v == v.strip() for v in manifest.values())
            assert load_manifest(root) == manifest
        if not _has_declib():
            return
        try:
            funcs, globals_map = load_binsync_state(root)
            comments = load_binsync_comments(root)
            structs = load_binsync_structs(root)
            enums = load_binsync_enums(root)
            typedefs = load_binsync_typedefs(root)
        except ValueError:
            return
        assert load_binsync_state(root) == (funcs, globals_map)
        assert load_binsync_comments(root) == comments
        assert load_binsync_structs(root) == structs
        assert load_binsync_enums(root) == enums
        assert load_binsync_typedefs(root) == typedefs
        for addr, entry in funcs.items():
            assert isinstance(addr, int)
            if "size" in entry:
                assert int(entry["size"]) > 0, f"function {addr:#x} size not positive"
            for var in entry.get("stack_vars", {}).values():
                assert var["size"] >= 0, f"stack var size negative at {addr:#x}"
        for addr, record in globals_map.items():
            assert isinstance(addr, int)
            if "size" in record:
                assert int(record["size"]) >= 0, f"global {addr:#x} size negative"
        for struct in structs.values():
            assert isinstance(struct["size"], int) and struct["size"] >= 0
            fields = struct["fields"]
            assert isinstance(fields, dict)
            for field in fields.values():
                assert isinstance(field, dict)
                assert int(field["size"]) >= 0
        # Pair: folding the loaded comments explicitly agrees with the
        # implicit fold load_binsync_state already applied.
        assert load_binsync_state(root, comments=comments) == (funcs, globals_map)


def TestOneInput(data: bytes) -> None:
    """Atheris entry point: same body as the Hypothesis twin."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)


def _self_check() -> None:
    """Smoke the seed shapes when run as a plain script."""
    rng = random.Random(0)
    for payload in (b"", b"\x00garbage", bytes(rng.randrange(256) for _ in range(512))):
        run_one_input(payload)
    print("binsync_state seeds clean")

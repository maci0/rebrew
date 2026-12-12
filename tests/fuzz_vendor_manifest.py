"""Atheris (libFuzzer) target: vendored-tree manifest loader.

``rebrew.library.vendor.load_manifest`` parses ``vendor.toml`` files the
user points ``rebrew library vendor`` at, resolves every path through
``_inside`` so a manifest cannot escape the project root, and feeds the
resolved pristine/output/patch paths to deletion, symlink and patch
machinery.  Arbitrary bytes are only a crash when the loader raises
outside ``VendorError``/``ValueError`` (``VendorError`` is a ``ValueError``
subclass; ``tomllib.TOMLDecodeError`` too), when an accepted manifest
carries a path outside the root, a non-relative or duplicate file/patch
entry, a non-NFC inventory name, or when the same bytes parse
differently on a second load.

Same harness body and invariants as tests/test_property_vendor_manifest.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertion across the trust
boundary: the same bytes written to disk and parsed a second time yield
the same manifest, and the same bytes re-encoded (BOM-prefixed) yield
the same acceptance.

    uv run --frozen --group fuzz --group dev python tests/fuzz_vendor_manifest.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_vendor_manifest.py tests/fixtures/vendor_manifest -runs=1000

Seed corpus: tests/fixtures/vendor_manifest/*.toml (real committed
shapes, never production traffic).
"""

from __future__ import annotations

import tempfile
import unicodedata
from pathlib import Path

from fuzz_harness import run_main

from rebrew.library.vendor import Manifest, VendorError, load_manifest

_MAX_INPUT = 65536


def _load(root: Path, data: bytes) -> Manifest | None:
    """Load *data* as root's vendor.toml; ``None`` on documented failure."""
    path = root / "vendor.toml"
    path.write_bytes(data)
    try:
        return load_manifest(root, path)
    except VendorError, ValueError:
        return None


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point.

    Only ``VendorError``/``ValueError`` may escape the loader (its
    documented failure mode); any other exception propagates as the
    crash.  An accepted manifest stays inside the root, names a
    nonempty duplicate-free NFC file inventory, and re-parses --
    byte-identical and BOM-prefixed alike -- to itself.
    """
    if len(data) > _MAX_INPUT:
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        manifest = _load(root, data)
        if manifest is None:
            return
        resolved_root = root.resolve()
        for field in (manifest.path, manifest.checksums):
            assert field.resolve().is_relative_to(resolved_root), f"{field} escapes root {root}"
        # pristine/output/patches are root-relative joins by construction;
        # assert the resolved form too (a symlink planted by an earlier
        # iteration would resolve outside and must not be accepted).
        for field in (manifest.pristine, manifest.output, *manifest.patches):
            assert field.resolve().is_relative_to(resolved_root), f"{field} escapes root {root}"
        assert manifest.files, "accepted manifest with empty file inventory"
        assert len(manifest.files) == len(set(manifest.files)), "duplicate file entries"
        assert len(manifest.patches) == len(set(manifest.patches)), "duplicate patch entries"
        for name in manifest.files:
            assert name == unicodedata.normalize("NFC", name), f"non-NFC file entry {name!r}"
            assert not Path(name).is_absolute() and ".." not in Path(name).parts, name
        # Pair: same bytes re-parsed, and BOM-prefixed bytes, agree.
        assert _load(root, data) == manifest
        assert _load(root, b"\xef\xbb\xbf" + data) == manifest


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)

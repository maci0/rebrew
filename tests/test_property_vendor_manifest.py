"""Property drive-through for the vendor-manifest Atheris harness.

Same harness body as ``tests/fuzz_vendor_manifest.py`` (Hypothesis in
CI, libFuzzer locally).  Generated shapes mirror
``tests/test_vendor.py``: the committed ``vendor_manifest`` seeds under
drawn mutations, realistic manifests with drawn path strings
(escaping, absolute, duplicate, non-NFC spellings), plus arbitrary
small bytes, so the shared ``run_one_input`` assertions (documented
failure only, root containment, NFC inventory, re-parse pair) execute
over generated inputs.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from fuzz_seeds import run_seed_corpus
from hypothesis import example, given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_vendor_manifest import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_vendor_manifest")


_FIXTURES = Path(__file__).parent / "fixtures" / "vendor_manifest"
_SEEDS = tuple(sorted(_FIXTURES.iterdir()))
_SHA256 = hashlib.sha256(b"vendor-seed").hexdigest()

#: Path spellings a hostile manifest draws from: real inventory names,
#: root escapes, absolute paths, duplicates and non-NFC forms.
_PATH_TEXT = st.one_of(
    st.sampled_from(
        [
            "lib.c",
            "include/lib.h",
            "patches/fix.patch",
            "lib-1.0",
            "café.c",
            "café.c",
            "../escape",
            "a/../../escape",
            "/abs/path",
            "",
            ".",
            "a//b",
            "a/./b",
            "x" * 64,
        ]
    ),
    st.text(max_size=24).filter(lambda s: "\x00" not in s),
)


def _manifest(
    files: list[str],
    patches: list[str],
    *,
    pristine: str = "lib-1.0",
    output: str = "lib-1.0",
) -> bytes:
    def _list(values: list[str]) -> str:
        return "[" + ", ".join(_toml_str(v) for v in values) + "]"

    lines = [
        'name = "lib"',
        'version = "1.0"',
        'url = "https://example.invalid/lib.tgz"',
        f'sha256 = "{_SHA256}"',
        f"pristine = {_toml_str(pristine)}",
        'checksums = "lib.sha256"',
        f"output = {_toml_str(output)}",
        f"files = {_list(files)}",
        f"patches = {_list(patches)}",
    ]
    return ("\n".join(lines) + "\n").encode()


def _toml_str(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


_MANIFEST = st.builds(
    _manifest,
    files=st.lists(_PATH_TEXT, max_size=4),
    patches=st.lists(_PATH_TEXT, max_size=3),
    pristine=_PATH_TEXT,
    output=_PATH_TEXT,
)


@settings(max_examples=60, deadline=None)
@given(mutated_strategy(list(_SEEDS), 512)())
@example(_SEEDS[0].read_bytes())
def test_mutated_seeds_keep_the_documented_verdict_shape(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: the loader never raises outside its documented set."""
    _run_one_input(data)


@settings(max_examples=60, deadline=None)
@given(_MANIFEST)
@example(_manifest(["lib.c"], ["a//b", "a/./b"], pristine="lib.c", output="lib.c"))
def test_drawn_manifests_keep_root_containment(data: bytes) -> None:  # type: ignore[misc]
    """Realistic manifests: accepted ones stay inside root, NFC, pair-equal."""
    _run_one_input(data)


@settings(max_examples=40, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes_keep_the_documented_verdict_shape(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: only VendorError/ValueError may escape the loader."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("vendor_manifest", _run_one_input)

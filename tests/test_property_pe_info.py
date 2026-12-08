"""Property-based fuzz tests for ``rebrew.binary.pe_info.pe_info`` on corrupted images.

``rebrew binary pe`` dumps whatever binary the user points it at, so every byte
of the file is untrusted.  These tests mutate the committed PE and ELF
fixtures (header bytes, section table, truncation) and hold ``pe_info`` to its
documented outcomes: a JSON-serializable, run-to-run identical payload, or a
``ValueError`` for an unparseable file.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from fuzz_harness import mutated_strategy
from hypothesis import event, example, given, settings
from hypothesis import strategies as st

from rebrew.binary.pe_info import pe_info

FIXTURES = Path(__file__).parent / "fixtures"
_SEEDS = {
    "pe": (FIXTURES / "mini_pe.exe").read_bytes(),
    "elf": (FIXTURES / "mini.elf").read_bytes(),
}
#: Mutations land in the headers and section table, where the parsers branch.
_HEADER_SPAN = 0x400
_IDENTITY_KEYS = {"format", "arch", "bits", "image_base", "entry_point", "size"}


_mutated_image = mutated_strategy(list(_SEEDS.values()), _HEADER_SPAN, max_patches=8)


def _run(blob: bytes) -> dict[str, object] | None:
    """``pe_info`` over *blob* on disk; ``None`` when it reports ``ValueError``."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "target.bin"
        path.write_bytes(blob)
        try:
            return pe_info(path)
        except ValueError:
            return None


@settings(max_examples=150, deadline=None)
@given(_mutated_image())
# Pin both seeds: drawn mutations may reject every example in a run,
# letting a ``pe_info`` that refused every mutated image pass unseen.
@example(_SEEDS["pe"])
@example(_SEEDS["elf"])
def test_pe_info_mutated_fixture_payload_or_value_error(blob: bytes) -> None:  # type: ignore[misc]
    payload = _run(blob)
    event("parsed" if payload is not None else "rejected")
    if payload is None:
        return
    assert payload.keys() >= _IDENTITY_KEYS
    assert payload["size"] == len(blob)
    # Re-assert the parse succeeded before comparing: two `None` results
    # serialize to the same "null" and would satisfy the equality alone.
    repeat = _run(blob)
    assert repeat is not None, (
        "pe_info parsed on the first run and rejected the same bytes on the second"
    )
    if "binary" in payload:
        assert Path(str(payload["binary"])).name == Path(str(repeat["binary"])).name == "target.bin"
        payload.pop("binary")
        repeat.pop("binary")
    assert json.dumps(repeat, sort_keys=True) == json.dumps(payload, sort_keys=True)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=512))
# Pure random bytes essentially never parse (0/300 sampled), so without
# pinned accepted examples the payload asserts below never ran.  The seeds
# keep the accepted path exercised on every run.
@example(_SEEDS["pe"])
@example(_SEEDS["elf"])
def test_pe_info_random_bytes_payload_or_value_error(blob: bytes) -> None:  # type: ignore[misc]
    payload = _run(blob)
    event("parsed" if payload is not None else "rejected")
    if payload is None:
        return
    assert payload.keys() >= _IDENTITY_KEYS
    assert payload["size"] == len(blob)
    assert json.loads(json.dumps(payload, sort_keys=True)) == payload

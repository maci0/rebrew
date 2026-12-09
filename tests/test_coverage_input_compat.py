"""Coverage input envelopes retained from earlier releases still verify.

The backend verifies envelopes captured by older rebrew versions with a newer
one. Fixtures under ``tests/fixtures/coverage_input_compat/`` come from
released code (see its README). A deliberate contract change adds a CHANGELOG
migration note and updates the fixtures in the same commit; never edit a
committed envelope to turn this test green.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from rebrew.coverage.input_contract import (
    CoverageInputError,
    coverage_input_digest,
    rebrew_coverage_paths,
    verify_coverage_readset,
)

_ROOT = Path(__file__).parent / "fixtures" / "coverage_input_compat"
_CASES = sorted(path.parent for path in _ROOT.glob("v*/*/envelope.json"))


def test_fixtures_exist() -> None:
    # Both shapes must exist, or the with/without-shared claim silently drops.
    assert {(c.parent.name, c.name) for c in _CASES} == {
        ("v6.24.0", "with_shared"),
        ("v6.24.0", "without_shared"),
    }


@pytest.mark.parametrize("case", _CASES, ids=lambda path: f"{path.parent.name}/{path.name}")
def test_retained_envelope_verifies_under_current_code(case: Path, tmp_path: Path) -> None:
    recorded = json.loads((case / "envelope.json").read_text(encoding="utf-8"))
    envelope = recorded["envelope"]
    project = tmp_path / "project"
    shutil.copytree(case / "project", project)
    assert coverage_input_digest(envelope) == recorded["digest"]
    required = rebrew_coverage_paths(project, envelope["target"])
    # Exactly the reader's current inputs, not a subset a verifier without
    # its membership check (set(entries) != required_paths in
    # verify_coverage_readset) would accept.
    assert {entry["path"] for entry in envelope["readset"]} == required
    verify_coverage_readset(project, envelope, required)
    # Negative control: a tampered present-file digest is refused.
    present = b"verify_cache"  # any present entry; flip its digest
    tampered = json.loads(json.dumps(envelope))
    for entry in tampered["readset"]:
        if entry["present"]:
            present = entry["path"].encode()
            entry["digest"] = "0" * 64
            break
    assert present != b"verify_cache", "fixture envelope has no present readset entry"
    with pytest.raises(CoverageInputError):
        verify_coverage_readset(project, tampered, required)

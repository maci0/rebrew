"""`explain_mismatch` scope guards: x86-only, and the prove-extra boundary."""

import pytest

from rebrew.compare.reaching_defs import explain_mismatch


def test_empty_sites_have_no_differing_instruction() -> None:
    import capstone

    report = explain_mismatch(
        b"\x90\xc3", b"\x90\xc3", 0x1000, capstone.CS_ARCH_X86, capstone.CS_MODE_32, {}
    )
    assert report == {"scope": "No differing instruction to trace."}


def test_non_x86_arch_is_refused_before_the_prove_boundary() -> None:
    import capstone

    report = explain_mismatch(
        b"\x00\x00",
        b"\x01\x00",
        0x1000,
        capstone.CS_ARCH_ARM,
        capstone.CS_MODE_ARM,
        {"target": 0},
    )
    assert report == {"scope": "Reaching definitions support x86-32 and x86-64."}


def test_unknown_x86_mode_is_refused_before_the_prove_boundary() -> None:
    import capstone

    report = explain_mismatch(b"\x90", b"\x91", 0x1000, capstone.CS_ARCH_X86, 9999, {"target": 0})
    assert report == {"scope": "Reaching definitions support x86-32 and x86-64."}


@pytest.mark.parametrize("mode_name", ["CS_MODE_32", "CS_MODE_64"])
def test_x86_without_prove_dependencies_names_the_missing_extra(
    monkeypatch: pytest.MonkeyPatch, mode_name: str
) -> None:
    import capstone

    def _no_angr() -> None:
        raise ImportError("No module named 'angr'")

    monkeypatch.setattr("rebrew.compare.reaching_defs.import_angr", _no_angr)
    report = explain_mismatch(
        b"\x90",
        b"\x91",
        0x1000,
        capstone.CS_ARCH_X86,
        getattr(capstone, mode_name),
        {"target": 0},
    )
    assert report == {
        "scope": "Reaching definitions require the optional rebrew[prove] dependencies."
    }

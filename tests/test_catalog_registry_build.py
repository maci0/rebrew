"""Tests for catalog/registry.build_function_registry."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from rebrew.catalog.registry import build_function_registry
lazy from rebrew.config import ProjectConfig


def _cfg(**overrides: Any) -> ProjectConfig:
    defaults: dict[str, Any] = {"dll_exports": {}, "r2_bogus_vas": set(), "iat_thunks": set()}
    defaults.update(overrides)
    return cast("ProjectConfig", SimpleNamespace(**defaults))


class TestBuildFunctionRegistry:
    def test_case_labels_are_not_functions(self) -> None:
        funcs = [
            {"va": 0, "size": 16, "name": "entry"},
            {"va": 8, "size": 4, "name": "case.1"},
        ]
        registry = build_function_registry(funcs, _cfg())
        assert set(registry) == {0}
        assert registry[0]["detected_by"] == ["list"]

    def test_size_comes_from_the_inventory(self) -> None:
        registry = build_function_registry([{"va": 0x1000, "size": 100, "name": "fn_a"}], _cfg())
        assert registry[0x1000]["size_by_tool"] == {"list": 100}
        assert registry[0x1000]["canonical_size"] == 100
        assert registry[0x1000]["size_reason"] == "list"

    def test_nonintegral_va_or_size_rejected(self) -> None:
        import pytest

        for row in (
            {"va": 4096.9, "size": 100, "name": "fn"},
            {"va": 0x1000, "size": 12.9, "name": "fn"},
            {"va": True, "size": 100, "name": "fn"},
            {"va": -1, "size": 100, "name": "fn"},
        ):
            with pytest.raises(ValueError, match="va/size"):
                build_function_registry([row], _cfg())

    def test_exports_marked(self) -> None:
        funcs = [{"va": 0x1000, "size": 100, "name": "fn_a"}]
        cfg = _cfg(dll_exports={0x2000: "ExportFn"})
        registry = build_function_registry(funcs, cfg)
        assert registry[0x2000]["is_export"] is True
        assert registry[0x2000]["detected_by"] == ["exports"]
        assert (registry[0x2000]["canonical_size"], registry[0x2000]["size_reason"]) == (0, "none")

    def test_none_r2_bogus_vas_reads_as_empty(self) -> None:
        # A mock cfg may carry None for the list fields; the single-VA
        # lookup already reads None as empty, so the full walk must too.
        registry = build_function_registry(
            [{"va": 0x1000, "size": 100, "name": "fn_a"}],
            _cfg(r2_bogus_vas=None),
        )
        assert registry[0x1000]["canonical_size"] == 100

    def test_r2_bogus_vas_skipped(self) -> None:
        funcs = [
            {"va": 0x1000, "size": 100, "name": "fn_a"},
            {"va": 0x2000, "size": 64, "name": "bogus_fn"},
        ]
        cfg = _cfg(r2_bogus_vas={0x2000})
        registry = build_function_registry(funcs, cfg)
        assert "list" in registry[0x2000]["detected_by"]
        assert "list" not in registry[0x2000]["size_by_tool"]
        assert registry[0x2000]["canonical_size"] == 0


class TestIatSlotFilter:
    """build_function_registry must drop VAs inside the PE import address
    table — MSVC places the IAT at the start of .text, so linear-sweep
    discovery emits a fake function per slot."""

    def test_iat_slots_dropped_from_list(self, tmp_path: Path) -> None:
        # Copy the real mini-PE fixture so LIEF can parse it.  Its IAT slot
        # is at 0x40104C (imagebase 0x400000 + RVA 0x104C).
        import shutil

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        bin_path = tmp_path / "x.exe"
        shutil.copy(fixture, bin_path)
        funcs = [
            {"va": 0x40104C, "size": 12, "name": "sym.imp.DLL.func"},
            {"va": 0x402000, "size": 64, "name": "real_fn"},
        ]
        registry = build_function_registry(funcs, _cfg(), bin_path=bin_path)
        # Exact keys: membership + ``not in`` still passes if a third VA appears.
        assert set(registry) == {0x402000}

    def test_non_iat_entry_kept(self, tmp_path: Path) -> None:
        import shutil

        fixture = Path(__file__).parent / "fixtures" / "mini_pe.exe"
        bin_path = tmp_path / "x.exe"
        shutil.copy(fixture, bin_path)
        funcs = [{"va": 0x5000, "size": 64, "name": "main"}]
        registry = build_function_registry(funcs, _cfg(), bin_path=bin_path)
        assert set(registry) == {0x5000}

    def test_missing_binary_no_filter(self, tmp_path: Path) -> None:
        funcs = [{"va": 0x1000, "size": 12, "name": "anything"}]
        registry = build_function_registry(funcs, _cfg(), bin_path=None)
        assert set(registry) == {0x1000}

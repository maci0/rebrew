"""Optional whole-image angr analysis in Rebrew's linked address space."""

from functools import cached_property
from typing import TYPE_CHECKING, Any
lazy import importlib.util
lazy import logging
lazy import sys
lazy from pathlib import Path
lazy from types import ModuleType

if TYPE_CHECKING:
    import angr

from rebrew.errors import RebrewError


class AngrAnalysisError(RebrewError):
    """The optional engine could not load or analyze an image."""


def angr_available() -> bool:
    """Probe the optional dependency without importing its native engines."""
    if "angr" in sys.modules:
        return sys.modules["angr"] is not None
    try:
        return importlib.util.find_spec("angr") is not None
    except ImportError, ValueError:
        return False


def import_angr() -> ModuleType:
    """Import angr without the unused Unicorn accelerator's startup diagnostic."""
    logger = logging.getLogger("angr.state_plugins.unicorn_engine")

    def keep(record: logging.LogRecord) -> bool:
        return record.msg != 'failed loading "%s", unicorn support disabled (%s)'

    logger.addFilter(keep)
    try:
        return importlib.import_module("angr")
    finally:
        logger.removeFilter(keep)


class AngrImage:
    """One main executable and its lazily recovered CFG per analysis invocation."""

    def __init__(self, binary: Path) -> None:
        try:
            engine = import_angr()
        except ImportError as exc:
            raise AngrAnalysisError("angr analysis requires the rebrew[prove] extra") from exc

        try:
            self.project: angr.Project = engine.Project(str(binary), auto_load_libs=False)
        except Exception as exc:
            raise AngrAnalysisError(f"angr could not load {binary.name}: {exc}") from exc
        obj = self.project.loader.main_object
        self._delta = int(obj.mapped_base - obj.linked_base)

    @cached_property
    def cfg(self) -> Any:
        """Recover the main image's normalized control-flow graph and data references."""
        try:
            return self.project.analyses.CFGFast(normalize=True, data_references=True)
        except Exception as exc:
            raise AngrAnalysisError(f"angr CFG recovery failed: {exc}") from exc

    def mapped(self, va: int) -> int:
        """Translate a linked VA to angr's mapped VA."""
        return va + self._delta

    def linked(self, addr: int) -> int:
        """Translate angr's mapped VA to the linked VA used in Rebrew reports."""
        return addr - self._delta

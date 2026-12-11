"""Optional whole-image angr analysis in Rebrew's linked address space."""

import threading
from typing import TYPE_CHECKING, Any
lazy import importlib.util
lazy import logging
lazy import sys
lazy from pathlib import Path
lazy from types import ModuleType

if TYPE_CHECKING:
    import angr

from rebrew.errors import RebrewError

#: Serializes :func:`import_angr`'s temporary logging filter.  Concurrent
#: first imports (parallel prove / decompile) would otherwise race
#: ``Logger.filters`` add/remove and can drop each other's filter mid-import
#: or raise while a record iterates the list.
_ANGR_IMPORT_LOCK = threading.Lock()

#: Sentinel for :func:`angr_available`'s one-shot ``sys.modules`` lookup.
#: A unique object so a failed import that left ``sys.modules["angr"] = None``
#: still reads as "present but unavailable", not as "never probed".
_ANGR_MISSING: object = object()


class AngrAnalysisError(RebrewError):
    """The optional engine could not load or analyze an image."""


def angr_available() -> bool:
    """Probe the optional dependency without importing its native engines."""
    # One dict lookup: ``"angr" in sys.modules`` then ``sys.modules["angr"]``
    # is a check-then-act race with a concurrent import/reload that pops the
    # key between the two (KeyError under free-threading / parallel prove).
    loaded = sys.modules.get("angr", _ANGR_MISSING)
    if loaded is not _ANGR_MISSING:
        return loaded is not None
    try:
        return importlib.util.find_spec("angr") is not None
    except ImportError, ValueError:
        return False


def import_angr() -> ModuleType:
    """Import angr without the unused Unicorn accelerator's startup diagnostic."""
    logger = logging.getLogger("angr.state_plugins.unicorn_engine")

    def keep(record: logging.LogRecord) -> bool:
        return record.msg != 'failed loading "%s", unicorn support disabled (%s)'

    with _ANGR_IMPORT_LOCK:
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
        # try_parse_int: bare int() truncates a non-integral delta and reads
        # True as 1, shifting every mapped/linked VA by the wrong amount.
        from rebrew.utils import try_parse_int

        parsed_delta = try_parse_int(obj.mapped_base - obj.linked_base)
        if parsed_delta is None:
            raise AngrAnalysisError(
                f"angr reported a non-integral load delta for {binary.name}: "
                f"mapped_base={obj.mapped_base!r} linked_base={obj.linked_base!r}"
            )
        self._delta = parsed_delta
        self._cfg: Any = None
        self._cfg_lock = threading.Lock()

    @property
    def cfg(self) -> Any:
        """Recover the main image's normalized control-flow graph and data references.

        Guarded lazy fill: a bare ``cached_property`` computes once per
        thread racing first access (each thread runs ``CFGFast`` and
        publishes its own graph), so concurrent readers on one image
        duplicate the whole CFG recovery and can observe two graphs.
        Hold the lock for the read too: an unlocked outer ``None`` check is
        a data race under free threading (same discipline as lint's
        ``_LazyPathSet``).
        """
        with self._cfg_lock:
            if self._cfg is None:
                try:
                    self._cfg = self.project.analyses.CFGFast(normalize=True, data_references=True)
                except Exception as exc:
                    raise AngrAnalysisError(f"angr CFG recovery failed: {exc}") from exc
            return self._cfg

    def mapped(self, va: int) -> int:
        """Translate a linked VA to angr's mapped VA."""
        return va + self._delta

    def linked(self, addr: int) -> int:
        """Translate angr's mapped VA to the linked VA used in Rebrew reports."""
        return addr - self._delta

"""rebrew: compiler-in-the-loop decompilation workbench.

Binary-matching game reversing: GA engine, annotation pipeline, verification,
and CLI tools for reconstructing C that compiles to matching machine code.

Library consumers import submodules directly, e.g.:

* ``rebrew.errors``: ``RebrewError``, base of every error below
* ``rebrew.compiler.compile``: ``CompareResult``, ``CompareStatus``, ``compile_and_compare``
* ``rebrew.config``: ``ProjectConfig``, ``load_config``, ``ConfigError``
* ``rebrew.source.discovery``: ``iter_sources``, ``iter_library_headers``
* ``rebrew.compiler.toolchain``: ``ToolchainError``, ``get_toolchain``, ``require_toolchains_repo``
* ``rebrew.compiler.recompile_client``: remote compile transport
* ``rebrew.decompme``: decomp.me scratch upload, same injectable-client shape
* ``rebrew.registry`` / ``rebrew.app.plugin``: entry-point extension hooks
* ``rebrew.workspace``: stdlib-light project/root, target and STATUS/VA helpers
* ``rebrew.matcher``: GA mutations and scoring
* ``rebrew.ghidra``: ``McpError``, ``McpErrorKind``, structural ReVa ops

Importing Rebrew defaults ``OPENBLAS_NUM_THREADS``, ``OMP_NUM_THREADS`` and
``MKL_NUM_THREADS`` to ``1`` when unset.
"""

import os
import threading
from typing import TYPE_CHECKING

# Type-check only; runtime access goes through ``__getattr__`` so importing
# the package does not load the compile stack.
if TYPE_CHECKING:
    from rebrew.compiler.compile import CompareResult as CompareResult
    from rebrew.compiler.compile import CompareStatus as CompareStatus
    from rebrew.compiler.compile import compile_and_compare as compile_and_compare
    from rebrew.compiler.toolchain import ToolchainError as ToolchainError
    from rebrew.compiler.toolchain import get_toolchain as get_toolchain
    from rebrew.config import ConfigError as ConfigError
    from rebrew.config import ProjectConfig as ProjectConfig
    from rebrew.config import load_config as load_config
    from rebrew.errors import RebrewError as RebrewError
    from rebrew.source.discovery import iter_library_headers as iter_library_headers
    from rebrew.source.discovery import iter_sources as iter_sources

# NumPy's OpenBLAS starts a full-width spinning pool on import: importing
# rebrew.app.main cost 1.7-2.1 CPU-s vs 0.20 single-threaded (wall 0.24 ->
# 0.20) per CLI run, contended with --jobs verify / GA, and did not help small
# relocation/similarity arrays. setdefault keeps user settings. MKL too: an
# MKL numpy wheel ignores the OpenBLAS/OMP caps, so the BLAS bands in
# similarity.py/cfg_ged.py would oversubscribe --jobs workers.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

__version__ = "6.144.0"

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "CompareResult": ("rebrew.compiler.compile", "CompareResult"),
    "CompareStatus": ("rebrew.compiler.compile", "CompareStatus"),
    "ConfigError": ("rebrew.config", "ConfigError"),
    "ProjectConfig": ("rebrew.config", "ProjectConfig"),
    "RebrewError": ("rebrew.errors", "RebrewError"),
    "ToolchainError": ("rebrew.compiler.toolchain", "ToolchainError"),
    "compile_and_compare": ("rebrew.compiler.compile", "compile_and_compare"),
    "get_toolchain": ("rebrew.compiler.toolchain", "get_toolchain"),
    "iter_library_headers": ("rebrew.source.discovery", "iter_library_headers"),
    "iter_sources": ("rebrew.source.discovery", "iter_sources"),
    "load_config": ("rebrew.config", "load_config"),
}

#: Serializes ``globals()`` cache stores from :func:`__getattr__`.  Match batch
#: workers and free-threaded importers resolve the same export at once; an
#: unlocked store races the module dict.  Reentrant: importing an export can
#: re-enter this package's ``__getattr__`` on the same thread.
_LAZY_EXPORT_LOCK = threading.RLock()


def __getattr__(name: str) -> object:
    if name in _LAZY_EXPORTS:
        mod_name, attr_name = _LAZY_EXPORTS[name]
        import importlib

        mod = importlib.import_module(mod_name)
        val: object = getattr(mod, attr_name)
        # Re-check under the lock: two missers both import, and the lock
        # release is the free-threading acquire barrier so a waiter returns
        # the winner's published object rather than racing a second store.
        with _LAZY_EXPORT_LOCK:
            cached = globals()
            if name in cached:
                return cached[name]
            cached[name] = val
            return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(globals().keys() | _LAZY_EXPORTS.keys())


# Lazy aliases visible to star imports. Ruff requires literal entries;
# tests/test_package_metadata.py checks them against _LAZY_EXPORTS.
__all__ = [
    "CompareResult",
    "CompareStatus",
    "ConfigError",
    "ProjectConfig",
    "RebrewError",
    "ToolchainError",
    "__version__",
    "compile_and_compare",
    "get_toolchain",
    "iter_library_headers",
    "iter_sources",
    "load_config",
]

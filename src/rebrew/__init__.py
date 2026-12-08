"""rebrew — compiler-in-the-loop decompilation workbench.

A toolkit for binary-matching game reversing, providing a genetic algorithm
engine, annotation pipeline, verification framework, and CLI tools for
reconstructing C that compiles to matching machine code.

Library consumers typically import submodules directly, for example:

* ``rebrew.errors`` — ``RebrewError``, the base of every error raised below
* ``rebrew.compiler.compile`` — ``CompareResult``, ``CompareStatus``, ``compile_and_compare``
* ``rebrew.config`` — ``ProjectConfig``, ``load_config``, ``ConfigError``
* ``rebrew.source.discovery`` — ``iter_sources``, ``iter_library_headers``
* ``rebrew.compiler.toolchain`` — ``ToolchainError``, ``get_toolchain``, ``require_toolchains_repo``
* ``rebrew.compiler.recompile_client`` — remote compile transport
* ``rebrew.decompme`` — decomp.me scratch upload, same injectable-client shape
* ``rebrew.registry`` / ``rebrew.app.plugin`` — entry-point extension hooks
* ``rebrew.workspace`` — stdlib-light project/root, target and STATUS/VA helpers
* ``rebrew.matcher`` — GA mutations and scoring
* ``rebrew.ghidra`` — ``McpError``, ``McpErrorKind``, structural ReVa ops

Importing Rebrew defaults ``OPENBLAS_NUM_THREADS``, ``OMP_NUM_THREADS`` and
``MKL_NUM_THREADS`` to ``1`` when unset.
"""

import os
from typing import TYPE_CHECKING

# Names below are bound at type-check time only.  Runtime access stays in
# ``__getattr__`` so importing the package does not load the compile stack.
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

# NumPy's OpenBLAS starts a full-width pool on import and spins during
# interpreter startup. Importing rebrew.app.main used 1.7-2.1 CPU-seconds
# versus 0.20 with one thread (wall 0.24 -> 0.20) on every CLI run. The pool
# contended with --jobs verify / GA and did not help small relocation and
# similarity arrays. setdefault preserves explicit user settings. MKL is
# capped too: a numpy wheel built on MKL ignores the OpenBLAS/OMP caps and
# would otherwise let the BLAS bands in similarity.py/cfg_ged.py oversubscribe
# --jobs workers with a second, hidden thread pool.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

__version__ = "6.117.0"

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


def __getattr__(name: str) -> object:
    if name in _LAZY_EXPORTS:
        mod_name, attr_name = _LAZY_EXPORTS[name]
        import importlib

        mod = importlib.import_module(mod_name)
        val: object = getattr(mod, attr_name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(list(globals().keys()) + list(_LAZY_EXPORTS.keys()))


# Keep the lazy package aliases visible to star imports. Ruff requires literal
# entries, and tests/test_package_metadata.py checks them against _LAZY_EXPORTS.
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

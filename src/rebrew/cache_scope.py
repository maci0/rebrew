"""Command-scope switch for caches kept under ``$XDG_CACHE_HOME/rebrew``.

Kept import-free so the CLI entry point can turn persistence on without
loading the modules that cache. Library callers outside a command scope write
nothing outside the project.
"""

from contextvars import ContextVar

#: Whether facts derived from binaries and sources may persist for this user.
PERSISTENT_CACHES = ContextVar("rebrew_persistent_caches", default=False)

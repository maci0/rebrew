"""Command-scope switch for caches kept under ``$XDG_CACHE_HOME/rebrew``.

Kept import-free so the CLI entry point can turn persistence on without
loading the modules that cache. Library callers outside a command scope write
nothing outside the project.
"""

from contextvars import ContextVar
lazy from collections.abc import Callable

#: Whether facts derived from binaries and sources may persist for this user.
PERSISTENT_CACHES = ContextVar("rebrew_persistent_caches", default=False)

#: Called once when the command ends, also after an error: writers of facts
#: that whole-command readers collected (:func:`rebrew.fact_cache.command_facts`).
AT_COMMAND_END: list[Callable[[], None]] = []

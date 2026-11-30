"""The fork server's preload: every rebrew module, its imports resolved, imported once.

:data:`rebrew.ops.supervise.PRELOAD` names this module for the fork server.
Rebrew's module-level imports are lazy, so importing a module alone would leave
its dependencies for each supervised child to import per call.  For the walk,
the lazy-import filter makes every import eager; it is reset afterwards, so a
child forked from the server keeps the normal lazy semantics.  Importing it
anywhere else imports every rebrew module and changes nothing more: a module a
walker imports must not act on the process it runs in.
"""

import importlib
import pkgutil
import sys

import rebrew


def _eager(*_import: object) -> bool:
    """The lazy-import filter of the walk: no import stays lazy."""
    return False


sys.set_lazy_imports_filter(_eager)
try:
    for _module in pkgutil.walk_packages(rebrew.__path__, "rebrew."):
        try:
            importlib.import_module(_module.name)
        except ModuleNotFoundError as exc:
            # An optional extra this install lacks (angr behind [prove], declib behind
            # [binsync]): its module is not preloaded, and an op that reaches it refuses
            # as it does in process.  A missing rebrew module is a broken install.
            if (exc.name or "").partition(".")[0] == "rebrew":
                raise
finally:
    sys.set_lazy_imports_filter(None)

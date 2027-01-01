"""errors.py — the common base of every error rebrew raises at library callers.

RebrewError is the common base for public Rebrew exceptions. Subclasses retain
their original exception bases and expose structured fields such as ``kind``,
``retryable``, and ``status_code`` for callers to inspect. For example:

    from rebrew.errors import RebrewError

    try:
        result = compile_and_compare(cfg, path, symbol, target_bytes, cflags)
    except RebrewError as exc:
        if exc.retryable:
            ...

This module is the single import point for those types: every public
subclass is re-exported here (``from rebrew.errors import DosboxError``), so a
consumer never has to know which submodule defines which error.  The
``kind`` aliases that type those subclasses' ``kind`` field
(``ToolchainErrorKind`` and friends) come from the same place, because
annotating an ``exc.kind`` branch needs the alias too.  The classes
load on first attribute access, keeping ``import rebrew.errors`` free of the
compile stack.  ``__all__`` names every one of them, so a star-import or a
docs generator sees the same set this module documents.

``retryable`` is the one field the base sets to a non-``None`` default, because
"may I try this again?" is the question every caller asks and the answer must
not depend on which subclass arrived.  It defaults to ``False`` (not retryable); the
subclasses that can tell transient from permanent (``ToolchainError``,
``RecompileError``, ``McpError``) set it per instance.  The domain fields
(``kind``, ``name``, ``status_code``, ``group``) default to ``None`` here and
are filled by the subclass that can: a consumer branching on ``exc.kind``
under one ``except RebrewError`` reads a field that is always present, and
reads ``None`` when this error carries no domain data (a
:class:`CompareResultError`, a rebuilt error of a type this build does not
know).  :meth:`RebrewError.to_dict` omits a field whose value is ``None``, so
the defaults do not add empty keys to a serialized error.
"""

from __future__ import annotations

import threading
from typing import TYPE_CHECKING, Any, override
lazy import math
lazy from collections.abc import Mapping
lazy from pathlib import PurePath

# Same names ``__getattr__`` loads at runtime.  Present here so a type
# checker sees ``from rebrew.errors import ConfigError`` as that class.
if TYPE_CHECKING:
    from rebrew.angr_analysis import AngrAnalysisError as AngrAnalysisError
    from rebrew.binary.analysis import CapstoneUnavailable as CapstoneUnavailable
    from rebrew.binary.discover import PaddingReadError as PaddingReadError
    from rebrew.binary.fingerprints import FingerprintError as FingerprintError
    from rebrew.binary.pdb_export import PdbExportError as PdbExportError
    from rebrew.binsync.export import StateCommitError as StateCommitError
    from rebrew.binsync.serial import DeclibUnavailable as DeclibUnavailable
    from rebrew.buildsys.residue import ResidueError as ResidueError
    from rebrew.c_syntax.struct_recover import NoDecompilationError as NoDecompilationError
    from rebrew.compare.coff_reloc import CatalogScanError as CatalogScanError
    from rebrew.compare.coff_reloc import UnresolvedSymbolError as UnresolvedSymbolError
    from rebrew.compiler.action import KeepLocal as KeepLocal
    from rebrew.compiler.compile import CompareResultError as CompareResultError
    from rebrew.compiler.delphi16 import Delphi16Error as Delphi16Error
    from rebrew.compiler.dosbox import DosboxError as DosboxError
    from rebrew.compiler.host import HostError as HostError
    from rebrew.compiler.recompile_client import RecompileError as RecompileError
    from rebrew.compiler.recompile_client import RecompileErrorKind as RecompileErrorKind
    from rebrew.compiler.toolchain import CompilerNotOffered as CompilerNotOffered
    from rebrew.compiler.toolchain import ToolchainError as ToolchainError
    from rebrew.compiler.toolchain import ToolchainErrorKind as ToolchainErrorKind
    from rebrew.compiler.unshare import UnshareError as UnshareError
    from rebrew.coverage.input_contract import CoverageInputError as CoverageInputError
    from rebrew.coverage.project import ProjectCoverageError as ProjectCoverageError
    from rebrew.coverage.toml import CoverageTomlError as CoverageTomlError
    from rebrew.decompiler import KunaNoBodyError as KunaNoBodyError
    from rebrew.decompiler import KunaProcessError as KunaProcessError
    from rebrew.decompiler import RadareProjectError as RadareProjectError
    from rebrew.decompme import DecompmeError as DecompmeError
    from rebrew.decompme import DecompmeErrorKind as DecompmeErrorKind
    from rebrew.doctor import LibIndexUnavailable as LibIndexUnavailable
    from rebrew.formats.binary_loader import ExportParseError as ExportParseError
    from rebrew.formats.binary_loader import UnsupportedBinaryFormat as UnsupportedBinaryFormat
    from rebrew.formats.dfm import DfmError as DfmError
    from rebrew.formats.lzexe import NotLzexeError as NotLzexeError
    from rebrew.formats.ne_loader import NeParseError as NeParseError
    from rebrew.formats.omf16 import Omf16Error as Omf16Error
    from rebrew.ghidra.client import McpApplyAborted as McpApplyAborted
    from rebrew.ghidra.client import McpError as McpError
    from rebrew.ghidra.client import McpErrorKind as McpErrorKind
    from rebrew.layout.objects import ObjectError as ObjectError
    from rebrew.library.flirt import SignatureFileError as SignatureFileError
    from rebrew.library.flirt import SignatureIndexKeyError as SignatureIndexKeyError
    from rebrew.library.vendor import VendorError as VendorError
    from rebrew.matcher.scoring import SimilarityUnavailable as SimilarityUnavailable
    from rebrew.metadata.bindings import BindingConflictError as BindingConflictError
    from rebrew.metadata.bindings import SourceRefusal as SourceRefusal
    from rebrew.metadata.functions import LibraryOverrideError as LibraryOverrideError
    from rebrew.metadata.replication import MetadataConflictError as MetadataConflictError
    from rebrew.metadata.sqlite import MetadataStorageError as MetadataStorageError
    from rebrew.metadata.sqlite import MetadataUnavailableError as MetadataUnavailableError
    from rebrew.metadata_sets import MetadataSetError as MetadataSetError
    from rebrew.ops import OpsError as OpsError
    from rebrew.ops.core import DecompmeContextChanged as DecompmeContextChanged
    from rebrew.ops.core import NoFunctionsFound as NoFunctionsFound
    from rebrew.orphans import OrphanInventoryError as OrphanInventoryError
    from rebrew.project_archive import ProjectArchiveError as ProjectArchiveError
    from rebrew.registry import RegistryError as RegistryError
    from rebrew.security_scan import SecurityScanUnavailable as SecurityScanUnavailable
    from rebrew.source.c_rename import IdentifierRenameRefused as IdentifierRenameRefused
    from rebrew.source.rename_ops import RenameError as RenameError
    from rebrew.source.rewrite_gate import RewriteRejected as RewriteRejected
    from rebrew.verify.test import UnboundVaError as UnboundVaError
    from rebrew.wibo import WiboError as WiboError
    from rebrew.workspace.config import WorkspaceConfigError as WorkspaceConfigError
    from rebrew.workspace.config import WorkspaceNotFound as WorkspaceNotFound


def _blank_error(target: type[RebrewError], message: str) -> RebrewError:
    """Allocate *target* without running any ``__init__`` in its MRO.

    ``target.__new__(target)`` is the direct route and works for every class
    whose first ``__new__`` in the MRO matches its own layout.  A class that
    mixes exception bases breaks that route: ``ConfigNotFoundError`` is both
    a ``ConfigError`` (hence ``ValueError``) and a ``FileNotFoundError``, so
    the lookup reaches ``ValueError.__new__`` — a ``BaseException`` allocator
    — which refuses the extended ``OSError`` layout outright.  ``OSError.__new__``
    is the allocator that owns that layout and accepts any exception subclass,
    so it is the fallback.
    """
    try:
        exc: RebrewError = target.__new__(target)
    except TypeError:
        exc = OSError.__new__(target)
    BaseException.__init__(exc, message)  # ruff: ignore[unnecessary-dunder-call] -- bypass subclass __init__ on blank allocation
    return exc


#: Exceptions a parse never turns into a domain refusal: the process is ending.
EXITS = (KeyboardInterrupt, SystemExit, GeneratorExit)


# ``rebrew.errors`` is a leaf (``utils`` imports only it), so the
# surrogate scrub mirrors :func:`rebrew.utils.replace_lone_surrogates`
# inline instead of importing it: every surrogate code point becomes
# U+FFFD, keeping the position of the byte that was there.
_SURROGATE_TABLE = dict.fromkeys(range(0xD800, 0xE000), "�")


def _scrub_surrogates(value: str) -> str:
    """*value* with every surrogate code point replaced by U+FFFD."""
    if value.isascii():
        return value
    return value.translate(_SURROGATE_TABLE)


def _json_safe(value: Any, _seen: frozenset[int] = frozenset()) -> Any:
    """Convert paths, mapping keys, and nested containers to JSON-friendly values.

    Paths and mapping keys become strings. Lists, tuples, sets, and frozen sets
    become lists of converted values. Strings have lone surrogates replaced
    with U+FFFD (strict UTF-8 encoders and msgspec refuse them; a
    ``surrogateescape`` disk name must not make the whole error payload
    unserializable). Other values pass through unchanged.
    A container that (transitively) contains itself renders as ``None`` at
    the cycle point rather than recursing until ``RecursionError``: error
    fields are caller-constructed, so a self-referential one must still
    serialize.
    """
    # JSON cannot represent inf/nan, and every dumps here forbids them
    # (allow_nan=False): a non-finite field reads as absent (None), like
    # the unmeasured values the rest of the codebase maps to None/0.0.
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, PurePath):
        return _scrub_surrogates(str(value))
    if isinstance(value, str):
        return _scrub_surrogates(value)
    if isinstance(value, Mapping):
        if id(value) in _seen:
            return None
        seen = _seen | {id(value)}
        return {_scrub_surrogates(str(k)): _json_safe(v, seen) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        if id(value) in _seen:
            return None
        seen = _seen | {id(value)}
        return [_json_safe(v, seen) for v in value]
    return value


class RebrewError(Exception):
    """Base of every error rebrew raises across its public modules.

    Subclasses that had one keep their original base (``RuntimeError``,
    ``ValueError``, ``FileNotFoundError``, ``KeyError``) so pre-existing
    ``except`` clauses are unaffected; this adds the umbrella
    a consumer needs to catch "rebrew failed" without enumerating types.
    """

    #: Whether retrying the same call can succeed.  Conservative default:
    #: a subclass that cannot distinguish transient from permanent leaves it
    #: ``False`` rather than inviting a retry loop that cannot terminate.
    retryable: bool = False

    #: Domain fields, declared here so ``exc.kind`` and friends are readable
    #: on any :class:`RebrewError` and type-check without a ``getattr``
    #: default.  ``None`` means "this error carries no value for it"; only
    #: the subclasses that can fill a field do, and :meth:`to_dict` omits
    #: the ones left at ``None``.
    kind: str | None = None
    name: str | None = None
    status_code: int | None = None
    group: str | None = None

    #: Structured attributes a subclass may set, serialized by
    #: :meth:`to_dict`.  Every one is optional: an error that cannot fill a
    #: field simply omits it from the payload.  A subclass holding more than
    #: the domain fields above extends the tuple, so its own data survives the
    #: round trip instead of reading back absent.
    STRUCTURED_FIELDS: tuple[str, ...] = ("kind", "name", "status_code", "group")

    def to_dict(self) -> dict[str, Any]:
        """Serialize the error's structured fields into a JSON-safe dict.

        The point is that a consumer can persist a failure and still branch
        on it afterwards.  ``type`` names the class, ``message`` is ``str(exc)``,
        ``retryable`` is the decision the caller needs, and whichever of
        :attr:`STRUCTURED_FIELDS` the instance carries come along (a
        ``RecompileError`` brings ``kind`` and ``status_code``).

        :meth:`from_dict` reads the payload back, so the round trip preserves
        ``kind`` / ``retryable`` / ``status_code`` without a consumer
        re-implementing this mapping.

        The round trip retains values in their JSON form. Paths and mapping keys
        become strings, and tuples and sets become lists.
        """
        payload: dict[str, Any] = {
            "type": type(self).__name__,
            "message": _scrub_surrogates(str(self)),
            "retryable": bool(self.retryable),
        }
        for field_name in self.STRUCTURED_FIELDS:
            value = getattr(self, field_name, None)
            if value is not None:
                payload[field_name] = _json_safe(value)
        return payload

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RebrewError:
        """Rebuild the error :meth:`to_dict` wrote, keyed by its ``type``.

        The subclass is looked up in this module's export table, so a
        round-tripped ``RecompileError`` is a ``RecompileError`` again and
        ``isinstance`` keeps working on a result read back from JSON.  A
        ``type`` this build does not know (a newer rebrew wrote it, or the
        payload is foreign) yields a base :class:`RebrewError` carrying the
        same fields rather than raising: the message and the structured data
        survive, only the specific class does not.

        Instances are built with :func:`_blank_error` + ``BaseException.__init__``
        and their attributes assigned, because subclasses take differing
        constructor keywords and an unknown future subclass must not make a
        stored error unreadable.  Called on a subclass rather than on
        :class:`RebrewError`, it builds that class whatever ``type`` says.
        """
        type_name = data.get("type")
        rebuilt = _rebuilt_error_class(type_name)
        target: type[RebrewError] = rebuilt if rebuilt is not None else RebrewError
        if cls is not RebrewError:
            target = cls
        exc = _blank_error(target, str(data.get("message", "")))
        for key, value in data.items():
            if key not in ("type", "message"):
                setattr(exc, str(key), value)
        return exc


class ConfigError(RebrewError, ValueError):
    """``rebrew-project.toml`` is unparsable or holds an invalid value.

    Base of every error :func:`rebrew.config.load_config` /
    :func:`rebrew.config.find_root` raise, so ``except ConfigError`` (or
    ``except RebrewError``) catches them all.  Defined here, not in
    ``rebrew.config``, so leaf modules (``rebrew.utils``) can raise it
    without importing the config layer.
    """

    @override
    def __str__(self) -> str:
        # KeyError.__str__ would repr-quote the message for ConfigKeyError.
        return Exception.__str__(self)


class ConfigNotFoundError(ConfigError, FileNotFoundError):
    """No ``rebrew-project.toml`` at the given root or above the cwd."""


class ConfigKeyError(ConfigError, KeyError):
    """A required key or the requested target is missing from the config."""


class WorkerAddressCommentPatternError(ConfigError):
    """A project supplied custom address syntax to a shared worker."""


class ComponentError(RebrewError, RuntimeError):
    """A component violates declaration, access, ownership, or lifecycle contracts."""


#: Every public error class in the package, keyed by the name a consumer
#: imports from ``rebrew.errors``.  A new ``RebrewError`` subclass must be added
#: here in the same change (``test_errors.py`` scans the package for strays).
#: ``ConfigError`` and its subclasses are not lazy: they are defined in this
#: module so leaf modules can raise them. ``ComponentError`` likewise lives
#: here, not in ``rebrew.app.plugin``, so the leaf stays below the
#: composition layer instead of re-exporting its exception upward.
_LAZY_ERRORS: dict[str, tuple[str, str]] = {
    "AngrAnalysisError": ("rebrew.angr_analysis", "AngrAnalysisError"),
    "ConfigError": ("rebrew.errors", "ConfigError"),
    "ConfigKeyError": ("rebrew.errors", "ConfigKeyError"),
    "ConfigNotFoundError": ("rebrew.errors", "ConfigNotFoundError"),
    "WorkerAddressCommentPatternError": ("rebrew.errors", "WorkerAddressCommentPatternError"),
    "CapstoneUnavailable": ("rebrew.binary.analysis", "CapstoneUnavailable"),
    "BindingConflictError": ("rebrew.metadata.bindings", "BindingConflictError"),
    "SourceRefusal": ("rebrew.metadata.bindings", "SourceRefusal"),
    "CatalogScanError": ("rebrew.compare.coff_reloc", "CatalogScanError"),
    "ComponentError": ("rebrew.errors", "ComponentError"),
    "DeclibUnavailable": ("rebrew.binsync.serial", "DeclibUnavailable"),
    "StateCommitError": ("rebrew.binsync.export", "StateCommitError"),
    "CompareResultError": ("rebrew.compiler.compile", "CompareResultError"),
    "CompilerNotOffered": ("rebrew.compiler.toolchain", "CompilerNotOffered"),
    "CoverageInputError": ("rebrew.coverage.input_contract", "CoverageInputError"),
    "OpsError": ("rebrew.ops", "OpsError"),
    "DecompmeContextChanged": ("rebrew.ops.core", "DecompmeContextChanged"),
    "DecompmeError": ("rebrew.decompme", "DecompmeError"),
    "Delphi16Error": ("rebrew.compiler.delphi16", "Delphi16Error"),
    "DfmError": ("rebrew.formats.dfm", "DfmError"),
    "DosboxError": ("rebrew.compiler.dosbox", "DosboxError"),
    "HostError": ("rebrew.compiler.host", "HostError"),
    "ExportParseError": ("rebrew.formats.binary_loader", "ExportParseError"),
    "FingerprintError": ("rebrew.binary.fingerprints", "FingerprintError"),
    "IdentifierRenameRefused": ("rebrew.source.c_rename", "IdentifierRenameRefused"),
    "KeepLocal": ("rebrew.compiler.action", "KeepLocal"),
    "KunaNoBodyError": ("rebrew.decompiler", "KunaNoBodyError"),
    "KunaProcessError": ("rebrew.decompiler", "KunaProcessError"),
    "LibraryOverrideError": ("rebrew.metadata.functions", "LibraryOverrideError"),
    "LibIndexUnavailable": ("rebrew.doctor", "LibIndexUnavailable"),
    "McpApplyAborted": ("rebrew.ghidra.client", "McpApplyAborted"),
    "McpError": ("rebrew.ghidra.client", "McpError"),
    "MetadataConflictError": ("rebrew.metadata.replication", "MetadataConflictError"),
    "MetadataSetError": ("rebrew.metadata_sets", "MetadataSetError"),
    "MetadataStorageError": ("rebrew.metadata.sqlite", "MetadataStorageError"),
    "MetadataUnavailableError": ("rebrew.metadata.sqlite", "MetadataUnavailableError"),
    "NeParseError": ("rebrew.formats.ne_loader", "NeParseError"),
    "NoDecompilationError": ("rebrew.c_syntax.struct_recover", "NoDecompilationError"),
    "NoFunctionsFound": ("rebrew.ops.core", "NoFunctionsFound"),
    "NotLzexeError": ("rebrew.formats.lzexe", "NotLzexeError"),
    "ObjectError": ("rebrew.layout.objects", "ObjectError"),
    "Omf16Error": ("rebrew.formats.omf16", "Omf16Error"),
    "OrphanInventoryError": ("rebrew.orphans", "OrphanInventoryError"),
    "PaddingReadError": ("rebrew.binary.discover", "PaddingReadError"),
    "PdbExportError": ("rebrew.binary.pdb_export", "PdbExportError"),
    "ProjectArchiveError": ("rebrew.project_archive", "ProjectArchiveError"),
    "RecompileError": ("rebrew.compiler.recompile_client", "RecompileError"),
    "RegistryError": ("rebrew.registry", "RegistryError"),
    "RenameError": ("rebrew.source.rename_ops", "RenameError"),
    "ResidueError": ("rebrew.buildsys.residue", "ResidueError"),
    "RewriteRejected": ("rebrew.source.rewrite_gate", "RewriteRejected"),
    "SecurityScanUnavailable": ("rebrew.security_scan", "SecurityScanUnavailable"),
    "SignatureFileError": ("rebrew.library.flirt", "SignatureFileError"),
    "SignatureIndexKeyError": ("rebrew.library.flirt", "SignatureIndexKeyError"),
    "SimilarityUnavailable": ("rebrew.matcher.scoring", "SimilarityUnavailable"),
    "ToolchainError": ("rebrew.compiler.toolchain", "ToolchainError"),
    "UnshareError": ("rebrew.compiler.unshare", "UnshareError"),
    "UnsupportedBinaryFormat": ("rebrew.formats.binary_loader", "UnsupportedBinaryFormat"),
    "UnresolvedSymbolError": ("rebrew.compare.coff_reloc", "UnresolvedSymbolError"),
    "UnboundVaError": ("rebrew.verify.test", "UnboundVaError"),
    "CoverageTomlError": ("rebrew.coverage.toml", "CoverageTomlError"),
    "ProjectCoverageError": ("rebrew.coverage.project", "ProjectCoverageError"),
    "RadareProjectError": ("rebrew.decompiler", "RadareProjectError"),
    "VendorError": ("rebrew.library.vendor", "VendorError"),
    "WiboError": ("rebrew.wibo", "WiboError"),
    "WorkspaceConfigError": ("rebrew.workspace.config", "WorkspaceConfigError"),
    "WorkspaceNotFound": ("rebrew.workspace.config", "WorkspaceNotFound"),
}


#: The ``kind`` vocabularies, keyed by the name a consumer imports from
#: ``rebrew.errors``.  They sit beside the classes in :data:`_LAZY_ERRORS`
#: because branching on ``exc.kind`` (the documented alternative to matching
#: the message) needs the alias that types the field, and the consumer should
#: not have to know that ``RecompileErrorKind`` lives in ``rebrew.compiler.recompile_client``.
_LAZY_ERROR_KINDS: dict[str, tuple[str, str]] = {
    "DecompmeErrorKind": ("rebrew.decompme", "DecompmeErrorKind"),
    "McpErrorKind": ("rebrew.ghidra.client", "McpErrorKind"),
    "RecompileErrorKind": ("rebrew.compiler.recompile_client", "RecompileErrorKind"),
    "ToolchainErrorKind": ("rebrew.compiler.toolchain", "ToolchainErrorKind"),
}


def _rebuilt_error_class(type_name: object) -> type[RebrewError] | None:
    """Resolve a serialized ``type`` back to its class, or ``None`` if unknown.

    Lazy, like :data:`_LAZY_ERRORS` itself: reading a stored error must not
    import every error-defining module in the package.
    """
    if not isinstance(type_name, str):
        return None
    location = _LAZY_ERRORS.get(type_name)
    if location is None:
        return None
    import importlib

    klass = getattr(importlib.import_module(location[0]), location[1])
    return klass if isinstance(klass, type) and issubclass(klass, RebrewError) else None


#: Serializes ``globals()`` cache stores from :func:`__getattr__`.  Parallel
#: workers and free-threaded importers resolve the same lazy error at once; an
#: unlocked store races the module dict.  Reentrant: loading one error can
#: import a module that asks this package for another.
_LAZY_EXPORT_LOCK = threading.RLock()


def __getattr__(name: str) -> object:
    location = _LAZY_ERRORS.get(name) or _LAZY_ERROR_KINDS.get(name)
    if location is not None:
        mod_name, attr_name = location
        # Eager classes defined in this module are also listed in
        # ``_LAZY_ERRORS`` so :func:`_rebuilt_error_class` can find them.
        # Resolving those through this path would ``getattr`` this module
        # again and recurse until the stack overflows.
        if mod_name == __name__:
            raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
        import importlib

        val: object = getattr(importlib.import_module(mod_name), attr_name)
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
    return sorted(globals().keys() | _LAZY_ERRORS.keys() | _LAZY_ERROR_KINDS.keys())


__all__ = [
    "AngrAnalysisError",
    "BindingConflictError",
    "CapstoneUnavailable",
    "CatalogScanError",
    "CompareResultError",
    "CompilerNotOffered",
    "ComponentError",
    "ConfigError",
    "ConfigKeyError",
    "ConfigNotFoundError",
    "CoverageInputError",
    "CoverageTomlError",
    "DeclibUnavailable",
    "DecompmeContextChanged",
    "DecompmeError",
    "DecompmeErrorKind",
    "Delphi16Error",
    "DfmError",
    "DosboxError",
    "ExportParseError",
    "FingerprintError",
    "HostError",
    "IdentifierRenameRefused",
    "KeepLocal",
    "KunaNoBodyError",
    "KunaProcessError",
    "LibIndexUnavailable",
    "LibraryOverrideError",
    "McpApplyAborted",
    "McpError",
    "McpErrorKind",
    "MetadataConflictError",
    "MetadataSetError",
    "MetadataStorageError",
    "MetadataUnavailableError",
    "NeParseError",
    "NoDecompilationError",
    "NoFunctionsFound",
    "NotLzexeError",
    "ObjectError",
    "Omf16Error",
    "OpsError",
    "OrphanInventoryError",
    "PaddingReadError",
    "PdbExportError",
    "ProjectArchiveError",
    "ProjectCoverageError",
    "RadareProjectError",
    "RebrewError",
    "RecompileError",
    "RecompileErrorKind",
    "RegistryError",
    "RenameError",
    "ResidueError",
    "RewriteRejected",
    "SecurityScanUnavailable",
    "SignatureFileError",
    "SignatureIndexKeyError",
    "SimilarityUnavailable",
    "SourceRefusal",
    "StateCommitError",
    "ToolchainError",
    "ToolchainErrorKind",
    "UnboundVaError",
    "UnresolvedSymbolError",
    "UnshareError",
    "UnsupportedBinaryFormat",
    "VendorError",
    "WiboError",
    "WorkerAddressCommentPatternError",
    "WorkspaceConfigError",
    "WorkspaceNotFound",
]

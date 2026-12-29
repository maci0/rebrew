"""Tests for rebrew.errors — the shared base of every public error type."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
lazy from collections.abc import Mapping

from package_scan import package_scan
lazy import pytest
lazy from package_scan import FileFacts

from rebrew.compiler.recompile_client import RecompileError
from rebrew.errors import RebrewError
from rebrew.ghidra import McpApplyAborted

# Stdlib exception bases a rebrew error may carry besides RebrewError. A subclass
# is in the raise hierarchy whatever its name (`McpApplyAborted` and
# `WorkspaceNotFound` escaped an `*Error`-suffix scan).
_STDLIB_EXCEPTION_BASES = {
    "Exception",
    "FileNotFoundError",
    "KeyError",
    "LookupError",
    "NotImplementedError",
    "OSError",
    "RuntimeError",
    "TypeError",
    "ValueError",
}


def _exception_classes(files: Mapping[Path, FileFacts]) -> list[tuple[Path, str, list[str]]]:
    """``(file, name, bare base names)`` of every public exception class in *files*.

    Membership is by base class, not by name: a class counts when it derives
    from a stdlib exception or from another class in this set.  Resolved to a
    fixpoint so a two-level hierarchy inside the package is followed.
    """
    all_classes = [
        (path, name, bases) for path, facts in files.items() for name, bases in facts.classes
    ]
    bases_by_name = {name: set(bases) for _, name, bases in all_classes}
    exceptions = {"RebrewError"}
    while True:
        grown = {
            name
            for name, bases in bases_by_name.items()
            if bases & (_STDLIB_EXCEPTION_BASES | exceptions)
        }
        if grown <= exceptions:
            break
        exceptions |= grown

    return [
        (path, name, bases)
        for path, name, bases in all_classes
        if name in exceptions and not name.startswith("_") and name != "RebrewError"
    ]


class TestRebrewErrorBase:
    def test_unset_domain_fields_stay_out_of_to_dict(self) -> None:
        """The ``None`` defaults must not add empty keys to a stored error."""
        assert set(RebrewError("bare").to_dict()) == {"type", "message", "retryable"}
        payload = RecompileError("nope", kind="network", status_code=503, retryable=True).to_dict()
        assert (payload["kind"], payload["status_code"], payload["retryable"]) == (
            "network",
            503,
            True,
        )


class TestHierarchyCoverage:
    """Every public error type in the package inherits the shared base.

    AST-level so a new error class is caught without importing optional
    extras (angr, declib) that the suite does not install.
    """

    def test_no_public_error_escapes_rebrew_error(
        self, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        classes = _exception_classes(package_scan(tmp_path_factory).files)
        assert classes, "no exception classes found — the scan is broken, not the tree"

        bases_by_name = {name: set(bases) for _, name, bases in classes}
        reachable = {"RebrewError"}
        while True:
            grown = {name for name, bases in bases_by_name.items() if bases & reachable}
            if grown <= reachable:
                break
            reachable |= grown

        orphans = sorted(
            f"{path.name}:{name}" for path, name, _ in classes if name not in reachable
        )
        assert not orphans, (
            "these exception types are unreachable via `except RebrewError`; "
            f"add RebrewError as a base: {orphans}"
        )

    def test_every_public_error_is_importable_from_rebrew_errors(
        self, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        """``rebrew.errors`` is the one import point for the concrete types.

        A consumer catching a specific failure should not have to know which
        submodule defines which error.
        """
        import importlib

        import rebrew.errors as err_mod

        defined = {name for _, name, _ in _exception_classes(package_scan(tmp_path_factory).files)}
        exported = set(err_mod._LAZY_ERRORS)
        assert not sorted(defined - exported), (
            "these error types are not re-exported from rebrew.errors: "
            f"{sorted(defined - exported)}"
        )

        for name, (module_name, attr) in err_mod._LAZY_ERRORS.items():
            cls = getattr(err_mod, name)
            assert cls is getattr(importlib.import_module(module_name), attr)
            assert issubclass(cls, RebrewError)


class TestSerializationRoundTrip:
    """``to_dict`` / ``from_dict`` is the documented way to persist a failure.

    It is the promise the README makes, so every public error class has to
    survive it — including the ones whose layout or constructor would defeat a
    naive rebuild.
    """

    def test_metadata_replication_errors_keep_public_identity(self) -> None:
        from rebrew.errors import MetadataConflictError, MetadataUnavailableError
        from rebrew.metadata.replication import MetadataConflictError as Conflict
        from rebrew.metadata.sqlite import MetadataUnavailableError as Unavailable

        assert MetadataConflictError is Conflict
        assert MetadataUnavailableError is Unavailable
        for cls in (Conflict, Unavailable):
            rebuilt = RebrewError.from_dict(cls("metadata failure").to_dict())
            assert type(rebuilt) is cls

    def test_every_public_error_class_round_trips(self) -> None:
        import rebrew.errors as err_mod

        # Non-vacuity: an emptied _LAZY_ERRORS passed the loop without
        # round-tripping a single error class.
        assert err_mod._LAZY_ERRORS, "_LAZY_ERRORS is empty"
        for name in err_mod._LAZY_ERRORS:
            cls = getattr(err_mod, name)
            original = cls("boom", **_REQUIRED_KEYWORDS.get(name, {}))
            rebuilt = RebrewError.from_dict(original.to_dict())

            assert type(rebuilt) is cls, f"{name} came back as {type(rebuilt).__name__}"
            assert str(rebuilt) == str(original)
            assert rebuilt.retryable == original.retryable

    def test_structured_fields_survive(self) -> None:
        original = RecompileError("unreachable", kind="network", retryable=True)
        rebuilt = RebrewError.from_dict(original.to_dict())

        assert isinstance(rebuilt, RecompileError)
        assert (rebuilt.kind, rebuilt.retryable) == ("network", True)
        assert rebuilt.to_dict() == original.to_dict()

    def test_a_config_not_found_payload_rebuilds_its_own_class(self) -> None:
        """``ConfigNotFoundError`` mixes the ``ValueError`` and ``OSError``
        hierarchies, so the MRO's first ``__new__`` cannot allocate it."""
        from rebrew.config import ConfigNotFoundError

        original = ConfigNotFoundError("no rebrew-project.toml above /tmp")
        rebuilt = RebrewError.from_dict(original.to_dict())

        assert type(rebuilt) is ConfigNotFoundError
        assert isinstance(rebuilt, FileNotFoundError)
        assert str(rebuilt) == str(original)

    def test_an_aborted_apply_keeps_its_counts(self) -> None:
        original = McpApplyAborted("half applied", applied=3, errors=1)
        rebuilt = RebrewError.from_dict(original.to_dict())

        assert isinstance(rebuilt, McpApplyAborted)
        assert (rebuilt.applied, rebuilt.errors) == (3, 1)

    def test_a_contradictory_result_keeps_both_offending_fields(self) -> None:
        from rebrew.compiler.compile import CompareResultError

        original = CompareResultError("matched without a byte match", matched=True, status="EXACT")
        rebuilt = RebrewError.from_dict(original.to_dict())

        assert isinstance(rebuilt, CompareResultError)
        assert (rebuilt.matched, rebuilt.status) == (True, "EXACT")

    def test_a_rename_keeps_the_files_it_could_not_reach(self) -> None:
        """``files`` is a list of ``Path``, the one non-JSON structured field.

        ``to_dict`` is documented as JSON-safe and the round trip as lossless,
        so the paths are serialized as strings, which retain their names on readback.
        """
        from rebrew.source.rename_ops import RenameError

        original = RenameError("call sites left stale", files=[Path("src/a.c"), Path("src/b.c")])
        payload = original.to_dict()

        assert json.dumps(payload)  # a Path would raise here
        assert payload["files"] == ["src/a.c", "src/b.c"]
        rebuilt = RebrewError.from_dict(payload)
        assert isinstance(rebuilt, RenameError)
        # ``from_dict`` assigns JSON as-is: ``files`` is ``list[str]`` on a
        # rebuilt error, ``list[Path]`` on the raised one; same sources.
        assert [str(f) for f in rebuilt.files] == ["src/a.c", "src/b.c"]

    def test_a_nonfinite_float_field_serializes_as_absent(self) -> None:
        """``to_dict`` is JSON-safe: inf/nan (unrepresentable in JSON) read
        as ``None`` so a strict ``allow_nan=False`` dumps cannot raise."""
        from rebrew.compiler.recompile_client import RecompileError

        original = RecompileError(
            "throttled", kind="http", retry_after=float("inf"), error_code="slow_down"
        )
        payload = original.to_dict()

        # Non-finite reads as unmeasured: the constructor drops it to None
        # and to_dict omits None fields, so the key is absent (or None).
        assert original.retry_after is None
        assert payload.get("retry_after") is None
        assert json.dumps(payload, allow_nan=False)

    def test_a_lone_surrogate_message_serializes_to_replacement(self) -> None:
        """``to_dict`` is JSON-safe: a lone surrogate (a ``surrogateescape``
        disk byte in a path) reads as U+FFFD so strict UTF-8 encoders and
        msgspec cannot raise on the payload."""
        error = RebrewError("bad\udcff path")
        error.kind = "k\udc00"
        payload = error.to_dict()

        assert payload["message"] == "bad� path"
        assert payload["kind"] == "k�"
        assert json.dumps(payload, ensure_ascii=False).encode("utf-8")
        msgspec = pytest.importorskip("msgspec")
        assert msgspec.json.decode(msgspec.json.encode(payload))["message"] == "bad� path"

    def test_ops_retry_after_caps_hostile_waits(self) -> None:
        """A child reply naming 1e308 s caps at one day, not a 309-digit header."""
        from rebrew.ops.core import RETRY_AFTER_MAX_SECONDS, OpsError

        for wait in (1e308, 10**400, RETRY_AFTER_MAX_SECONDS + 1):
            assert OpsError("x", retry_after=wait).retry_after == RETRY_AFTER_MAX_SECONDS
        assert OpsError("x", retry_after=30.2).retry_after == 31
        assert OpsError("x", retry_after=0).retry_after is None

    def test_a_registry_conflict_keeps_its_origin(self) -> None:
        from rebrew.registry import RegistryError

        original = RegistryError(
            "duplicate toolchain", group="rebrew.toolchains", name="msvc-6.0", origin="entry_points"
        )
        rebuilt = RebrewError.from_dict(original.to_dict())

        assert isinstance(rebuilt, RegistryError)
        assert (rebuilt.group, rebuilt.name, rebuilt.origin) == (
            "rebrew.toolchains",
            "msvc-6.0",
            "entry_points",
        )

    def test_an_unresolved_symbol_keeps_the_symbol(self) -> None:
        from rebrew.compare.coff_reloc import UnresolvedSymbolError

        original = UnresolvedSymbolError("_missing_label")
        rebuilt = RebrewError.from_dict(original.to_dict())

        assert isinstance(rebuilt, UnresolvedSymbolError)
        assert rebuilt.symbol == "_missing_label"

    def test_an_unknown_type_keeps_the_fields_it_can(self) -> None:
        rebuilt = RebrewError.from_dict(
            {"type": "SomeFutureError", "message": "new", "retryable": True, "kind": "network"}
        )

        assert type(rebuilt) is RebrewError
        # ``kind`` is a domain field: it stays on the subclass that can fill
        # it, so on a base instance from_dict set it on the instance only.
        assert (str(rebuilt), rebuilt.retryable, vars(rebuilt)["kind"]) == (
            "new",
            True,
            "network",
        )


#: Constructor keywords for the error classes that require more than a message.
_REQUIRED_KEYWORDS: dict[str, dict[str, Any]] = {
    "CompilerNotOffered": {"error_code": "compiler_withdrawn", "name": "msvc-9.0-sp1"},
    "McpApplyAborted": {"applied": 0, "errors": 0},
    "RenameError": {"files": []},
    "SourceRefusal": {"path": "src/f.c", "line": 1},
}

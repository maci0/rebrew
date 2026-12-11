"""Build source fixtures with address anchors and explicit canonical metadata."""

import threading
from typing import Any, Self, SupportsIndex, override
lazy from collections.abc import Iterator
lazy from pathlib import Path

import pytest

lazy from rebrew.c_syntax.parser import find_c_function_definitions, find_extern_variables
lazy from rebrew.metadata.anchors import parse_address_anchors
lazy from rebrew.metadata.bindings import derive_c_symbol
lazy from rebrew.metadata.data import record_data_rows, set_data_fields_batch
lazy from rebrew.metadata.document import nfc_module, parse_metadata_key, qualified_key
lazy from rebrew.metadata.functions import (
    identity_file,
    load_metadata,
    record_function_rows,
    update_statuses_batch,
)
lazy from rebrew.workspace.config import walk_up_to_root

_pytest_basetemp: Path | None = None
#: ``write_source`` can run from worker threads while the session fixture
#: publishes or clears the boundary; keep the global pair atomic.
_pytest_basetemp_lock = threading.Lock()


@pytest.fixture(scope="session", autouse=True)
def _source_fixture_boundary(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """Confine inferred metadata to the actual pytest temporary tree."""
    global _pytest_basetemp
    with _pytest_basetemp_lock:
        previous = _pytest_basetemp
        _pytest_basetemp = tmp_path_factory.getbasetemp()
    try:
        yield
    finally:
        with _pytest_basetemp_lock:
            _pytest_basetemp = previous


def write_source(
    path: Path,
    text: str,
    *,
    metadata_fields: dict[str, dict[str, Any]] | None = None,
    metadata_dir: Path | None = None,
    encoding: str = "utf-8",
    **kwargs: Any,
) -> int:
    """Write C and explicit fixture state through the production metadata APIs."""
    if isinstance(text, SourceFixture):
        metadata_fields = {**text.metadata_fields, **(metadata_fields or {})}
    if metadata_fields is None:
        if path.name in {"rebrew-functions.toml", "rebrew-data.toml", "rebrew-source.toml"}:
            return write_store_fixture(path, text, encoding=encoding, **kwargs)
        return path.write_text(text, encoding=encoding, **kwargs)
    written = path.write_text(text, encoding=encoding, **kwargs)
    if metadata_dir is None:
        source_parent = path.parent.absolute()
        project = walk_up_to_root(source_parent)
        fixture_root = None
        with _pytest_basetemp_lock:
            basetemp = _pytest_basetemp
        if basetemp is not None and source_parent.is_relative_to(basetemp):
            fixture_parts = source_parent.relative_to(basetemp).parts
            fixture_root = basetemp / fixture_parts[0] if fixture_parts else basetemp
        if (
            project is not None
            and fixture_root is not None
            and not project.is_relative_to(fixture_root)
        ):
            project = None
        metadata_dir = project or fixture_root or source_parent
        if project is not None:
            for parent in (source_parent, *source_parent.parents):
                if (parent / "rebrew-functions.toml").is_file():
                    metadata_dir = parent
                if parent == project:
                    break
    definitions = find_c_function_definitions(text)
    variables = find_extern_variables(text, include_definitions=True)
    rows: dict[str, dict[str, Any]] = {}
    for key, fields in (metadata_fields or {}).items():
        parsed = parse_metadata_key(key)
        if parsed is None:
            raise ValueError(f"bad fixture identity {key!r}")
        canonical = qualified_key(*parsed)
        rows[canonical] = {**rows.get(canonical, {}), **fields}
    anchors = parse_address_anchors(text)
    identities = {(a.module, a.va): a for a in anchors}
    for address in anchors:
        rows.setdefault(f"{address.module}.0x{address.va:08x}", {})
    relative = identity_file(path, metadata_dir)
    # Collect every row first, then one store rewrite per document. A per-row
    # writer rewrote rebrew-functions.toml / rebrew-data.toml once per VA;
    # multi-function fixtures paid that N times for the same text write.
    data_identity_rows: list[dict[str, Any]] = []
    data_field_updates: list[dict[str, Any]] = []
    status_updates: list[dict[str, Any]] = []
    function_rows: list[dict[str, Any]] = []
    # One bulk load for every non-data row's prior-status check below:
    # get_entry() per row re-resolved/re-stat'd the store N times per write.
    _data_kinds = {"DATA", "GLOBAL", "STRING", "VTABLE"}

    def _row_kind(qualified: str, raw: dict[str, Any]) -> str:
        if "kind" in raw:
            return str(raw["kind"])
        parsed_row = parse_metadata_key(qualified)
        anchor = identities.get(parsed_row) if parsed_row is not None else None
        return anchor.kind if anchor is not None else "FUNCTION"

    prior_entries: dict[tuple[str, int], dict[str, Any]] = (
        load_metadata(metadata_dir, deepcopy=False)
        if any(_row_kind(q, raw) not in _data_kinds for q, raw in rows.items())
        else {}
    )
    for qualified, raw in rows.items():
        parsed = parse_metadata_key(qualified)
        if parsed is None:
            raise ValueError(f"bad fixture identity {qualified!r}")
        module, va = parsed
        anchor = identities.get(parsed)
        fields = dict(raw)
        kind = fields.pop("kind", anchor.kind if anchor is not None else "FUNCTION")
        default_name = anchor.name if anchor is not None else ""
        if not default_name:
            if kind in {"DATA", "GLOBAL", "STRING", "VTABLE"} and len(variables) == 1:
                default_name = variables[0].name
            elif (
                kind not in {"DATA", "GLOBAL", "STRING", "VTABLE", "LIBRARY"}
                and len(definitions) == 1
            ):
                default_name = definitions[0][0]
        if not default_name and fields.get("symbol"):
            from rebrew.source.rename_ops import c_name_from_symbol

            default_name = c_name_from_symbol(str(fields["symbol"]))
        name = fields.pop("name", default_name)
        symbol = fields.pop(
            "symbol", derive_c_symbol(name, anchor.prototype if anchor is not None else "")
        )
        status = fields.pop("status", "STUB")
        if kind in {"DATA", "GLOBAL", "STRING", "VTABLE"}:
            data_identity_rows.append(
                {
                    "module": module,
                    "va": va,
                    "identity": {"file": relative, "name": name, "kind": kind},
                }
            )
            merged_fields = dict(fields)
            if "status" in raw:
                merged_fields["status"] = status
            if merged_fields:
                data_field_updates.append({"module": module, "va": va, "fields": merged_fields})
        else:
            prior = prior_entries.get((nfc_module(module), va), {})
            identity = {"file": relative, "symbol": symbol, "name": name, "kind": kind}
            # STATUS still goes through the batch so a caller that omitted it
            # cannot clobber an earned verdict.
            if "status" not in prior or "status" in raw:
                status_updates.append(
                    {
                        "module": module,
                        "va": va,
                        "new_status": status,
                        "clear_blockers": False,
                        "force": True,
                        "identity": identity,
                        "overwrite_name": True,
                        "fields": fields,
                    }
                )
            else:
                function_rows.append(
                    {"module": module, "va": va, "identity": identity, "fields": fields}
                )
    if data_identity_rows:
        record_data_rows(metadata_dir, data_identity_rows)
    if data_field_updates:
        set_data_fields_batch(metadata_dir, data_field_updates)
    if status_updates:
        update_statuses_batch(metadata_dir, status_updates)
    if function_rows:
        record_function_rows(metadata_dir, function_rows, overwrite_name=True)
    return written


class SourceFixture(str):
    """C text plus explicit setup records for shared project fixture builders."""

    __slots__ = ("metadata_fields",)

    metadata_fields: dict[str, dict[str, Any]]

    def __new__(cls, text: str, metadata_fields: dict[str, dict[str, Any]]) -> Self:
        instance = super().__new__(cls, text)
        instance.metadata_fields = metadata_fields
        return instance

    @override
    def __add__(self, other: str) -> SourceFixture:
        fields = {**self.metadata_fields}
        if isinstance(other, SourceFixture):
            for key, values in other.metadata_fields.items():
                fields[key] = {**fields.get(key, {}), **values}
        return SourceFixture(str.__add__(self, other), fields)

    def __radd__(self, other: str) -> SourceFixture:
        return SourceFixture(str.__add__(other, self), self.metadata_fields)

    @override
    def replace(self, old: str, new: str, count: SupportsIndex = -1) -> SourceFixture:
        def replace_fields(value: Any) -> Any:
            if isinstance(value, str):
                return value.replace(old, new, count)
            if isinstance(value, dict):
                return {replace_fields(k): replace_fields(v) for k, v in value.items()}
            if isinstance(value, list):
                return [replace_fields(v) for v in value]
            return value

        return SourceFixture(
            str.replace(self, old, new, count), replace_fields(self.metadata_fields)
        )


def write_store_fixture(path: Path, text: str, **kwargs: Any) -> int:
    """Create an external metadata fixture, including deliberately invalid documents."""
    path.unlink(missing_ok=True)
    return path.write_text(text, **kwargs)

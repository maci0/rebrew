"""The dispatch replies rebrew declares, one TypedDict per closed reply.

Each declared reply is both the code's contract and the published one:
``tools/gen_dispatch_schema.py`` writes its JSON schema into the dispatch schema
(:func:`json_schema`), and the op answers :func:`project` of what it built, the
members the declaration names and nothing else, so the two cannot drift.  A
member the code builds that the declaration does not name is dropped and logged.

A reply that carries the verdict of a remote compile that never ran names why with
:data:`NotRunReason`, a closed set, and its error's structured fields
(:class:`NotRunError`), never the compile client's message.

``Required`` members are always present; ``NotRequired`` members are
present only when the underlying result carries them (see
``RESULT_FIELDS`` in ``rebrew.verify.cache`` for ``VerifyRow``). Adding
a member here without publishing it through ``project`` drops it at
runtime, so declare and build it together.
"""

import logging
import threading
import types
from functools import lru_cache
from importlib.resources import files
from typing import (
    Annotated,
    Any,
    Literal,
    NotRequired,
    Required,
    TypeAliasType,
    TypedDict,
    Union,
    get_args,
    get_origin,
    get_type_hints,
    is_typeddict,
)
lazy import base64
lazy import binascii

lazy import msgspec

lazy from rebrew.compiler.recompile_client import RecompileErrorKind as RecompileErrorKind
lazy from rebrew.coverage.site_data import SiteDataKind as SiteDataKind
lazy from rebrew.limits import SPLAT_MAX_INT
lazy from rebrew.ops.core import SOURCE_FILE_MAX_CHARS, SOURCE_FILE_PATTERN

log = logging.getLogger(__name__)


def _project_log(message: str, *args: Any) -> None:
    """Warn with the request in flight named first, so the drop pivots by id.

    ``project`` runs inside an ops request; the CorrelatedFormatter stamps
    library records only when the package handler is attached (serve), so
    off that path the record must carry the id itself.  ``trace_id`` rides
    along so a dropped member joins the request's span like every other
    ops error line.  Off-request the id is ``"-"`` and the line is unchanged
    in shape.
    """
    from rebrew.ops.core import request_id as _request_id
    from rebrew.ops.core import trace_id as _trace_id

    rendered = message % args if args else message
    log.warning("%s trace_id=%s %s", _request_id(), _trace_id(), rendered)


class _ReplySchemaError(ValueError):
    """A reply cannot be published under the engine's dispatch schema."""


_SCHEMA_KEYWORDS = frozenset(
    {
        "$schema",
        "type",
        "required",
        "properties",
        "additionalProperties",
        "items",
        "minItems",
        "maxItems",
        "minimum",
        "maximum",
        "oneOf",
        "enum",
        "contentEncoding",
        "format",
        # An annotation for the reader; it constrains nothing.
        "description",
    }
)
_JSON_TYPES = {
    "object": (dict,),
    "array": (list,),
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "null": (type(None),),
}


def _freeze_schema(value: Any) -> Any:
    """Immutable twin of a decoded schema: mapping proxies and tuples.

    Raises :class:`_ReplySchemaError` when a schema node uses a keyword
    outside ``_SCHEMA_KEYWORDS``: the published schema is checked once, at
    load, so :func:`_validate` can trust every frozen (mappingproxy) node
    instead of re-deriving ``schema.keys() - _SCHEMA_KEYWORDS`` for every
    node of every reply (a 10k-row reply revisits a handful of schema nodes
    10k times). Plain dicts reaching ``_validate`` (tests) keep the per-node
    check. Only schema positions are checked: a ``properties`` value keys
    member names, and ``enum`` entries are data, so neither is a keyword set.
    """
    if isinstance(value, dict):
        if value.keys() - _SCHEMA_KEYWORDS:
            raise _ReplySchemaError("$: unsupported or forbidden schema")
        frozen: dict[str, Any] = {}
        for k, v in value.items():
            if k == "properties" and isinstance(v, dict):
                frozen[k] = types.MappingProxyType(
                    {name: _freeze_schema(sub) for name, sub in v.items()}
                )
            elif k == "enum":
                frozen[k] = v
            elif k == "oneOf" and isinstance(v, list):
                frozen[k] = tuple(_freeze_schema(item) for item in v)
            else:
                frozen[k] = _freeze_schema(v)
        return types.MappingProxyType(frozen)
    if isinstance(value, list):
        return tuple(_freeze_schema(item) for item in value)
    return value


@lru_cache(maxsize=1)
def _response_schemas() -> types.MappingProxyType[str, object]:
    contract = msgspec.json.decode(files("rebrew").joinpath("rebrew.schema.json").read_bytes())
    return types.MappingProxyType(
        {name: _freeze_schema(op["response"]) for name, op in contract["ops"].items()}
    )


type _ValidationFailure = tuple[list[str], str]
type _Validator = Any  # Callable[[Any], _ValidationFailure | None]

_ANNOTATION_KEYWORDS = frozenset({"$schema", "description", "format"})


def _v_ok(_value: Any) -> _ValidationFailure | None:
    return None


def _v_forbidden(_value: Any) -> _ValidationFailure | None:
    return ([], "unsupported or forbidden schema")


def _v_str(value: Any) -> _ValidationFailure | None:
    return None if type(value) is str else ([], "expected string")


def _v_int(value: Any) -> _ValidationFailure | None:
    return None if type(value) is int else ([], "expected integer")


def _v_num(value: Any) -> _ValidationFailure | None:
    return None if type(value) in (int, float) else ([], "expected number")


def _v_bool(value: Any) -> _ValidationFailure | None:
    return None if type(value) is bool else ([], "expected boolean")


def _v_null(value: Any) -> _ValidationFailure | None:
    return None if value is None else ([], "expected null")


def _v_nullable_str(value: Any) -> _ValidationFailure | None:
    return (
        None
        if value is None or type(value) is str
        else (
            [],
            "expected exactly one schema alternative",
        )
    )


def _v_nullable_int(value: Any) -> _ValidationFailure | None:
    return (
        None
        if value is None or type(value) is int
        else (
            [],
            "expected exactly one schema alternative",
        )
    )


def _v_nullable_num(value: Any) -> _ValidationFailure | None:
    return (
        None
        if value is None or type(value) in (int, float)
        else (
            [],
            "expected exactly one schema alternative",
        )
    )


def _v_nullable_bool(value: Any) -> _ValidationFailure | None:
    return (
        None
        if value is None or type(value) is bool
        else (
            [],
            "expected exactly one schema alternative",
        )
    )


_PURE_TYPE_VALIDATORS: dict[str, _Validator] = {
    "string": _v_str,
    "integer": _v_int,
    "number": _v_num,
    "boolean": _v_bool,
    "null": _v_null,
}

_NULLABLE_PURE_VALIDATORS: dict[str, _Validator] = {
    "string": _v_nullable_str,
    "integer": _v_nullable_int,
    "number": _v_nullable_num,
    "boolean": _v_nullable_bool,
}


def _is_pure_null_schema(schema: Any) -> bool:
    return (
        isinstance(schema, (dict, types.MappingProxyType))
        and schema.get("type") == "null"
        and not (schema.keys() - _ANNOTATION_KEYWORDS - {"type"})
    )


def _schema_rejects_null(schema: Any) -> bool:
    if not isinstance(schema, (dict, types.MappingProxyType)) or "type" not in schema:
        return False
    kinds = schema["type"]
    if isinstance(kinds, str):
        return kinds != "null"
    return "null" not in kinds


def _compile_schema(schema: Any) -> _Validator:
    """Compile a frozen schema node into a fast non-raising validator.

    Returns ``None`` on valid values or ``(reversed_path_parts, message)`` on
    failure, avoiding per-node path formatting and ``oneOf`` exception churn
    on the hot path while producing identical ``where: message`` diagnostics.
    """
    if schema is True:
        return _v_ok
    if schema is False or not isinstance(schema, (dict, types.MappingProxyType)):
        return _v_forbidden
    if type(schema) is not types.MappingProxyType and (schema.keys() - _SCHEMA_KEYWORDS):
        return _v_forbidden

    active_keys = schema.keys() - _ANNOTATION_KEYWORDS

    # Fast path: leaf primitive type with no other constraints.
    if active_keys == {"type"}:
        kind = schema["type"]
        if isinstance(kind, str):
            pure = _PURE_TYPE_VALIDATORS.get(kind)
            if pure is not None:
                return pure

    # Fast path: nullable ``oneOf: [X, {"type": "null"}]`` (no exceptions).
    if active_keys == {"oneOf"}:
        choices = schema["oneOf"]
        if len(choices) == 2:
            a, b = choices
            other = b if _is_pure_null_schema(a) else (a if _is_pure_null_schema(b) else None)
            if other is not None and _schema_rejects_null(other):
                other_active = other.keys() - _ANNOTATION_KEYWORDS
                if other_active == {"type"} and isinstance(other["type"], str):
                    nullable_pure = _NULLABLE_PURE_VALIDATORS.get(other["type"])
                    if nullable_pure is not None:
                        return nullable_pure
                other_v = _compile_schema(other)

                def _v_nullable(value: Any) -> _ValidationFailure | None:
                    if value is None or other_v(value) is None:
                        return None
                    return ([], "expected exactly one schema alternative")

                return _v_nullable

    # Fast path: pure object schema (the dominant container in dispatch replies).
    if schema.get("type") == "object" and active_keys <= {
        "type",
        "required",
        "properties",
        "additionalProperties",
    }:
        required = frozenset(schema.get("required", ()))
        compiled_props = {
            k: _compile_schema(sub) for k, sub in schema.get("properties", {}).items()
        }
        additional = schema.get("additionalProperties", True)
        if additional is False:

            def _v_closed_object(value: Any) -> _ValidationFailure | None:
                if type(value) is not dict:
                    return ([], "expected object")
                if required and not (required <= value.keys()):
                    return ([], f"missing {', '.join(sorted(required - value.keys()))}")
                for key, item in value.items():
                    prop_v = compiled_props.get(key)
                    if prop_v is None:
                        return ([".*"], "unsupported or forbidden schema")
                    err = prop_v(item)
                    if err is not None:
                        err[0].append(f".{key}")
                        return err
                return None

            return _v_closed_object
        if additional is True:

            def _v_open_object(value: Any) -> _ValidationFailure | None:
                if type(value) is not dict:
                    return ([], "expected object")
                if required and not (required <= value.keys()):
                    return ([], f"missing {', '.join(sorted(required - value.keys()))}")
                if compiled_props:
                    for key, item in value.items():
                        prop_v = compiled_props.get(key)
                        if prop_v is not None:
                            err = prop_v(item)
                            if err is not None:
                                err[0].append(f".{key}")
                                return err
                return None

            return _v_open_object
        add_v = _compile_schema(additional)

        def _v_typed_object(value: Any) -> _ValidationFailure | None:
            if type(value) is not dict:
                return ([], "expected object")
            if required and not (required <= value.keys()):
                return ([], f"missing {', '.join(sorted(required - value.keys()))}")
            for key, item in value.items():
                prop_v = compiled_props.get(key)
                if prop_v is not None:
                    err = prop_v(item)
                    if err is not None:
                        err[0].append(f".{key}")
                        return err
                else:
                    err = add_v(item)
                    if err is not None:
                        err[0].append(".*")
                        return err
            return None

        return _v_typed_object

    # Fast path: pure array schema.
    if schema.get("type") == "array" and active_keys <= {"type", "items", "minItems", "maxItems"}:
        min_items = schema.get("minItems")
        max_items = schema.get("maxItems")
        item_v = _compile_schema(schema["items"]) if "items" in schema else None

        def _v_array(value: Any) -> _ValidationFailure | None:
            if type(value) is not list:
                return ([], "expected array")
            n = len(value)
            if (min_items is not None and n < min_items) or (
                max_items is not None and n > max_items
            ):
                return ([], "array length outside bounds")
            if item_v is not None:
                for index, item in enumerate(value):
                    err = item_v(item)
                    if err is not None:
                        err[0].append(f"[{index}]")
                        return err
            return None

        return _v_array

    # Fast path: string enum (common for Literal fields).
    if active_keys == {"type", "enum"} and schema.get("type") == "string":
        enum_vals = schema["enum"]
        if all(type(x) is str for x in enum_vals):
            enum_set = frozenset(enum_vals)

            def _v_str_enum(value: Any) -> _ValidationFailure | None:
                if type(value) is not str:
                    return ([], "expected string")
                if value not in enum_set:
                    return ([], "value outside enum")
                return None

            return _v_str_enum

    # General compiled validator for any remaining keyword combination.
    allowed_types: tuple[type, ...] | None = None
    type_err_msg = ""
    if "type" in schema:
        raw_kinds = schema["type"]
        kinds = (raw_kinds,) if isinstance(raw_kinds, str) else tuple(raw_kinds)
        types_list: list[type] = []
        for kind in kinds:
            types_list.extend(_JSON_TYPES[kind])
        allowed_types = tuple(types_list)
        type_err_msg = f"expected {' or '.join(kinds)}"

    has_enum = "enum" in schema
    enum_container: Any = None
    if has_enum:
        raw_enum = schema["enum"]
        enum_container = (
            frozenset(raw_enum) if all(type(x) is str for x in raw_enum) else tuple(raw_enum)
        )

    minimum = schema.get("minimum")
    maximum = schema.get("maximum")
    check_bounds = minimum is not None or maximum is not None

    one_of_validators = (
        tuple(_compile_schema(choice) for choice in schema["oneOf"]) if "oneOf" in schema else None
    )
    check_base64 = schema.get("contentEncoding") == "base64"

    required_g = frozenset(schema.get("required", ()))
    compiled_props_g = {k: _compile_schema(sub) for k, sub in schema.get("properties", {}).items()}
    additional_g = schema.get("additionalProperties", True)
    add_v_g = None if additional_g is True else _compile_schema(additional_g)

    min_items_g = schema.get("minItems")
    max_items_g = schema.get("maxItems")
    item_v_g = _compile_schema(schema["items"]) if "items" in schema else None

    def _v_general(value: Any) -> _ValidationFailure | None:
        if allowed_types is not None and type(value) not in allowed_types:
            return ([], type_err_msg)
        if has_enum and value not in enum_container:
            return ([], "value outside enum")
        if (
            check_bounds
            and type(value) in (int, float)
            and (
                (minimum is not None and value < minimum)
                or (maximum is not None and value > maximum)
            )
        ):
            return ([], "number outside bounds")
        if one_of_validators is not None:
            matches = 0
            for choice_v in one_of_validators:
                if choice_v(value) is None:
                    matches += 1
            if matches != 1:
                return ([], "expected exactly one schema alternative")
        if check_base64:
            try:
                base64.b64decode(value, validate=True)
            except binascii.Error, TypeError, ValueError:
                return ([], "invalid base64")
        if isinstance(value, dict):
            if required_g and not (required_g <= value.keys()):
                return ([], f"missing {', '.join(sorted(required_g - value.keys()))}")
            if compiled_props_g or add_v_g is not None:
                for key, item in value.items():
                    prop_v = compiled_props_g.get(key)
                    if prop_v is not None:
                        err = prop_v(item)
                        if err is not None:
                            err[0].append(f".{key}")
                            return err
                    elif add_v_g is not None:
                        err = add_v_g(item)
                        if err is not None:
                            err[0].append(".*")
                            return err
        elif isinstance(value, list):
            n = len(value)
            if (min_items_g is not None and n < min_items_g) or (
                max_items_g is not None and n > max_items_g
            ):
                return ([], "array length outside bounds")
            if item_v_g is not None:
                for index, item in enumerate(value):
                    err = item_v_g(item)
                    if err is not None:
                        err[0].append(f"[{index}]")
                        return err
        return None

    return _v_general


_COMPILED_SCHEMAS: dict[int, tuple[object, _Validator]] = {}
_COMPILED_SCHEMAS_LOCK = threading.Lock()


def _validator_for(schema: object) -> _Validator:
    key = id(schema)
    hit = _COMPILED_SCHEMAS.get(key)
    if hit is not None and hit[0] is schema:
        return hit[1]
    validator = _compile_schema(schema)
    with _COMPILED_SCHEMAS_LOCK:
        if len(_COMPILED_SCHEMAS) > 512:
            _COMPILED_SCHEMAS.clear()
        _COMPILED_SCHEMAS[key] = (schema, validator)
    return validator


def reply_schema_error(name: str, reply: bytes) -> str | None:
    """Check the emitted JSON and describe any schema violation without exposing values.

    Malformed JSON, an unknown op name, and nesting too deep to walk all
    answer as a violation string, never an exception: ``dispatch`` turns
    the returned text into the refusal, so a decode failure here would
    escape past that refusal as a crash.
    """
    try:
        schema = _response_schemas().get(name)
    except _ReplySchemaError as exc:  # a published schema the loader now refuses
        return str(exc)
    if schema is None:
        return f"$: unknown op {name!r}"
    try:
        decoded = msgspec.json.decode(reply)
    except RecursionError:
        return "$: nesting too deep"
    except ValueError:
        return "$: malformed JSON"
    try:
        err = _validator_for(schema)(decoded)
    except _ReplySchemaError as exc:
        return str(exc)
    except RecursionError:
        return "$: nesting too deep"
    if err is not None:
        parts, msg = err
        where = "$" + "".join(reversed(parts)) if parts else "$"
        return f"{where}: {msg}"
    return None


def _validate(schema: Any, value: Any, where: str) -> None:
    if schema is True:
        return
    if type(schema) is types.MappingProxyType:
        err = _validator_for(schema)(value)
        if err is not None:
            parts, msg = err
            loc = where + "".join(reversed(parts)) if parts else where
            raise _ReplySchemaError(f"{loc}: {msg}")
        return
    # Plain dicts (tests, tools) are checked here per node.
    if schema is False or not (isinstance(schema, dict) and not (schema.keys() - _SCHEMA_KEYWORDS)):
        raise _ReplySchemaError(f"{where}: unsupported or forbidden schema")
    if "type" in schema:
        kinds = schema["type"]
        if isinstance(kinds, str):
            kinds = [kinds]
        if not any(type(value) in _JSON_TYPES[kind] for kind in kinds):
            raise _ReplySchemaError(f"{where}: expected {' or '.join(kinds)}")
    if "enum" in schema and value not in schema["enum"]:
        raise _ReplySchemaError(f"{where}: value outside enum")
    if type(value) in (int, float) and not (
        schema.get("minimum", value) <= value <= schema.get("maximum", value)
    ):
        raise _ReplySchemaError(f"{where}: number outside bounds")
    if "oneOf" in schema:
        matches = 0
        for choice in schema["oneOf"]:
            try:
                _validate(choice, value, where)
            except _ReplySchemaError:
                continue
            matches += 1
        if matches != 1:
            raise _ReplySchemaError(f"{where}: expected exactly one schema alternative")
    if schema.get("contentEncoding") == "base64":
        try:
            base64.b64decode(value, validate=True)
        except binascii.Error, TypeError, ValueError:
            raise _ReplySchemaError(f"{where}: invalid base64") from None
    if isinstance(value, dict):
        missing = set(schema.get("required", ())) - value.keys()
        if missing:
            raise _ReplySchemaError(f"{where}: missing {', '.join(sorted(missing))}")
        properties = schema.get("properties", {})
        additional = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in properties:
                _validate(properties[key], item, f"{where}.{key}")
            elif additional is not True:
                _validate(additional, item, f"{where}.*")
    if isinstance(value, list):
        if not schema.get("minItems", 0) <= len(value) <= schema.get("maxItems", len(value)):
            raise _ReplySchemaError(f"{where}: array length outside bounds")
        if "items" in schema:
            for index, item in enumerate(value):
                _validate(schema["items"], item, f"{where}[{index}]")


class SkippedRecords(TypedDict):
    """The function records a project read left out because their source's address anchor
    names another function (``rebrew doctor`` lists them; ``rebrew intake`` repairs a
    generated stub), by ``MODULE.0xVA`` key; absent when the read left none out."""

    count: int
    #: at most ``rebrew.ops.MAX_SKIPPED_RECORD_KEYS``, in key order
    keys: list[str]
    #: ``count`` is past the bound and ``keys`` holds its first keys
    truncated: bool


#: Why a compile has no verdict (status ``NOT_RUN``): the kind of the recompile
#: client's failure (``rebrew.compiler.recompile_client.RecompileErrorKind``), the code
#: of a compiler that is not offered (``CompilerNotOffered.error_code``), or
#: ``toolchain_not_run`` for a local toolchain that gave none (a ``ToolchainError``).
#: Derived from ``RecompileErrorKind`` so a new client kind cannot be missing here
#: and make :func:`rebrew.ops.core.not_run_reason` fail an otherwise valid verdict.
NotRunReason = (
    RecompileErrorKind
    | Literal["compiler_withdrawn", "compiler_not_installed", "toolchain_not_run"]
)


class RemoteCompile(TypedDict):
    """What an op's recompile calls cost (``rebrew.compiler.compile.RemoteCompiles.totals``)."""

    count: int
    billed_undelivered: int
    unsettled: int
    wait_ms: int


class RefusalReply(TypedDict):
    """The JSON body returned when a dispatch call is refused."""

    error: str
    detail: str
    status: int
    file: NotRequired[
        Annotated[str, {"maxLength": SOURCE_FILE_MAX_CHARS, "pattern": SOURCE_FILE_PATTERN}]
    ]
    line: NotRequired[Annotated[int, {"minimum": 1}]]
    remote_compile: NotRequired[
        Annotated[
            RemoteCompile,
            {
                "description": "Every refusal of an op that can compile carries these totals, "
                "with four zeros if it made no remote compile calls. Other ops omit this member."
            },
        ]
    ]


class ByteMismatch(TypedDict):
    """One byte of the compiled object that differs from the target."""

    offset: int
    target: str
    got: str


class NotRunError(TypedDict, total=False):
    """A ``NOT_RUN`` verdict's error (``RebrewError.to_dict``) without its message."""

    type: str
    retryable: bool
    kind: str | None
    name: str | None
    status_code: int | None
    group: str | None
    error_code: str | None
    retry_after: float | None
    cost: Literal["billed", "free", "unknown"]
    then: Literal["download", "verdict", "final", "wait", "retry", "new_key", "new_key_wait"]


class FileDigest(TypedDict):
    """A file named by its path relative to the project, and its SHA-256."""

    path: str
    sha256: str


#: An execution pin's state (recompile ``ExecutionProvenance.status`` and ``release_status``).
PinStatus = Literal["admitted", "unavailable"]


class ExecutionProvenance(TypedDict):
    """The pin a remote compile ran under, as recompile answers it: its
    ``recompile.models.ExecutionProvenance``, every member always present (the same in
    recompile 12.0.0 to 15.0.0; ``tests/fixtures/recompile/execution-provenance.json``)."""

    status: PinStatus
    kind: Literal["image", "native", "registry", "none"]
    runner: str
    digest: str | None
    display_tag: str | None
    entrypoint: str | None
    profile_id: str | None
    catalog_digest: str | None
    release_digest: str | None
    release_status: PinStatus


class CompileRecord(TypedDict, total=False):
    """What a remote compile ran with (``CompareResult.remote_compile``)."""

    flags: Required[list[str]]
    #: The service's execution provenance; null for a compile no service ran.
    execution: Required[ExecutionProvenance | None]
    source_dir: str
    includes: list[FileDigest]


class LogicalDocument(TypedDict):
    """A metadata settings document by its path and its logical digest."""

    path: str
    logical_sha256: str


class CompileInputs(TypedDict):
    """The files and documents a candidate's verdict was compiled from."""

    files: list[FileDigest]
    documents: list[LogicalDocument]


class GradedCounts(TypedDict):
    """Pair and relocation-operand counts behind ``graded_similarity`` (``rebrew.compare.alignment.grade_instructions``)."""

    level_pairs: list[int]
    symbol_conflicts: int
    resolved_operands: int
    unresolved_operands: int


class RelocationBinding(TypedDict, total=False):
    """One relocated operand and what binds it (``rebrew.compare.coff_reloc.relocation_binding_evidence``).

    A row read back from the verify cache lacks the members the cache stores as null.
    """

    offset: Required[int]
    symbol: Required[str]
    kind: str
    typed: bool
    status: Literal[
        "IGNORED",
        "OUT_OF_EXTENT",
        "UNSUPPORTED",
        "IAT_POLICY",
        "UNRESOLVED",
        "AMBIGUOUS",
        "VALIDATED",
        "CONFLICT",
    ]
    addend: int
    bound_va: int | None
    byte_order: str
    expected_value: int
    native_value: int


class OperandSpan(TypedDict, total=False):
    start: Required[int]
    end: Required[int]
    kind: Required[Literal["register", "immediate"]]
    value: Required[int]
    # set when the paired instruction's operand differs
    changed: bool


class ListedInstruction(TypedDict, total=False):
    offset: Required[int]
    bytes: Required[str]
    mnemonic: Required[str]
    operands: Required[str]
    spans: Required[list[OperandSpan]]
    # the rebuilt side: the relocation symbols inside the instruction
    symbols: list[str]


class ComparisonRow(TypedDict, total=False):
    op: Required[Literal["equal", "replace", "insert", "delete"]]
    left: Required[int | None]
    right: Required[int | None]
    reloc: bool


class InstructionComparison(TypedDict):
    """``rebrew.compare.instruction_diff.instruction_diff``: the original and rebuilt listings paired."""

    max_bytes: int
    truncated: bool
    original: list[ListedInstruction]
    rebuilt: list[ListedInstruction]
    rows: list[ComparisonRow]


class VerifyRow(TypedDict, total=False):
    """One function's row of ``rebrew verify --json`` (``rebrew.verify.cache.RESULT_FIELDS`` and the
    report-only members)."""

    va: Required[str]
    name: Required[str]
    symbol: Required[str]
    module: Required[str]
    filepath: Required[str]
    size: Required[int]
    status: Required[str]
    message: str
    passed: bool
    match_percent: float
    delta: int
    match_count: int | None
    total: int | None
    obj_size: int | None
    reloc_count: int | None
    diff_lines: int | None
    similarity: float | None
    reg_delta: int | None
    effective_match: bool
    context_hash: str | None
    relocation_bindings: list[RelocationBinding]
    source: str | None
    compile: CompileRecord | None
    instructions: InstructionComparison
    graded_similarity: float
    graded: GradedCounts
    target_instructions: int
    candidate_instructions: int
    error: NotRunError
    not_run_reason: NotRunReason


class LibraryProviders(TypedDict):
    """How many library functions each kind of provider supplies."""

    compiled: int
    prebuilt: int
    unresolved: int


class VerifySummary(TypedDict):
    """``rebrew verify``'s counts."""

    total: int
    passed: int
    failed: int
    exact: int
    reloc: int
    stub: int
    matching: int
    size_mismatch: int
    compile_error: int
    not_run: int
    missing_file: int
    byte_matched: int
    library_passed: int
    library_total: int
    library_providers: LibraryProviders
    library_excluded: int
    orphans_pruned: int
    inventory_count: int


class SizeFix(TypedDict, total=False):
    """An annotation size that differs from the binary's, or is missing."""

    va: Required[str]
    annotation_size: Required[int]
    binary_size: Required[int]
    name: Required[str]
    module: Required[str]
    status: str


class DuplicateVa(TypedDict):
    """A VA two sources claim: the one kept and the one dropped."""

    va: str
    kept: str
    dropped: str


class LibraryProvider(TypedDict, total=False):
    """Who supplies one library function (``function_providers.resolve_library_providers``)."""

    va: Required[str]
    name: Required[str]
    provider: Required[Literal["compiled", "prebuilt", "unresolved"]]
    file: str
    symbol: str
    library: str
    member: str


class SpliceMismatch(TypedDict):
    """A function ``rebrew build round-trip`` could not splice, and why."""

    symbol: str
    va: str
    status: str
    reason: str
    detail: str | None


class HeaderParity(TypedDict):
    """One PE header field of the original and the rebuilt image."""

    field: str
    original: int | None
    reasm: int | None
    match: bool
    configured: int | None


class ByteCoverage(TypedDict):
    """How much of ``.text`` the rebuilt image splices, proves, or passes through."""

    text_size: int
    spliced_bytes: int
    proven_bytes: int
    passthrough_bytes: int
    spliced_pct: float
    passthrough_pct: float


class VerifyFunctionReply(TypedDict, total=False):
    """``rebrew.verify_function``: the ``rebrew test --json`` result of one source."""

    source: Required[str]
    symbol: Required[str]
    va: Required[str]
    size: Required[int]
    status: Required[str]
    match_count: Required[int]
    total: Required[int]
    reloc_count: Required[int]
    obj_size: Required[int]
    context_hash: Required[str | None]
    mismatches: Required[list[ByteMismatch]]
    compile: Required[CompileRecord | None]
    remote_compile: Required[RemoteCompile]
    not_run_reason: NotRunReason
    error: NotRunError
    relocation_bindings: list[RelocationBinding]
    aligned_pairs: int
    target_instructions: int
    candidate_instructions: int
    hunks: int
    similarity: float
    graded_similarity: float
    graded: GradedCounts
    cfg_similarity: float
    instructions: InstructionComparison
    compile_inputs: CompileInputs
    verdict_valid: bool
    skipped_records: SkippedRecords


class TargetReportReply(TypedDict, total=False):
    """``rebrew.verify_target`` (``rebrew verify --json``) and ``rebrew.build``'s report members.

    ``results`` rows of status ``NOT_RUN`` carry ``not_run_reason`` in place of
    the compile client's message.  The commands' ``binary`` (the target's path)
    and ``out`` (where the rebuilt image was written) are not declared: a path of
    the engine's host never leaves it, and no consumer reads either.
    """

    remote_compile: Required[RemoteCompile]
    # rebrew verify --json
    schema_version: int
    provenance: str
    timestamp: str
    target: str
    context_hash: str | None
    dry_run: bool
    summary: VerifySummary
    size_divergences: list[SizeFix]
    missing_sizes: list[SizeFix]
    duplicate_vas: list[DuplicateVa]
    results: list[VerifyRow]
    libraries: list[LibraryProvider]
    functions_checked: bool
    raw_link_status_suppressed: bool
    sizes_fixed: int
    sizes_protected: list[SizeFix]
    skipped: bool
    reason: str
    arch: str
    # rebrew build round-trip --json
    sha256_original: str
    sha256_reasm: str
    match: bool
    strict_catalog: bool
    spliced: int
    skipped_proven: int
    skipped_other: int
    skipped_catalog: list[SpliceMismatch]
    mismatches: list[SpliceMismatch]
    reason_counts: dict[str, int]
    header_parity: list[HeaderParity]
    byte_coverage: ByteCoverage


class BuildReply(TargetReportReply, total=False):
    """``rebrew.build``'s report: :class:`TargetReportReply` plus ``skipped_records``."""

    skipped_records: SkippedRecords


class LibraryCandidate(TypedDict):
    va: str
    name: str
    module: Annotated[
        str,
        {
            "description": "The library, when exactly one is in modules; empty when several "
            "are, and then it names no library."
        },
    ]
    kind: Literal["crt", "flirt", "import"]
    confidence: float
    modules: Annotated[
        list[str],
        {
            "description": "Sorted, at most 8. For a flirt candidate: the libraries whose "
            "signature sets DECLARE its first real name, not the libraries whose pattern "
            "matched at this address. For crt and import candidates: the one library their "
            "evidence names.",
            "maxItems": 8,
        },
    ]
    more_modules: Annotated[
        int, {"description": "How many more libraries declare the name than modules lists."}
    ]
    names: NotRequired[list[str]]
    #: CRT source reference (``file:line``) for a crt candidate; absent otherwise
    source_ref: NotRequired[str]
    #: key of the file whose architecture the index does not state; the flag is then true
    signature_file: NotRequired[str]
    architecture_not_stated: NotRequired[bool]


class IdentifyLibraryReply(TypedDict):
    sigs_written: int
    identified: int
    already_annotated: int
    to_write: int
    written: int
    #: distinct code addresses where a FLIRT hit was skipped as zero fill (an all-zero lead)
    skipped_zero_fill: int
    #: sibling-pattern hits repeating a name matched within the preceding 32 bytes
    skipped_same_name_overlap: int
    #: signature files with no indexed architecture, excluded by default
    skipped_unknown_architecture: int
    candidates: list[LibraryCandidate]
    unreadable_signatures: list[str]
    skipped_records: NotRequired[SkippedRecords]


class CoverageSummary(TypedDict):
    total_functions: int
    matched_functions: int
    total_code: int
    matched_code: int
    fuzzy_match_percent: float
    units: int
    # trusted coverage only: the library account
    original_code: NotRequired[int]
    library_functions: NotRequired[int]
    library_code: NotRequired[int]
    library_verified_functions: NotRequired[int]
    library_verified_code: NotRequired[int]


class CoverageMeasures(TypedDict):
    fuzzy_match_percent: float
    total_code: int
    matched_code: int
    matched_code_percent: float
    total_data: int
    matched_data: int
    matched_data_percent: float
    total_functions: int
    matched_functions: int
    matched_functions_percent: float
    complete_code: int
    complete_code_percent: float
    complete_data: int
    complete_data_percent: float
    total_units: int
    complete_units: int
    original_code: NotRequired[int]
    library_functions: NotRequired[int]
    library_code: NotRequired[int]
    library_verified_functions: NotRequired[int]
    library_verified_code: NotRequired[int]


class CoverageUnitMeasures(TypedDict):
    total_code: int
    matched_code: int
    fuzzy_match_percent: float
    total_functions: int
    matched_functions: int


class CoverageFunction(TypedDict):
    name: str
    size: int
    fuzzy_match_percent: float
    address: int


class CoverageUnit(TypedDict):
    name: str
    measures: CoverageUnitMeasures
    functions: list[CoverageFunction]


class CoverageDocument(TypedDict):
    """objdiff's ``report.json``, version 2, as ``rebrew coverage report --decomp-dev`` writes it."""

    version: int
    measures: CoverageMeasures
    units: list[CoverageUnit]


class CoverageReportReply(TypedDict):
    summary: CoverageSummary
    report: CoverageDocument
    skipped_records: NotRequired[SkippedRecords]


class CfgBlock(TypedDict):
    va: str
    size: int
    instruction_count: int
    first: str
    last: str


CfgEdge = TypedDict(
    "CfgEdge",
    {
        "from": str,
        "to": str,
        "back_edge": bool,
        "kind": Literal["taken", "not_taken", "unconditional", "switch"],
    },
)


class ControlFlowGraphReply(TypedDict):
    va: str
    size: int
    block_count: int
    block_total: int
    block_cap: int
    truncated: bool
    note: str | None
    blocks: list[CfgBlock]
    edges: list[CfgEdge]


class Xref(TypedDict):
    kind: str
    from_va: int
    instruction: str | None


class XrefsReply(TypedDict):
    target: int
    import_name: str | None
    count: int
    refs: list[Xref]


class DescribeCaller(TypedDict):
    from_va: int
    name: str


class DescribeCallee(TypedDict):
    to_va: int
    name: str | None
    kind: str


class DescribeString(TypedDict):
    va: int
    text: str


class DescribeGlobal(TypedDict):
    va: int
    kind: str


class DescribeImport(TypedDict):
    slot: int
    name: str


class DescribeUnreadSection(TypedDict):
    """A dossier section whose computation raised; the section itself is null."""

    section: Literal["callers", "callees", "strings", "globals", "imports"]
    reason: Literal["scan-failed"]


class DescribeReply(TypedDict):
    """A null section is named in ``unread``."""

    va: int
    name: str
    status: str | None
    size: int | None
    cflags: str | None
    pattern: str | None
    convention: str | None
    callers: list[DescribeCaller] | None
    callees: list[DescribeCallee] | None
    strings: list[DescribeString] | None
    globals: list[DescribeGlobal] | None
    imports: list[DescribeImport] | None
    unread: list[DescribeUnreadSection]
    skipped_records: NotRequired[SkippedRecords]


class RecoveredStruct(TypedDict):
    name: str
    anonymous: bool
    new: bool
    definition: str
    offsets: list[str]
    evidence: int
    # anonymous structs only
    semantic: NotRequired[bool]
    var: NotRequired[str]
    va: NotRequired[int]
    functions: NotRequired[int]


class StructsReply(TypedDict, total=False):
    # 0 when no function was selected, which answers no other count
    functions: int
    decompiled: int
    skipped: int
    structs: Required[list[RecoveredStruct]]
    skipped_records: SkippedRecords


class ImportEntry(TypedDict):
    dll: str
    name: str
    iat_va: str
    ordinal: int | None
    hint_name_rva: str | None


class ImportStub(TypedDict):
    va: str
    name: str


class ImportsReply(TypedDict):
    # Unpaged import total; the CLI may page ``imports`` while this stays full.
    count: int
    imports: list[ImportEntry]
    stubs: list[ImportStub]


class StringXref(TypedDict):
    kind: str
    from_va: int


class FoundString(TypedDict):
    va: int
    section: str
    kind: str
    size: int
    text: str
    xrefs: list[StringXref]


class StringsReply(TypedDict):
    count: int
    strings: list[FoundString]


class SectionEntropy(TypedDict):
    name: str
    va: int
    vsize: int
    raw_size: int
    entropy: float | None


class FingerprintReply(TypedDict):
    md5: str
    sha1: str
    sha256: str
    sha512: str
    sha3_224: str
    sha3_256: str
    sha3_384: str
    sha3_512: str
    crc32: str
    format: str | None
    arch: str | None
    size: int
    imphash: str | None
    export_hash: str | None
    rich_header_hash: str | None
    section_entropies: list[SectionEntropy]
    # only when the hash's backend is installed
    tlsh: NotRequired[str | None]
    ssdeep: NotRequired[str | None]


class Vtordisp(TypedDict):
    va: str
    target: str
    disp: int
    addend: int
    size: int


class FloatConst(TypedDict):
    va: str
    size: int
    value: str


class MetaSection(TypedDict):
    name: str
    va: str
    size: int
    file_offset: int
    raw_size: int


class BinaryMeta(TypedDict):
    format: str
    image_base: int
    text_va: int
    text_size: int
    sections: list[MetaSection]


class DossierToolchain(TypedDict):
    family: str
    version_hint: str
    confidence: str
    detected_by: str
    flags: list[str]
    opt_level: str | None
    evidence: list[str]


class TopString(TypedDict):
    va: str
    size: int
    kind: str
    section: str
    refs: int
    text: str


class StringCensus(TypedDict):
    count: int
    top: list[TopString]


class DllCount(TypedDict):
    dll: str
    count: int


class DossierImport(TypedDict):
    dll: str
    name: str
    iat_va: str


class ImportSummary(TypedDict):
    count: int
    dlls: list[DllCount]
    iat_stubs: int
    entries: list[DossierImport]


class ReferenceProfile(TypedDict):
    total: int
    by_kind: dict[str, int]


class FarCall(TypedDict):
    selector: str
    offset: str
    count: int
    segment: int | None


class FunctionCoverage(TypedDict):
    total: int
    covered: int
    total_bytes: int


class NearMatch(TypedDict):
    va: str
    blocker: str


class DispatchTable(TypedDict):
    va: str
    section: str
    entries: int
    resolved: int


class FlirtSignatureMatch(TypedDict):
    va: str
    size: int
    name: str
    names: NotRequired[list[str]]
    #: key of the file whose architecture the index does not state; the flag is then true
    signature_file: NotRequired[str]
    architecture_not_stated: NotRequired[bool]


class FlirtSection(TypedDict):
    signature_count: int
    #: unreported zero-fill hits (first 16 probe bytes all zero)
    skipped_zero_fill: int
    #: sibling-pattern hits repeating a name matched within the preceding 32 bytes
    skipped_same_name_overlap: int
    #: signature files with no indexed architecture, excluded by default
    skipped_unknown_architecture: int
    matches: list[FlirtSignatureMatch]


class UnreadSection(TypedDict):
    """A dossier section whose scan raised; the section itself is null."""

    section: Literal[
        "toolchain",
        "strings",
        "imports",
        "references",
        "far_calls",
        "functions",
        "near_match",
        "dispatch_tables",
        "vtordisp",
        "float_consts",
        "flirt",
    ]
    reason: Literal["scan-failed"]


class AnalyzeReply(TypedDict):
    """The standalone dossier.  A null section ``unread`` does not name does not apply."""

    meta: BinaryMeta
    toolchain: DossierToolchain | None
    strings: StringCensus | None
    imports: ImportSummary | None
    references: ReferenceProfile | None
    far_calls: list[FarCall] | None
    functions: FunctionCoverage | None
    near_match: list[NearMatch] | None
    dispatch_tables: list[DispatchTable] | None
    vtordisp: list[Vtordisp] | None
    float_consts: list[FloatConst] | None
    flirt: FlirtSection | None
    unread: list[UnreadSection]


class CryptoFinding(TypedDict):
    kind: Literal["constant", "import", "name"]
    name: str
    confidence: Literal["high", "medium"]
    # a constant's place
    va: NotRequired[int]
    section: NotRequired[str]
    # an import's or a name's match
    detail: NotRequired[str]


class CryptoConfidence(TypedDict):
    high: int
    medium: int


class CryptoScanReply(TypedDict):
    findings: list[CryptoFinding]
    count: int
    by_confidence: CryptoConfidence


class ImageSection(TypedDict):
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    raw_offset: int
    entropy: float | None
    characteristics_value: int
    characteristics: list[str]
    read: bool
    write: bool
    execute: bool


class SecurityFlags(TypedDict):
    """The DllCharacteristics mitigations and the load configuration's GS and SafeSEH."""

    dll_characteristics: int
    aslr: bool
    nx: bool
    cfg: bool
    gs: bool
    safe_seh: bool
    seh: bool
    high_entropy_va: bool
    force_integrity: bool
    isolation: bool
    certificate_table: bool


class SecurityItem(TypedDict):
    """One mitigation; ``enabled`` and ``flag`` are null when the image does not state it."""

    enabled: bool | None
    flag: int | None
    flag_name: str


class SecurityChecklist(TypedDict):
    aslr: SecurityItem
    dep: SecurityItem
    cfg: SecurityItem
    driver_model: SecurityItem
    app_container: SecurityItem
    terminal_server_aware: SecurityItem
    image_isolation: SecurityItem
    code_integrity: SecurityItem
    high_entropy: SecurityItem
    seh: SecurityItem
    bound_image: SecurityItem


class SecurityScore(TypedDict):
    enabled: int
    total: int


class PeExport(TypedDict):
    name: str
    va: int | None
    ordinal: int | None
    forwarder: str | None


class Authenticode(TypedDict):
    present: bool
    signature_count: int
    signers: list[str]


class DebugEntry(TypedDict, total=False):
    type: Required[str]
    # CodeView, when the image carries them
    pdb_path: str
    guid: str
    age: int


class RichEntry(TypedDict):
    id: int
    build_id: int
    count: int


class RichHeader(TypedDict, total=False):
    present: Required[bool]
    # when the header was parsed
    key: int
    entries: list[RichEntry]


class Presence(TypedDict):
    tls_directory: bool
    load_config: bool
    resources: bool
    relocations: bool
    exports: bool
    imports: bool


class DirectoryCounts(TypedDict):
    exports: int
    imports: int
    import_dlls: int
    relocations: int


class DelayImport(TypedDict):
    dll: str
    name: str | None
    ordinal: int | None
    va: int


class VersionInfo(TypedDict, total=False):
    company_name: str
    product_name: str
    file_version: str
    original_filename: str


class NeSegment(TypedDict):
    index: int
    file_offset: int
    size: int
    min_allocation: int
    flags: int
    kind: Literal["code", "data"]
    iterated: bool


class PeInfoReply(TypedDict, total=False):
    """The header facts of one image; which members it carries depends on ``format``."""

    format: Required[Literal["pe", "ne", "mz", "elf", "macho"]]
    arch: Required[str]
    bits: Required[int | None]
    image_base: Required[int | None]
    entry_point: Required[int]
    size: Required[int]
    # PE, ELF and Mach-O
    entry_bytes: str | None
    note: str
    sections: list[ImageSection]
    # PE
    type: str
    subsystem: str
    timestamp: int
    timestamp_iso: str
    checksum: int
    export_timestamp: int | None
    security_flags: SecurityFlags
    security: SecurityChecklist
    security_score: SecurityScore
    flags_summary: list[str]
    exports: list[PeExport]
    export_count: int
    resource_count: int
    authenticode: Authenticode
    debug: list[DebugEntry]
    rich_header: RichHeader
    presence: Presence
    counts: DirectoryCounts
    delay_imports: list[DelayImport] | None
    tls_callbacks: list[int] | None
    safe_seh_handlers: list[int] | None
    cfg_targets: list[int] | None
    version_info: VersionInfo | None
    # MZ and NE
    dos_stub_size: int
    # MZ
    code_size: int
    # NE
    module_name: str | None
    description: str | None
    target_os: str
    entry_address: str | None
    entry_segment: int
    entry_offset: int
    segment_count: int
    segments: list[NeSegment]
    imported_modules: list[str]


class FlirtMatch(TypedDict):
    va: str
    size: int
    names: list[str]


class FlirtAmbiguousMatch(TypedDict):
    va: str
    size: int
    names: list[str]
    more: bool


class ReferenceFlirtReply(TypedDict):
    signature_count: int
    text_size: int
    min_size: int
    match_count: int
    skipped_ambiguous: int
    #: unreported zero-fill hits (first 16 probe bytes all zero)
    skipped_zero_fill: int
    #: sibling-pattern hits repeating a name matched within the preceding 32 bytes
    skipped_same_name_overlap: int
    matches: list[FlirtMatch]
    ambiguous_matches: list[FlirtAmbiguousMatch]
    # code sections smaller than a match window
    warning: NotRequired[str]


#: A security finding's severity and confidence; the dispatch schema writes its values
#: from ``rebrew.security_scan.SEVERITY_ORDER`` (``tools/gen_dispatch_schema.py``).
Level = Literal["high", "medium", "low"]


class SecurityFinding(TypedDict):
    rule: str
    cwe: str
    severity: Level
    confidence: Level
    file: str
    line: int
    function: str
    snippet: str
    message: str


class SecuritySeverities(TypedDict):
    high: int
    medium: int
    low: int


class SecurityScanReply(TypedDict):
    #: the reversed sources' directory, relative to the project
    root: str
    files_scanned: int
    findings: list[SecurityFinding]
    count: int
    by_severity: SecuritySeverities


class StructuralSimilarity(TypedDict):
    """``rebrew.matcher.core.StructuralSimilarity`` of the best candidate against the target."""

    total_insns: int
    exact: int
    reloc_only: int
    register_only: int
    structural: int
    mnemonic_match_ratio: float
    structural_ratio: float
    flag_sensitive: bool


class FlagSearchRow(TypedDict, total=False):
    # flag sweep
    score: float
    flags: str
    exact: bool
    # toolchain sweep
    toolchain: str
    matched: bool
    bytes: str
    # toolchain and flag sweep: score, flags and exact as a flag sweep's
    best_score: float | None


class FlagSearchReply(TypedDict, total=False):
    """``rebrew match flags`` or ``match toolchains``: a count, a flag sweep or a toolchain sweep."""

    remote_compile: Required[RemoteCompile]
    # count_only
    candidates: int
    # flag sweep
    symbol: str
    mode: str
    tier: str
    best_score: float | None
    best_flags: str | None
    exact: bool
    structural_similarity: StructuralSimilarity
    # flag sweep and toolchain sweeps
    results: list[FlagSearchRow]
    # toolchain sweeps
    sweep: str
    best: str | None
    not_installed: list[str]
    skipped_records: SkippedRecords


class LibraryOwner(TypedDict, total=False):
    """Which library a global belongs to, from the link map and its archives."""

    symbol: Required[str]
    library: Required[str]
    member: Required[str]
    map_hash: Required[str]
    evidence: Required[Literal["link-map", "link-map+archive", "link-map+archive-symbol"]]
    # link-map: where the map places it
    linked_va: str
    # link-map+archive: the selected COMMON-defining archive member;
    # link-map+archive-symbol: the archive the symbol was found in
    archive_hash: str


class GlobalVariable(TypedDict):
    name: str
    type: str
    va: NotRequired[str]
    section: NotRequired[str]
    declared_in: list[str]
    defined_in: list[str]
    referenced_in: list[str]
    library_owners: list[LibraryOwner]
    storage_kind: str
    size: int | None
    backing: str
    link_symbol: str
    generated_owners: list[str]
    annotated: bool
    #: Set for a global bound to a stored data row: the row's module.
    module: NotRequired[str]
    #: The bound source declaration's text, when one was found.
    declaration: NotRequired[str]
    conflict: NotRequired[bool]


class DataSummary(TypedDict):
    total: int
    annotated: int
    unannotated: int
    data_entries: int
    conflicts: int
    multiple_definitions: int
    library_owned: int


class DataSection(TypedDict):
    va: str
    size: int


class DataAnnotation(TypedDict):
    """A data binding (``rebrew.data.scan.scan_data_annotations``)."""

    va: str
    name: str
    size: int
    section: str
    note: str
    filepath: str


class TypeConflict(TypedDict):
    name: str
    #: each declared type and the files declaring it
    types: dict[str, list[str]]


class DataListUnreadSection(TypedDict):
    """The binary's sections were not read (it is missing or could not be parsed); ``sections`` is null."""

    section: Literal["sections"]
    reason: Literal["scan-failed", "missing"]


class DataListReply(TypedDict):
    globals: dict[str, GlobalVariable]
    data_annotations: list[DataAnnotation]
    type_conflicts: list[TypeConflict]
    summary: DataSummary
    sections: dict[str, DataSection] | None
    unread: list[DataListUnreadSection]
    # Pagination for the globals page: count is the unpaged total; limit is
    # null when the CLI omitted --limit (full inventory).
    count: int
    offset: int
    limit: int | None
    truncated: bool
    # Clispec collection envelope mirroring the paged globals; absent on the
    # --summary view, which replaces summary and skips paging.
    items: NotRequired[list[GlobalVariable]]
    total: NotRequired[int]
    skipped_records: NotRequired[SkippedRecords]


class DataSetRow(TypedDict, total=False):
    va: Required[str]
    module: Required[str]
    # the fields the call set
    name: str
    type: str
    section: str
    kind: str
    note: str
    storage_kind: str
    backing: str
    link_symbol: str
    file: str
    size: int


class DataSetReply(TypedDict):
    dry_run: bool
    input_digest: str
    changed: int
    set: list[DataSetRow]


class ReleaseReply(TypedDict):
    release: str
    schema_sha256: str


#: An offset or address a splat config gives: the parser refuses any other value (400).
type SplatOffset = Annotated[int, {"minimum": 0, "maximum": SPLAT_MAX_INT}]


class SplatSubsegment(TypedDict):
    rom_start: SplatOffset
    kind: str
    name: str


class SplatSegment(TypedDict):
    name: str
    kind: str
    rom_start: SplatOffset | None
    rom_end: SplatOffset | None
    vram: SplatOffset | None
    bss_size: SplatOffset | None
    subsegments: list[SplatSubsegment]


class SplatIgnored(TypedDict):
    key: str
    reason: str


class SplatParseReply(TypedDict):
    platform: str
    compiler: str
    basename: str
    target_path: str | None
    elf_path: str | None
    rom_end: SplatOffset | None
    segments: list[SplatSegment]
    symbol_addrs_paths: list[str]
    undefined_funcs_auto_path: str | None
    undefined_syms_auto_path: str | None
    ignored: list[SplatIgnored]


class SecuritySnapshotReply(TypedDict):
    result: SecurityScanReply
    source_revision: str
    source_snapshot_sha256: str
    generation: str
    analysis_manifest_sha256: str


#: What a report page carries that a reader may be refused.  Single owner:
#: ``rebrew.coverage.site_data.SiteDataKind`` (imported lazily above); this name
#: stays for the dispatch schema, which writes its values from
#: ``rebrew.coverage.site_data.SITE_DATA_KINDS``.


class ReportSummary(TypedDict):
    total_functions: int
    covered_functions: int
    coverage_pct: float
    matched_pct: float
    byte_coverage_pct: float
    status_counts: dict[str, int]


class ManifestEntry(TypedDict):
    path: str
    size: int
    digest: str
    kinds: Annotated[list[SiteDataKind], {"minItems": 1}]


class ReportReply(TypedDict, total=False):
    out: Required[str]
    pages: Required[list[str]]
    summary: Required[ReportSummary]
    # a site rendered in place: each file's kinds, by file
    kinds: dict[str, list[SiteDataKind]]
    # a retained report: each file the site holds
    manifest: list[ManifestEntry]
    skipped_records: SkippedRecords


class AppliedFile(TypedDict):
    """A file the apply changed, by its project path, with its bytes in base64."""

    path: str
    size: int
    digest: str
    data: str


class PublishedMetadata(TypedDict):
    files: list[FileDigest]
    documents: list[LogicalDocument]


class AppliedVerdict(TypedDict, total=False):
    """The applied candidate's ``rebrew test --json`` verdict, EXACT or RELOC (any other is
    refused): the members of :class:`VerifyFunctionReply` but ``remote_compile``, which the
    apply reply carries beside it, and the not-run ones, which a byte match never has."""

    source: Required[str]
    symbol: Required[str]
    va: Required[str]
    size: Required[int]
    status: Required[str]
    match_count: Required[int]
    total: Required[int]
    reloc_count: Required[int]
    obj_size: Required[int]
    context_hash: Required[str | None]
    mismatches: Required[list[ByteMismatch]]
    compile: Required[CompileRecord | None]
    relocation_bindings: list[RelocationBinding]
    aligned_pairs: int
    target_instructions: int
    candidate_instructions: int
    hunks: int
    similarity: float
    graded_similarity: float
    graded: GradedCounts
    cfg_similarity: float
    instructions: InstructionComparison
    compile_inputs: CompileInputs
    verdict_valid: bool


class ApplyCandidateReply(TypedDict):
    result: AppliedVerdict
    files: list[AppliedFile]
    metadata: PublishedMetadata
    attested_registry_digest: str
    remote_compile: RemoteCompile
    skipped_records: NotRequired[SkippedRecords]


class RenameEdit(TypedDict):
    line: int
    column: int
    role: str


class RenamedFile(TypedDict):
    file: str
    edits: list[RenameEdit]


class RenamedRow(TypedDict):
    store: Literal["function", "data"]
    module: str
    va: str
    #: the row's fields before and after, as the metadata store holds them
    old: dict[str, Any]
    new: dict[str, Any]


class ReferenceOwner(TypedDict):
    file: str
    owner: str


class PendingOwner(TypedDict):
    file: str
    identity: str


class RenameResult(TypedDict, total=False):
    """``rebrew source rename --json``: the plan and what it changed."""

    kind: Required[str]
    old_name: Required[str]
    new_name: Required[str]
    files: Required[list[RenamedFile]]
    rows: Required[list[RenamedRow]]
    move: Required[list[str] | None]
    notes: Required[list[str]]
    files_updated: Required[int]
    changed: bool
    dry_run: Required[bool]
    # a plan read against the files it hashed: each file's digest, by project path
    input_digest: str
    input_hashes: dict[str, str]
    reference_owners: list[ReferenceOwner]
    preserved_references: list[str]
    pending_owners: list[PendingOwner]
    # a function or data rename: the identity renamed
    module: str | None
    va: str | None
    new_symbol: str


class SplitFile(TypedDict):
    source: str
    va: str
    symbol: str
    output: str
    retargeted: list[str]


class SplitResult(TypedDict):
    """``rebrew source split --json --dry-run``; ``source`` and ``output_dir`` are project paths."""

    source: str
    output_dir: str
    count: int
    dry_run: bool
    files: list[SplitFile]
    #: Present (true) when a rerun found the split already applied and wrote nothing.
    already_split: NotRequired[bool]


class ToleratedInclude(TypedDict):
    target: str
    context: str
    missing: list[str]


class MergeResult(TypedDict, total=False):
    """``rebrew source merge --json --dry-run``; ``output`` is the request's project path."""

    output: Required[str]
    count: Required[int]
    input_count: Required[int]
    dry_run: Required[bool]
    deleted: Required[bool]
    consolidated: Required[bool]
    inputs: Required[list[str]]
    vas: Required[list[str]]
    extern_dropped: Required[list[str]]
    extern_conflicts: Required[dict[str, list[str]]]
    retargeted: Required[list[str]]
    # a guarded interleave: the merged text and what the plan read
    merged_source: str
    guarded_interleave: bool
    input_digest: str
    accepted_unresolved_includes: list[str]
    tolerated_unresolved_includes: list[ToleratedInclude]


class VariantSearch(TypedDict, total=False):
    """``rebrew match run --json``: the search's outcome; ``source`` is the request's."""

    source: Required[str]
    symbol: Required[str]
    mode: Required[Literal["ga"]]
    generations: Required[int]
    pop_size: Required[int]
    best_score: Required[float | None]
    exact: Required[bool]
    elapsed_sec: Required[float]
    stagnant_gens: Required[int]
    restarts: Required[int]
    seed: Required[int]
    # when the search kept a best candidate: its text and SHA-256
    best_source: str
    best_source_sha256: str


class VariantCount(TypedDict):
    """``count_only``: the compiles the search would make."""

    candidates: int


class DecompmePreview(TypedDict):
    """``rebrew export decompme --json --dry-run``; ``source_file`` is the request's."""

    dry_run: bool
    compiler: str
    platform: str
    flags: str
    context: str
    context_sha256: str
    source_file: str
    va: str
    target_obj_bytes: int


class DecompmeScratch(TypedDict):
    """``rebrew export decompme --json``: the uploaded (or reused) decomp.me scratch."""

    slug: str
    claim_token: str
    url: str
    compiler: str
    platform: str
    reused: bool


#: The result of each retained source operation, by operation, ``variants`` with
#: ``count_only`` and ``decompme`` with ``dry_run`` by their own key; the op
#: projects the operation's result onto its declaration.
RETAINED_RESULTS: dict[str, Any] = {
    "data-set": DataSetReply,
    "rename": RenameResult,
    "split": SplitResult,
    "merge": MergeResult,
    "variants": VariantSearch,
    "variants-count": VariantCount,
    "decompme": DecompmeScratch,
    "decompme-dry-run": DecompmePreview,
}


class ProposalFile(TypedDict):
    path: str
    digest: str
    size: int
    content: Annotated[str, {"contentEncoding": "base64"}]


class RetainedSourceOperationReply(TypedDict, total=False):
    #: one of :data:`RETAINED_RESULTS`, selected by the request's operation
    result: Required[
        DataSetReply
        | RenameResult
        | SplitResult
        | MergeResult
        | VariantSearch
        | VariantCount
        | DecompmeScratch
        | DecompmePreview
    ]
    # data-set, rename, split and merge: the proposed snapshot's files
    files: list[ProposalFile]
    remote_compile: Required[RemoteCompile]
    skipped_records: SkippedRecords


#: Members the command an op runs prints that its reply withholds, by op: each is a
#: path of the engine's host, which never leaves it, and no consumer reads it.  A
#: member of a list's items is ``<list>[].<member>`` (a library row's link ``map``), and
#: of an object's values ``<object>.*.<member>``.
WITHHELD: dict[str, tuple[str, ...]] = {
    # data, text and whole_binary are the --data, --text and --whole-binary checks, which
    # the op never asks for, so they are always null (and data's link_map is a host path)
    "rebrew.verify_target": ("binary", "libraries[].map", "data", "text", "whole_binary"),
    "rebrew.build": ("binary", "out"),
    "rebrew.analyze": ("binary",),
    "rebrew.crypto_scan": ("binary",),
    "rebrew.imports": ("binary",),
    "rebrew.pe_info": ("binary",),
    "rebrew.strings": ("binary",),
    "rebrew.reference_flirt": ("binary", "sig_dirs"),
    "rebrew.flag_search": ("source",),
    # the file new definitions went to; the op writes none, so it is always null
    "rebrew.structs": ("applied",),
    "rebrew.data_list": ("globals.*.library_owners[].map",),
}

#: The reply members that name a path in the engine's workspace, by op (``<list>[].<member>``
#: for a list's items): the project an analysis wrote, its coverage snapshots, each target's
#: document and binary, and a report's site.  The dispatch schema declares each as
#: a string of ``format`` ``workspace-path``; no other member of any reply names a path of
#: the engine's host.
WORKSPACE_PATHS: dict[str, tuple[str, ...]] = {
    "rebrew.analyse": ("project", "coverage_dir", "targets[].document", "targets[].path"),
    "rebrew.import-project": ("project", "coverage_dir", "targets[].document", "targets[].path"),
    "rebrew.import_archive": ("project", "coverage_dir", "targets[].document", "targets[].path"),
    "rebrew.report": ("out",),
}

#: The op each declared reply answers.
DECLARED: dict[str, Any] = {
    "rebrew.verify_function": VerifyFunctionReply,
    "rebrew.verify_target": TargetReportReply,
    "rebrew.build": BuildReply,
    "rebrew.identify_library": IdentifyLibraryReply,
    "rebrew.coverage_report": CoverageReportReply,
    "rebrew.analyze": AnalyzeReply,
    "rebrew.control_flow_graph": ControlFlowGraphReply,
    "rebrew.crypto_scan": CryptoScanReply,
    "rebrew.data_list": DataListReply,
    "rebrew.data_set": DataSetReply,
    "rebrew.describe": DescribeReply,
    "rebrew.fingerprint": FingerprintReply,
    "rebrew.flag_search": FlagSearchReply,
    "rebrew.imports": ImportsReply,
    "rebrew.pe_info": PeInfoReply,
    "rebrew.reference_flirt": ReferenceFlirtReply,
    "rebrew.security_scan": SecurityScanReply,
    "rebrew.strings": StringsReply,
    "rebrew.structs": StructsReply,
    "rebrew.xrefs": XrefsReply,
    "rebrew.release": ReleaseReply,
    "rebrew.splat_parse": SplatParseReply,
    "rebrew.security_scan_snapshot": SecuritySnapshotReply,
    "rebrew.report": ReportReply,
    "rebrew.apply_candidate": ApplyCandidateReply,
    "rebrew.retained_source_operation": RetainedSourceOperationReply,
}


#: Members and required names per declared TypedDict, one entry per declaration.
_MEMBERS: dict[Any, tuple[dict[str, Any], frozenset[str]]] = {}
#: Guards the publish only (see ``rebrew.ops.core._REQUEST_SCHEMA_LOCK``):
#: concurrent first uses on ops handler threads share one cached mapping.
_MEMBERS_LOCK = threading.Lock()


def _members(declared: Any) -> tuple[dict[str, Any], frozenset[str]]:
    """The member hints and required names of *declared*, resolved on its first use.

    The declaration is fixed at class definition. Callers treat the cached mapping as read-only.
    """
    found = _MEMBERS.get(declared)
    if found is None:
        members: dict[str, Any] = {}
        for name, hint in get_type_hints(declared, include_extras=True).items():
            if get_origin(hint) in (Required, NotRequired):
                (hint,) = get_args(hint)
            members[name] = hint
        with _MEMBERS_LOCK:
            found = _MEMBERS.setdefault(declared, (members, frozenset(declared.__required_keys__)))
    return found


#: Precomputed projection plan per declared TypedDict:
#: ``(allowed_keys, nested_fields)`` where each nested field is
#: ``(name, kind, target_typeddict)`` with kind 1=dict, 2=list, 3=mapping.
type _ProjectionPlan = tuple[frozenset[str], tuple[tuple[str, int, Any], ...]]
_PROJECTION_PLANS: dict[Any, _ProjectionPlan] = {}


def _projection_plan(declared: Any) -> _ProjectionPlan:
    plan = _PROJECTION_PLANS.get(declared)
    if plan is not None:
        return plan
    members, _required = _members(declared)
    nested: list[tuple[str, int, Any]] = []
    for name, member in members.items():
        inner, _nullable = _optional_inner(
            get_args(member)[0] if get_origin(member) is Annotated else member
        )
        if is_typeddict(inner):
            nested.append((name, 1, inner))
        elif get_origin(inner) is list:
            (element,) = get_args(inner)
            if is_typeddict(element):
                nested.append((name, 2, element))
        elif get_origin(inner) is dict:
            value_type = get_args(inner)[1]
            if is_typeddict(value_type):
                nested.append((name, 3, value_type))
    built = (frozenset(members), tuple(nested))
    with _MEMBERS_LOCK:
        return _PROJECTION_PLANS.setdefault(declared, built)


def _optional_inner(hint: Any) -> tuple[Any, bool]:
    if get_origin(hint) in (Union, types.UnionType):
        args = [arg for arg in get_args(hint) if arg is not type(None)]
        nullable = len(args) != len(get_args(hint))
        if len(args) == 1:
            return args[0], nullable
    return hint, False


_PRIMITIVES = {str: "string", int: "integer", float: "number", bool: "boolean"}


def json_schema(hint: Any) -> dict[str, Any]:
    """The JSON schema of the type *hint*: a TypedDict, a primitive, a list, a dict or a Literal.

    ``Annotated[T, {...}]`` adds the dict's keywords to ``T``'s schema (``minItems``).
    """
    if isinstance(hint, TypeAliasType):
        return json_schema(hint.__value__)
    if get_origin(hint) is Annotated:
        base, *keywords = get_args(hint)
        annotated = json_schema(base)
        for extra in keywords:
            annotated.update(extra)
        return annotated
    if get_origin(hint) in (Union, types.UnionType) and all(
        is_typeddict(arg) for arg in get_args(hint)
    ):
        return {"oneOf": [json_schema(arg) for arg in get_args(hint)]}
    # Each closed set spelled as a union of Literals (``NotRunReason`` is
    # ``RecompileErrorKind | Literal[...]``) publishes as one flat enum.
    if get_origin(hint) in (Union, types.UnionType) and all(
        get_origin(arg) is Literal for arg in get_args(hint)
    ):
        values: list[Any] = []
        for arg in get_args(hint):
            values.extend(get_args(arg))
        return {"enum": values, "type": "string"}
    inner, nullable = _optional_inner(hint)
    if nullable and (isinstance(inner, TypeAliasType) or get_origin(inner) is Annotated):
        return {"oneOf": [json_schema(inner), {"type": "null"}]}
    schema: dict[str, Any]
    if is_typeddict(inner):
        members, required = _members(inner)
        schema = {
            "additionalProperties": False,
            "properties": {name: json_schema(member) for name, member in members.items()},
            "type": "object",
        }
        # The backend's renderer omits an empty ``required``.
        if names := [name for name in members if name in required]:
            schema["required"] = names
    elif get_origin(inner) is Literal:
        schema = {"enum": list(get_args(inner)), "type": "string"}
    elif get_origin(inner) is list:
        (item,) = get_args(inner)
        schema = {"items": json_schema(item), "type": "array"}
    elif get_origin(inner) is dict and get_args(inner)[1] is not Any:
        schema = {"additionalProperties": json_schema(get_args(inner)[1]), "type": "object"}
    elif inner is dict or get_origin(inner) is dict:
        schema = {"type": "object"}
    elif inner in _PRIMITIVES:
        schema = {"type": _PRIMITIVES[inner]}
    else:
        raise TypeError(f"no JSON schema for {inner!r}")
    # The backend's renderer writes a nullable member this way and has no ``type`` array.
    return {"oneOf": [schema, {"type": "null"}]} if nullable else schema


def project(value: dict[str, Any], declared: Any, where: str) -> dict[str, Any]:
    """The members of *value* the TypedDict *declared* names, nested declared ones projected too.

    A member *value* holds that the declaration does not name is dropped and logged
    with *where*, so a reply carries exactly what the schema publishes; with
    :data:`rebrew.config.STRICT_REPLIES_ENV` set it raises :class:`ValueError`.
    """
    allowed, nested = _projection_plan(declared)
    if not (value.keys() <= allowed):
        import os

        from rebrew.config import STRICT_REPLIES_ENV, parse_env_bool

        dropped = sorted(value.keys() - allowed)
        strict = os.environ.get(STRICT_REPLIES_ENV, "")
        if parse_env_bool(STRICT_REPLIES_ENV, strict, default=False):
            raise ValueError(f"{where}: undeclared reply members {', '.join(dropped)}")
        _project_log("%s: dropped undeclared reply members %s", where, ", ".join(dropped))
        out = {name: item for name, item in value.items() if name in allowed}
    else:
        out = dict(value)
    if not nested:
        return out
    for name, kind, sub_declared in nested:
        if name not in out:
            continue
        item = out[name]
        if kind == 1:
            if isinstance(item, dict):
                out[name] = project(item, sub_declared, f"{where}.{name}")
        elif kind == 2:
            if isinstance(item, (list, tuple)):
                # Tuples ride along in handler answers and ``json`` encodes them
                # as arrays: project their rows too, or undeclared members reach
                # the decoded schema check and refuse the whole reply.
                sub_where = f"{where}.{name}"
                out[name] = [
                    project(row, sub_declared, sub_where) if isinstance(row, dict) else row
                    for row in item
                ]
        elif isinstance(item, dict):
            sub_where = f"{where}.{name}"
            out[name] = {
                key: project(row, sub_declared, sub_where) if isinstance(row, dict) else row
                for key, row in item.items()
            }
    return out

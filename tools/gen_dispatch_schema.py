"""gen_dispatch_schema.py — write what the code declares into the dispatch schema.

``tests/fixtures/dispatch/rebrew.schema.json`` is the dispatch contract the
backend mirrors byte for byte (``NOTE.txt``). The generator reads the accepted
request values and declared reply values into ``enum`` fields. It writes replies
from :mod:`rebrew.ops.replies` as each operation's ``response`` and marks the
members in ``WORKSPACE_PATHS`` with the ``workspace-path`` format. It also writes
the shared refusal body to ``error_response``, codes and statuses to ``errors``,
and applicable codes to each operation's ``errors``. ``tests/test_ops.py`` checks the generated
schema against the checked-in fixture.

The schema is written the way the backend's generator writes it: two-space
indent, sorted keys, a final newline.  A frozenset's values are written sorted,
a tuple's in its own order.

Usage:

    python tools/gen_dispatch_schema.py          # (re)write the schema
    python tools/gen_dispatch_schema.py --check  # exit 1 when a file or the served digest differs
"""

from __future__ import annotations

from pathlib import Path
lazy import argparse
lazy import hashlib
lazy import json
lazy import sys
lazy from collections.abc import Collection, Iterator
lazy from dataclasses import MISSING, fields, is_dataclass
lazy from typing import Any, get_args, get_type_hints


def _project_root() -> Path:
    """The nearest directory above this file that holds ``pyproject.toml``."""
    for directory in Path(__file__).resolve().parents:
        if (directory / "pyproject.toml").is_file():
            return directory
    raise RuntimeError("no pyproject.toml above tools/gen_dispatch_schema.py")


SCHEMA = _project_root() / "tests" / "fixtures" / "dispatch" / "rebrew.schema.json"
WORKER_SCHEMA = _project_root() / "src" / "rebrew" / SCHEMA.name

#: The schema of a reply member naming a path in the engine's workspace
#: (``rebrew.ops.replies.WORKSPACE_PATHS``), written inline on each: the backend's
#: renderer inlines every definition and has no ``$ref``.
WORKSPACE_PATH = {"format": "workspace-path", "type": "string"}

#: Text the backend's renderer (Go types through invopop/jsonschema, every definition
#: inline) never writes; the schema must equal its rendering, so it holds none of it.
UNRENDERABLE = ('"$ref"', '"$defs"', '"type": [', '"required": []')


def enforced_sets() -> Iterator[tuple[str, tuple[str, ...], Collection[str]]]:
    """``(op, path inside the op's entry, values)`` for every closed set the schema publishes."""
    from rebrew import ops
    from rebrew.coverage.site_data import SITE_DATA_KINDS
    from rebrew.decompiler import DecompilerReason, DecompilerState
    from rebrew.metadata.bindings import DATA_KINDS
    from rebrew.ops.snapshot_mutations import OPERATIONS
    from rebrew.security_scan import SEVERITY_ORDER

    def request(field: str) -> tuple[str, ...]:
        return ("request", "properties", field)

    yield "rebrew.retained_source_operation", request("operation"), OPERATIONS
    # `kind` is a rename's kind or a data-set's kind; each operation refuses the
    # other's values, so the schema publishes their union.
    yield "rebrew.retained_source_operation", request("kind"), {*ops.RENAME_KINDS, *DATA_KINDS}
    yield "rebrew.flag_search", request("tier"), ops.FLAG_SEARCH_TIERS
    yield "rebrew.disassemble", request("format"), ops.DISASM_FORMATS
    yield "rebrew.reference_flirt", request("format"), ops.FLIRT_FORMATS
    yield "rebrew.decompile", request("backend"), ops.DECOMPILER_BACKENDS
    yield "rebrew.decompile_snapshot", request("backend"), ops.DECOMPILER_BACKENDS
    yield "rebrew.structs", request("decompiler"), ops.DECOMPILER_BACKENDS
    yield "rebrew.security_scan", request("min_severity"), SEVERITY_ORDER
    yield "rebrew.security_scan_snapshot", request("min_severity"), SEVERITY_ORDER
    finding = ("response", "properties", "findings", "items", "properties")
    yield "rebrew.security_scan", (*finding, "severity"), SEVERITY_ORDER
    yield "rebrew.security_scan", (*finding, "confidence"), SEVERITY_ORDER
    manifest_kind = ("response", "properties", "manifest", "items", "properties", "kinds", "items")
    yield "rebrew.report", manifest_kind, SITE_DATA_KINDS
    kinds = ("response", "properties", "kinds", "additionalProperties", "items")
    yield "rebrew.report", kinds, SITE_DATA_KINDS
    decompiler = ("response", "properties", "decompilers", "items", "properties")
    yield (
        "rebrew.vocabulary",
        (*decompiler, "name"),
        ops.DECOMPILER_BACKENDS - {ops.AUTO_DECOMPILER},
    )
    yield "rebrew.vocabulary", (*decompiler, "state"), get_args(DecompilerState)
    yield "rebrew.vocabulary", (*decompiler, "reason"), get_args(DecompilerReason)


def render(text: str) -> str:
    """Update the dispatch schema in *text* from the code declarations."""
    from rebrew import ops
    from rebrew.ops.replies import (
        DECLARED,
        WORKSPACE_PATHS,
        RefusalReply,
        SkippedRecords,
        json_schema,
    )

    schema = json.loads(text)
    schema["error_response"] = json_schema(RefusalReply)
    retained_op = "rebrew.retained_source_operation"
    retained = schema["ops"][retained_op]["request"]
    hints = get_type_hints(ops.OPS[retained_op].request)
    for name in ("va", "context_mode", "context_sha256"):
        retained["properties"][name] = json_schema(hints[name])
    analyse = schema["ops"]["rebrew.analyse"]["response"]["properties"]
    analyse["skipped_records"] = json_schema(SkippedRecords)
    for op in (
        "rebrew.describe",
        "rebrew.decompile",
        "rebrew.control_flow_graph",
        "rebrew.instruction_listing",
        "rebrew.xrefs",
        "rebrew.identify_library",
    ):
        request = schema["ops"][op]["request"]
        model = ops.OPS[op].request
        assert is_dataclass(model)
        hints = get_type_hints(model)
        request["properties"] = {name: json_schema(hint) for name, hint in hints.items()}
        request["required"] = [
            spec.name
            for spec in fields(model)
            if spec.default is MISSING and spec.default_factory is MISSING
        ]
    for op, declared in DECLARED.items():
        response = schema["ops"][op]["response"]
        schema["ops"][op]["response"] = {"$schema": response["$schema"], **json_schema(declared)}
    for op, paths in WORKSPACE_PATHS.items():
        for member_path in paths:
            parent: Any = schema["ops"][op]["response"]
            *lists, member = member_path.split("[].")
            for listed in lists:
                parent = parent["properties"][listed]["items"]
            handle = parent["properties"][member]
            nullable = {"type": "null"} in handle.get("oneOf", ()) or "null" in handle.get(
                "type", ()
            )
            parent["properties"][member] = (
                {"oneOf": [WORKSPACE_PATH, {"type": "null"}]} if nullable else WORKSPACE_PATH
            )
    schema["engine_state_dirs"] = sorted(ops.ENGINE_STATE_DIRS)
    from rebrew.ops.supervise import (
        FORK_SERVER_RSS_BYTES,
        PARTLY_SUPERVISED,
        PEAK_RSS_BYTES,
        WORKER_RSS_BYTES,
    )

    for op, spec in ops.OPS.items():
        entry = schema["ops"][op]
        entry.pop("ceilings", None)
        entry.pop("peak_rss_bytes", None)
        entry.pop("commands", None)
        entry.pop("local_compilers", None)
        ceilings = spec.ceilings or PARTLY_SUPERVISED.get(op)
        if ceilings is not None:
            entry["commands"] = spec.commands
            entry["local_compilers"] = spec.local_compilers
            entry["ceilings"] = {
                "cpu_seconds": ceilings.cpu_seconds,
                "address_space_bytes": ceilings.address_space_bytes,
            }
        if op in PEAK_RSS_BYTES:
            entry["peak_rss_bytes"] = PEAK_RSS_BYTES[op]
    schema["memory"] = {
        "description": (
            "A worker at --concurrency C and --max-jobs J holds at most worker_rss_bytes + "
            "fork_server_rss_bytes + C x (2 + J) x P resident, P the largest peak_rss_bytes of "
            "the ops it serves: each call is one supervised child, which runs at most one "
            "command at a time, whose J jobs may each start a local compiler. "
            "peak_rss_bytes is measured on the largest real inputs at hand; an op without it "
            "was not measured, and a process is never resident beyond its "
            "ceilings.address_space_bytes. Per op it is tighter: worker_rss_bytes + "
            "fork_server_rss_bytes + C x the largest F x peak_rss_bytes of the ops it serves, "
            "F = 1 + (1 if commands is one) + (with a local compile backend only: 0, 1 or J "
            "for local_compilers none, one or per_job). A worker that compiles remotely starts "
            "no compiler, so F is 1 or 2. A supervised op runs only where the worker's startup "
            "probe proved its ceilings, else it answers supervision-unavailable: an "
            "address-space ceiling is proved enforced (a mapping of its size is refused under "
            "it); a CPU ceiling is proved as set and read back and is not proved enforced."
        ),
        "worker_rss_bytes": WORKER_RSS_BYTES,
        "fork_server_rss_bytes": FORK_SERVER_RSS_BYTES,
    }
    schema["errors"] = {
        code: {"status": list(statuses)} for code, statuses in sorted(ops.PROBLEMS.items())
    }
    for op in ops.OPS:
        codes = ops.DISPATCH_PROBLEMS | ops.OP_PROBLEMS.get(op, frozenset())
        schema["ops"][op]["errors"] = {
            code: {"status": list(ops.PROBLEMS[code])} for code in sorted(codes)
        }
    for op, path, values in enforced_sets():
        node: Any = schema["ops"][op]
        for step in path:
            node = node[step]
        node["enum"] = list(values) if isinstance(values, tuple) else sorted(values)
    return json.dumps(schema, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 1 when a schema copy or DISPATCH_SCHEMA_SHA256 differs",
    )
    args = parser.parse_args()
    current = SCHEMA.read_text(encoding="utf-8")
    rendered = render(current)
    if args.check:
        if rendered != current:
            print(f"{SCHEMA} differs from the sets rebrew enforces", file=sys.stderr)
            return 1
        if WORKER_SCHEMA.read_bytes() != SCHEMA.read_bytes():
            print(f"{WORKER_SCHEMA} differs from {SCHEMA}", file=sys.stderr)
            return 1
        from rebrew.ops import core

        if hashlib.sha256(SCHEMA.read_bytes()).hexdigest() != core.DISPATCH_SCHEMA_SHA256:
            print(
                f"rebrew.ops.core.DISPATCH_SCHEMA_SHA256 is not the SHA-256 of {SCHEMA}",
                file=sys.stderr,
            )
            return 1
        return 0
    # newline="": LF bytes must stay LF on every platform; the default
    # translates "\n" to CRLF on Windows, so a direct script run (outside a
    # git checkout with eol=lf) would emit different bytes than the check.
    WORKER_SCHEMA.write_text(rendered, encoding="utf-8", newline="")
    SCHEMA.write_text(rendered, encoding="utf-8", newline="")
    return 0


if __name__ == "__main__":
    sys.exit(main())

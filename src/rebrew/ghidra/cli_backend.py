"""ghidra-cli backend for Ghidra function creation and bookmarks.

Set ``ghidra_backend = "cli"`` in ``rebrew-project.toml`` to select it. With the
default ``"reva"`` backend, structural writes may fall back to it when MCP
fails before any operation is applied. ``ghidra-cli`` reuses its headless
bridge across calls. Data-label pulls use ReVa MCP.
"""

from __future__ import annotations

import logging
lazy import math
lazy import os
lazy import shutil
lazy import subprocess
lazy import time
lazy from typing import Any

lazy from rebrew.utils import console, run_process_group

log = logging.getLogger(__name__)


#: Op failures printed inline before the stream is suppressed; the rest are
#: counted by op tool and reported once in the run summary.
ERROR_PRINT_LIMIT = 30
#: Longest failure text kept in the run summary; ghidra-cli prints stack
#: traces, which would break the one-record-per-line log format.
SUMMARY_REASON_CHARS = 200


def _op_args(op: dict[str, Any]) -> dict[str, Any] | None:
    """The op's ``args`` mapping, or ``None`` when it is not one.

    An op reaches this transport as a plain decoded JSON dict, and a
    library consumer may drive :func:`apply_commands_via_cli` with one it
    built itself, so ``args`` can be absent or hold any JSON value.  A
    non-mapping is an unusable op, which every caller here already reports
    as an error; only the ``.get`` chain below has to stay total.
    """
    args = op.get("args")
    return args if isinstance(args, dict) else None


def _op_to_args(op: dict[str, Any]) -> list[str] | None:
    """Translate one sync op into ghidra-cli argv (without --program).

    The producers emit ``addressOrSymbol``/``labelName`` (and ``address`` for
    create-function); both spellings are accepted.  Returns ``None`` for
    unknown tools and for an op carrying no usable ``args`` mapping (both
    counted as errors by the caller).
    """
    tool = op.get("tool")
    args = _op_args(op)
    if args is None:
        return None

    def _addr() -> str:
        return str(args.get("address") or args.get("addressOrSymbol") or args.get("location") or "")

    # A value beginning with "-" would parse as a ghidra-cli option, not a
    # positional or flag value: symbol/label text comes from the target
    # binary, so refuse the op rather than let a crafted name smuggle flags
    # (``--help`` shows the CLI parses options anywhere). The guard covers
    # every slot an op value lands in -- the address (which may be a symbol
    # name, not only a ``0x`` address), the ``--comment-type`` value, and the
    # ``--target``/``--signature`` values -- not only the positionals.
    addr = _addr()
    if addr.startswith("-"):
        return None
    if tool == "create-function":
        return ["function", "create", addr]
    if tool == "create-label":
        label = str(args.get("labelName") or args.get("name") or "")
        if label.startswith("-"):
            return None
        return ["symbol", "create", addr, label]
    if tool == "set-comment":
        comment = str(args.get("comment") or "")
        if comment.startswith("-"):
            return None
        ctype = args.get("commentType")
        if ctype and str(ctype).startswith("-"):
            return None
        cmd = ["comment", "set", addr, comment]
        if ctype:
            cmd += ["--comment-type", str(ctype)]
        return cmd
    if tool == "set-bookmark":
        # ghidra-cli 0.2.1 has no `bookmark` subcommand; use a plate comment
        # as the status marker (e.g. `rebrew: EXACT`).
        category = str(args.get("category") or "rebrew")
        text = category
        if args.get("comment"):
            text = f"{category}: {args['comment']}"
        if text.startswith("-"):
            return None
        return ["comment", "set", addr, text, "--comment-type", "PLATE"]
    if tool == "parse-c-structure":
        # Note: ghidra-cli `type create` has no --category; the producer's
        # "/rebrew" category is intentionally dropped for the cli backend.
        definition = str(args.get("cDefinition") or "")
        if definition.startswith("-"):
            return None
        return ["type", "create", definition]
    if tool == "set-function-prototype":
        signature = str(args.get("signature") or "")
        if signature.startswith("-"):
            return None
        return [
            "function",
            "set-signature",
            "--target",
            addr,
            "--signature",
            signature,
        ]
    return None


def apply_commands_via_cli(
    commands: list[dict[str, Any]],
    *,
    program: str = "",
    project: str | None = None,
    ghidra_cli: str = "ghidra-cli",
    timeout: int = 300,
) -> tuple[int, int]:
    """Apply sync commands to Ghidra via the ghidra-cli binary.

    Returns ``(success_count, error_count)``, same contract as
    ``apply_commands_via_mcp``.
    """
    success = 0
    errors = 0
    started = time.perf_counter()
    # Count every failure by op tool and reason. Only these counts retain every failing op class
    # and frequency when bulk console output is truncated.
    unreported: dict[str, int] = {}

    def _report_failure(tool: str, addr: object, reason: object) -> None:
        """Print the first failures inline, count the rest for the run summary."""
        if errors <= ERROR_PRINT_LIMIT:
            console.print(
                f"[yellow]warning:[/yellow] ghidra-cli {tool} failed for {addr}: {reason}"
            )
        elif errors == ERROR_PRINT_LIMIT + 1:
            console.print("[yellow]warning:[/yellow] ... suppressing further errors")
        key = f"{tool}: {str(reason).splitlines()[0] if str(reason).strip() else reason}"
        key = key[:SUMMARY_REASON_CHARS]
        unreported[key] = unreported.get(key, 0) + 1

    for op in commands:
        argv = _op_to_args(op)
        if argv is None:
            # An unsupported tool, or non-mapping `args` with no argv; one
            # message covers both.
            errors += 1
            console.print(f"[yellow]warning:[/yellow] no argv for sync op: {op.get('tool')!r}")
            continue
        full = [ghidra_cli, *argv]
        # ``--opt=value`` form, not ``--opt value``: a dash-led program or
        # project value (from ``ghidra_program_path`` in project config)
        # must stay the flag's value, never parse as a new ghidra-cli flag
        # (the CLI parses options anywhere; see ``_op_to_args``).
        if program:
            full.append(f"--program={program}")
        if project:
            full.append(f"--project={project}")
        try:
            # Group kill: ghidra-cli launches a JVM that would outlive a timeout.
            proc = run_process_group(
                full,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            errors += 1
            op_args = _op_args(op) or {}
            _report_failure(str(op.get("tool")), op_args.get("address") or "?", exc)
            continue
        if proc.returncode == 0:
            success += 1
        else:
            combined = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
            # Ghidra errors on re-applying a label/comment/bookmark; MCP counts
            # it as success. Delegating to is_idempotent_success gives both
            # backends one idempotency contract, tolerant of multi-line stack
            # traces. No bare substring fallback: it pins the marker to this
            # op's noun/address, so an unrelated "already exists" stays an error.
            from rebrew.ghidra.client import is_idempotent_success

            if is_idempotent_success(op, combined):
                success += 1
                continue
            errors += 1
            op_args = _op_args(op) or {}
            addr = (
                op_args.get("address")
                or op_args.get("addressOrSymbol")
                or op_args.get("location")
                or ""
            )
            detail = combined.splitlines()
            last = detail[-1] if detail else ""
            _report_failure(str(op.get("tool")), addr, f"rc={proc.returncode}: {last}")
    # One record per run on the logging stream: how long the apply took, how
    # many ops failed, and which op class and reason the console suppressed.
    elapsed_s = time.perf_counter() - started
    if not math.isfinite(elapsed_s) or elapsed_s < 0:
        elapsed_s = 0.0
    if errors:
        log.error(
            "ghidra-cli apply: %d of %d op(s) failed, %d applied, %.1fs",
            errors,
            len(commands),
            success,
            elapsed_s,
        )
        for key, count in sorted(unreported.items(), key=lambda kv: -kv[1]):
            log.error("ghidra-cli apply: %d op(s) failed: %s", count, key)
    else:
        log.info("ghidra-cli apply: %d op(s) applied in %.1fs", success, elapsed_s)
    return success, errors


def resolve_ghidra_cli(cfg: Any) -> str | None:
    """Resolve the ghidra-cli binary for a project: PATH lookup first, then
    ``tools/ghidra-cli`` (must be an executable file).  ``None`` when neither
    exists; the doctor check and the sync call sites share this so the
    checked binary is the one actually invoked.
    """
    which_bin = shutil.which("ghidra-cli")
    if which_bin:
        return which_bin
    tools_bin = cfg.root / "tools" / "ghidra-cli"
    if tools_bin.is_file() and (os.name == "nt" or os.access(tools_bin, os.X_OK)):
        # Windows has no execute bit: os.access(..., X_OK) is always False
        # there, so gate on existence only and let CreateProcess reject a
        # non-executable name with its own error.
        return str(tools_bin)
    return None

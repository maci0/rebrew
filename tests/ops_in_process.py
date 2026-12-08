"""Shared in-process ``ops._run_rebrew_child`` helper for fast single-threaded ops tests."""

from __future__ import annotations

import contextlib
import contextvars
import json
import time
from typing import Any
lazy from collections.abc import Mapping
lazy from pathlib import Path

import pytest


def install_in_process_rebrew(
    monkeypatch: pytest.MonkeyPatch, *, zero_retry_sleep: bool = True
) -> None:
    """Route ``ops._run_rebrew_child`` through ``CliRunner`` in the test process.

    Preserves the child's environment variables (deadlines, skipped-records file,
    remote-compile ledger, job cap) and refusal/``NOT_RUN`` translation while
    avoiding spawning a fresh Python interpreter per CLI op.
    """
    from typer.testing import CliRunner

    from rebrew import ops
    from rebrew.app.main import app as umbrella
    from rebrew.cli import (
        BINDING_CONFLICT_KIND,
        COMPILER_NOT_OFFERED_KIND,
        DECOMPME_CONTEXT_CHANGED_KIND,
        EXIT_ERROR,
        TOOLCHAIN_REJECTED_KIND,
    )
    from rebrew.compiler import recompile_client
    from rebrew.compiler.compile import (
        CALL_DEADLINE_ENV,
        CALL_REMAINING_ENV,
        current_remote_compiles,
    )
    from rebrew.config import WORKER_ADDRESS_COMMENTS_ENV, WORKER_MAX_JOBS_ENV, worker_jobs_limit
    from rebrew.metadata.bindings import SKIPPED_RECORDS_ENV, report_skipped_records
    from rebrew.ops.core import (
        CANCELLATION_VAR,
        CHILD_REPORT_SECONDS,
        COMPILER_NOT_OFFERED,
        BindingConflictError,
        DecompmeContextChanged,
        OpsError,
        bounded,
        final_recompile_refusal,
        invalid_request,
        toolchain_rejected,
        without_host_paths,
    )

    if zero_retry_sleep:
        monkeypatch.setattr(recompile_client.time, "sleep", lambda _s: None)
    request_refusal_kinds = frozenset({"usage", "conflict"})

    def _parse_refusal(stderr: str) -> tuple[str | None, str]:
        for line in reversed(stderr.splitlines()):
            line = line.strip()
            if not line:
                continue
            with contextlib.suppress(json.JSONDecodeError):
                parsed = json.loads(line)
                if isinstance(parsed, dict) and isinstance(parsed.get("error"), dict):
                    err = parsed["error"]
                    return err.get("kind"), str(err.get("message", line))
            return None, line
        return None, ""

    def _run_in_process(
        arguments: list[str],
        project: Path,
        timeout: int,
        *,
        outcome_exit: bool = False,
        skipped_file: Path,
        environment: Mapping[str, str] | None = None,
    ) -> dict[str, Any]:
        name = " ".join(word for word in arguments[:2] if not word.startswith("-"))
        cancellation = CANCELLATION_VAR.get()
        left = None
        if cancellation is not None:
            cancellation.check()
            left = cancellation.remaining()
        budget = timeout if left is None else min(timeout, left)
        child_remaining = max(0.0, budget - CHILD_REPORT_SECONDS)
        child_deadline = time.time() + child_remaining
        remote = current_remote_compiles()
        jobs_limit = worker_jobs_limit()
        extra_env: dict[str, str] = {
            **(environment or {}),
            CALL_DEADLINE_ENV: repr(child_deadline),
            CALL_REMAINING_ENV: repr(child_remaining),
            WORKER_ADDRESS_COMMENTS_ENV: "1",
            SKIPPED_RECORDS_ENV: str(skipped_file),
        }
        if jobs_limit is not None:
            extra_env[WORKER_MAX_JOBS_ENV] = str(jobs_limit)
        if remote is not None:
            extra_env.update(remote.environment())

        def _invoke() -> Any:
            with report_skipped_records():
                return CliRunner().invoke(umbrella, [str(a) for a in arguments])

        with pytest.MonkeyPatch.context() as patch:
            patch.chdir(project)
            for key, value in extra_env.items():
                patch.setenv(key, value)
            result = contextvars.Context().run(_invoke)

        stdout = result.stdout
        stderr = result.stderr
        rc = result.exit_code
        refused = rc != 0 and not (outcome_exit and rc == 1)
        if refused and outcome_exit and rc == EXIT_ERROR:
            with contextlib.suppress(json.JSONDecodeError):
                printed = json.loads(stdout)
                if isinstance(printed, dict) and printed.get("status") == "NOT_RUN":
                    return final_recompile_refusal(printed)
        if refused:
            kind, message = _parse_refusal(stderr)
            if kind in request_refusal_kinds:
                raise invalid_request(
                    bounded(f"rebrew {name} refused: {without_host_paths(message, [project])}")
                )
            if kind == BINDING_CONFLICT_KIND:
                raise BindingConflictError(bounded(message))
            if kind == TOOLCHAIN_REJECTED_KIND:
                raise toolchain_rejected(message, [project])
            if kind == COMPILER_NOT_OFFERED_KIND:
                raise OpsError(bounded(message), code=COMPILER_NOT_OFFERED, status=400)
            if kind == DECOMPME_CONTEXT_CHANGED_KIND:
                raise DecompmeContextChanged(message)
            raise OpsError(
                bounded(f"rebrew {name} failed: {without_host_paths(message, [project])}")
            )
        report: dict[str, Any] = json.loads(stdout)
        return report

    monkeypatch.setattr(ops, "_run_rebrew_child", _run_in_process)

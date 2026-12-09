"""Shared in-process ``ops.run_rebrew_child`` helper for fast single-threaded ops tests."""

from __future__ import annotations

import contextvars
import time
from typing import Any
lazy from collections.abc import Mapping
lazy from pathlib import Path

import pytest


def install_in_process_rebrew(
    monkeypatch: pytest.MonkeyPatch, *, zero_retry_sleep: bool = True
) -> None:
    """Route ``ops.run_rebrew_child`` through ``CliRunner`` in the test process.

    Preserves the child's environment variables (deadlines, skipped-records file,
    remote-compile ledger, job cap) and hands the exit code, stdout and stderr to
    the shipped ``_child_report``, so refusals and ``NOT_RUN`` map as for a real
    child. Not covered: the filtered child environment (the copy runs with the
    test process's), the progress pipe, and process isolation.
    """
    from typer.testing import CliRunner

    from rebrew import ops
    from rebrew.app.main import app as umbrella
    from rebrew.compiler import recompile_client
    from rebrew.compiler.compile import (
        CALL_DEADLINE_ENV,
        CALL_REMAINING_ENV,
        current_remote_compiles,
    )
    from rebrew.config import WORKER_ADDRESS_COMMENTS_ENV, WORKER_MAX_JOBS_ENV, worker_jobs_limit
    from rebrew.metadata.bindings import SKIPPED_RECORDS_ENV, report_skipped_records
    from rebrew.ops.core import CANCELLATION_VAR, CHILD_REPORT_SECONDS
    from rebrew.ops.handlers_analysis import _child_report

    if zero_retry_sleep:
        monkeypatch.setattr(recompile_client.time, "sleep", lambda _s: None)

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

        return _child_report(
            name,
            project,
            result.exit_code,
            result.stdout,
            result.stderr,
            outcome_exit=outcome_exit,
        )

    monkeypatch.setattr(ops, "run_rebrew_child", _run_in_process)

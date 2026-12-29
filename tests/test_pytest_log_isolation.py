"""A CLI run's logging setup must not leak into the next test's ``caplog``."""

from __future__ import annotations

from suite_probe import probe_run
lazy import pytest


def test_configure_logging_formatter_does_not_outlive_its_test(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    """``configure_logging`` swaps every root handler's formatter for the redacting one.

    pytest's capture handlers live for the whole session, so the swap made by
    one CLI test used to redact ``/home/<user>`` out of every later test's
    ``caplog.text`` on that worker: four suite tests failed whenever TMPDIR sat
    under a home directory. The suite plugin restores the handlers after each test.
    """
    run = probe_run(tmp_path_factory)
    assert {
        "test_a_cli_run_configures_logging",
        "test_b_caplog_keeps_the_logged_path",
    } <= set(run.passed), run.stdout + run.stderr

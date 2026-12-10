"""Startup BLAS thread cap (rebrew/__init__.py) — env semantics and CPU band.

In an earlier measurement, importing ``rebrew.app.main`` took 1.7–2.1 CPU
seconds with OpenBLAS pool startup and about 0.19 seconds with the cap.
The check uses process CPU time (``getrusage``) to reduce load sensitivity.
"""

import os
import subprocess
import sys

import pytest

_CAP_VARS = ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS", "MKL_NUM_THREADS")


def _run(code: str, env_overrides: dict[str, str] | None = None) -> str:
    """Run *code* in a fresh interpreter with the cap vars removed first."""
    env = {k: v for k, v in os.environ.items() if k not in _CAP_VARS}
    if env_overrides:
        env.update(env_overrides)
    out = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=True,
    )
    return out.stdout.strip()


class TestCapEnvSemantics:
    def test_defaults_applied_when_unset(self) -> None:
        got = _run(
            "import rebrew, os; "
            "print(os.environ['OPENBLAS_NUM_THREADS'], os.environ['OMP_NUM_THREADS'], "
            "os.environ['MKL_NUM_THREADS'])"
        )
        assert got == "1 1 1"

    @pytest.mark.parametrize("value", ["1", "4", "8"])
    def test_user_override_stays_authoritative(self, value: str) -> None:
        overrides = {
            "OPENBLAS_NUM_THREADS": value,
            "OMP_NUM_THREADS": value,
            "MKL_NUM_THREADS": value,
        }
        got = _run(
            "import rebrew, os; "
            "print(os.environ['OPENBLAS_NUM_THREADS'], os.environ['OMP_NUM_THREADS'], "
            "os.environ['MKL_NUM_THREADS'])",
            overrides,
        )
        assert got == f"{value} {value} {value}"


class TestStartupCpuBand:
    def test_import_rebrew_main_stays_under_one_cpu_second(self) -> None:
        """CLI startup must stay below 0.8 CPU seconds with the thread cap.

        In the earlier measurements, capped startup took about 0.19 s and
        uncapped startup took about 1.9 s. The CLI no longer loads numpy at
        startup, so the test loads it: the pool it caps starts with numpy.
        """
        got = _run(
            "import resource; import rebrew.app.main; import numpy; "
            "print(f'{resource.getrusage(resource.RUSAGE_SELF).ru_utime:.3f}')"
        )
        cpu_seconds = float(got)
        assert cpu_seconds < 0.8, (
            f"import rebrew.app.main used {cpu_seconds} CPU-seconds — the OpenBLAS "
            "thread pool is spinning again (cap missing or bypassed)"
        )
        assert cpu_seconds > 0, (
            f"import rebrew.app.main reported {cpu_seconds} CPU-seconds — the measurement did not run"
        )


class TestDeferredHeavyImports:
    def test_app_import_leaves_numpy_httpx_lief_angr_out(self) -> None:
        """Component activation must not import the heavy leaves.

        numpy (~60 ms) and httpx (~46 ms) are deferred to first use
        (compile/GA, MCP/decomp.me paths); lief lands only on a real
        binary parse and angr only behind the prove extra.  Work counter —
        no clock involved.
        """
        got = _run(
            "import rebrew.app.main, sys; "
            "print(','.join(m for m in ('numpy', 'httpx', 'lief', 'angr') if m in sys.modules))"
        )
        assert got == "", f"import rebrew.app.main pulled heavy modules: {got}"

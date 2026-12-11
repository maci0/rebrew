"""ANSI-safe env for the pytest suite (matches ``make test`` / CI).

Loaded via ``[tool.pytest.ini_options] addopts = -p pytest_ansi_env`` so a
bare ``uv run --frozen pytest`` (documented in AGENTS.md) cannot fail when
``FORCE_COLOR`` / ``GITHUB_ACTIONS`` make typer/Rich split option names and
version digits across escape sequences.

The plugin defaults full-suite pytest runs to xdist with work stealing and
two workers more than the usable CPUs. In a 32-worker comparison at equal CPU
time, the load scheduler left workers idle near the end and took 106 seconds
versus 59 with work stealing. The two extra workers fill the time tests spend
waiting on children, sockets and timers.
``python -m slipcover`` sets ``SLIPCOVER_ENABLED``, which suppresses worker
injection. ``make coverage`` runs serial pytest within each shard.

After collection every process moves the collected graph (modules, test
items, fixtures) to the permanent GC generation and raises the young
threshold, as the ``rebrew`` CLI does at startup: cyclic collections during
the tests rescanned that graph. Objects the tests allocate stay collectable.
When the session ends it unfreezes the graph, so the interpreter's exit frees it.

Before and after every test it empties ``rebrew.decompiler``'s backend probe
cache, which keeps a decompiler's state for 30 s: a test that fakes a probe
(``shutil.which``, a kuna that answers) otherwise leaves the decompiler offered
to whichever test runs next in the process.

The wrappers on selected LIEF parse and format-check functions reject
``bytes``, ``bytearray`` and ``memoryview`` when the immediate caller is in
Rebrew. LIEF can interpret bytes as a path: ``b"."`` opened the working
directory. Rebrew passes a path string, an ``io.BytesIO`` or a list of integers.

The plugin also defaults ``TZ=UTC``, ``LC_ALL=C`` and ``SOURCE_DATE_EPOCH=315532800``
(1980-01-01, the DOS/zip epoch floor) when the caller left them unset, matching the
pinned environment ``make test`` / ``make coverage`` export modulo the committer
timestamp ``make`` substitutes: a bare run from a non-UTC, non-C-locale shell
otherwise expands ``__DATE__``/``__TIME__`` in local time and keys compile caches to
bytes CI never produces. ``0`` would break ``zipfile`` fixture writes, whose
``_for_archive`` stamps entries from ``SOURCE_DATE_EPOCH`` and packs a DOS date that
cannot encode 1970. It forces ``COLUMNS=200`` (like ``NO_COLOR``): a host
``COLUMNS=0`` or a narrow tty width otherwise makes Rich wrap CliRunner stderr
mid-phrase and break contiguous substring asserts (``duplicate symbol``,
``already has a member type``). A test that needs another width sets
``COLUMNS`` itself. Explicit caller values win for the setdefault trio
(``monkeypatch.setenv`` in a test overrides either way); ``PYTHONHASHSEED`` is
not defaulted because it only takes effect before interpreter startup, which
``make`` controls and a plugin cannot.

It sets ``REBREW_DECOMPME_API`` to a closed loopback port, overriding the caller's value, so
no test (and no child process a test starts) uploads to or queries the real decomp.me.

Every test gets a private ``XDG_CACHE_HOME`` path, created on first use. Rebrew keeps the unshare
image-tag record, exported images, its temp dirs, Wine prefixes and the PE layout
cache there: a test that faked an image digest read the id a real compile had
recorded in the developer's cache (and recorded its fake id there). A test that
needs another cache home sets ``XDG_CACHE_HOME`` itself.
"""

from __future__ import annotations

import gc
import logging
import os
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any, cast, override
lazy import time
lazy from collections.abc import Callable, Iterator

import pytest

# Applied at plugin import: before CliRunner tests invoke typer/Rich.
os.environ["NO_COLOR"] = "1"
# Default (never override) the pinned make-test env a bare run lacks:
# TZ/LC_ALL/SOURCE_DATE_EPOCH steer __DATE__ expansion and cache keys.
for _name, _value in (("TZ", "UTC"), ("LC_ALL", "C"), ("SOURCE_DATE_EPOCH", "315532800")):
    os.environ.setdefault(_name, _value)
del _name, _value
# A reply member an op builds and rebrew.ops.replies does not declare fails the test.
os.environ["REBREW_OPS_STRICT_REPLIES"] = "1"
# No test reaches the real decomp.me: every process the suite starts talks to this closed
# loopback port unless a test points REBREW_DECOMPME_API at its own double.
os.environ["REBREW_DECOMPME_API"] = "http://127.0.0.1:9"
os.environ["TERM"] = "dumb"
os.environ["_TYPER_FORCE_DISABLE_TERMINAL"] = "1"
# Force a wide width: host COLUMNS=0 / a narrow tty otherwise wraps Rich
# CliRunner stderr mid-phrase. Tests that need another width set COLUMNS.
os.environ["COLUMNS"] = "200"

# ``python -O`` / ``PYTHONOPTIMIZE=1`` strips every ``assert`` from the
# suite (and ``__debug__``-guarded production checks): a green run checks
# nothing. Refuse it here, where every gate loads this plugin, instead of
# letting `make test`, `make coverage` or a bare `uv run --frozen pytest` pass
# vacuously. ``--collect-only`` stays allowed: listing names no result.
_SERIAL_FLAGS = frozenset({"--collect-only", "--pdb", "--trace"})

#: Match the young-generation GC threshold used by ``rebrew.app.main``.
#: In a full ``-n auto`` run, the threshold and freeze reduced user-space
#: instructions from 2,437 G to 2,380 G. The freeze alone took 2,391 G.
_GC_YOUNG_THRESHOLD = 20_000


_REAL_FSYNC = os.fsync


def _test_fsync(fd: Any, /) -> None:
    """Validate *fd* without stalling on ephemeral ``tmp_path`` disk flushes.

    Tests that spy on or monkeypatch ``os.fsync`` still intercept every call;
    set ``REBREW_TEST_REAL_FSYNC=1`` to keep real kernel flushes.
    """
    os.fstat(fd if isinstance(fd, int) else fd.fileno())


def pytest_configure(config: Any) -> None:
    """Refuse an optimized (`-O`) run: its asserts are stripped, so green is vacuous."""
    import sys

    if sys.flags.optimize and "--collect-only" not in (config.invocation_params.args or ()):
        pytest.exit(
            "ERROR: refusing to run tests under python -O (asserts stripped;"
            " re-run without -O / PYTHONOPTIMIZE)",
            returncode=2,
        )
    if os.environ.get("REBREW_TEST_REAL_FSYNC") != "1":
        os.fsync = cast("Any", _test_fsync)
    _refuse_lief_bytes()
    _warn_missing_test_extras(config)
    os.environ["NO_COLOR"] = "1"
    os.environ["TERM"] = "dumb"
    os.environ["_TYPER_FORCE_DISABLE_TERMINAL"] = "1"
    os.environ["COLUMNS"] = "200"


def pytest_collection_finish() -> None:
    """Freeze the collected graph out of cyclic GC passes; see the module docstring."""
    gc.freeze()
    gc.set_threshold(_GC_YOUNG_THRESHOLD, *gc.get_threshold()[1:])


def pytest_unconfigure() -> None:
    """Hand the frozen graph back to the collector before the interpreter exits.

    Frozen objects are never collected, not even at exit, so LIEF's nanobind types and
    functions stayed alive and nanobind printed a "leaked" report after every run.
    """
    os.fsync = _REAL_FSYNC
    gc.unfreeze()


@pytest.fixture(scope="session", autouse=True)
def _stamp_junit_build_mode(request: pytest.FixtureRequest) -> None:
    """Stamp this process's junit record with its build mode.

    ``make test``'s ``junit-test.xml`` and the coverage shards'
    ``junit-<n>.xml`` feed ``coverage_shards.recorded_weights`` in a
    later (standard-mode) process, where unstamped or ``-O`` times must
    not balance shards. A session fixture runs after every plugin's
    ``pytest_configure`` has created the junitxml sink (an ``addopts``
    plugin's own configure runs before junitxml's), and the sink is the
    same one junitxml's ``record_testsuite_property`` fixture wraps.
    See :data:`tools.coverage_shards.TIMING_BUILD_MODE`.
    """
    junitxml = request.config.pluginmanager.getplugin("junitxml")
    xml_key = getattr(junitxml, "xml_key", None) if junitxml is not None else None
    xml = request.config.stash.get(xml_key, None) if xml_key is not None else None
    if xml is not None:
        import sys

        build_mode = "optimized" if sys.flags.optimize else "standard"
        xml.add_global_property("build_mode", build_mode)


@pytest.fixture(scope="session", autouse=True)
def _isolated_signatures(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """Give unit tests and their subprocesses an empty shared signature checkout."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("REBREW_FLIRT_SIGS_DIR", str(tmp_path_factory.mktemp("recondb")))
        yield


@pytest.fixture
def docker_project(monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Keep Docker bind mounts visible to a daemon outside pytest's temp namespace."""
    cache = Path(__file__).resolve().parents[1] / ".cache"
    cache.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as directory:
        root = Path(directory)
        (root / "rebrew-project.toml").touch()
        monkeypatch.setenv("XDG_CACHE_HOME", str(root / ".cache"))
        yield root


@pytest.fixture(autouse=True)
def _isolated_cache_home(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """A private per-test cache path; see the module docstring.

    A private ``MonkeyPatch``: requesting the shared ``monkeypatch`` fixture here
    made it outlive a test's own teardown, which then refreshed the toolchain
    registry with that test's overlay variable still set.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("XDG_CACHE_HOME", str(tmp_path_factory.getbasetemp() / uuid.uuid4().hex))
        patch.delenv("LOCALAPPDATA", raising=False)
        yield


def _forget_decompiler_states() -> None:
    import sys

    decompiler = sys.modules.get("rebrew.decompiler")
    if decompiler is None:
        return
    with decompiler._states_lock:
        decompiler._states.clear()


#: Root handlers' formatters as the running test found them, and each
#: formatter's clock and date format, which ``configure_logging`` also sets.
_log_formatters: list[tuple[logging.Handler, logging.Formatter | None]] = []
_log_clocks: list[
    tuple[logging.Formatter, Callable[[float | None], time.struct_time], str | None]
] = []


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    """Start every test with no decompiler probe cached; see the module docstring."""
    del item
    _forget_decompiler_states()
    _log_formatters[:] = [(handler, handler.formatter) for handler in logging.root.handlers]
    _log_clocks[:] = [
        (formatter, formatter.converter, formatter.datefmt)
        for _handler, formatter in _log_formatters
        if formatter is not None
    ]


@pytest.hookimpl(trylast=True)
def pytest_runtest_teardown(item: pytest.Item, nextitem: pytest.Item | None) -> None:
    """Leave no decompiler probe and no CLI log formatter to the next test.

    ``rebrew.cli.configure_logging`` swaps every root handler's formatter for
    the redacting one. pytest's capture handlers live for the session, so the
    swap would redact ``/home/<user>`` out of every later test's ``caplog``.
    """
    del item, nextitem
    _forget_decompiler_states()
    for handler, formatter in _log_formatters:
        handler.setFormatter(formatter)
    for formatter, converter, datefmt in _log_clocks:
        formatter.converter = converter
        formatter.datefmt = datefmt
    _log_formatters.clear()
    _log_clocks.clear()


#: LIEF's entry points that take a path or a buffer, by module attribute path.
_LIEF_ENTRY_POINTS = (
    ("", "parse"),
    ("PE", "parse"),
    ("ELF", "parse"),
    ("COFF", "parse"),
    ("MachO", "parse"),
    ("", "is_pe"),
    ("", "is_elf"),
    ("", "is_macho"),
)

_LIEF_WRAPPED = False
#: Concurrent first imports of ``lief`` (worker threads racing a cold
#: import) must not each wrap the entry points, or a call sees stacked
#: guards and the second wrap's ``_real`` is already the first guard.
_LIEF_WRAP_LOCK = threading.Lock()


def _wrap_lief_module(lief: Any) -> None:
    global _LIEF_WRAPPED
    # Fast path under the lock: an unlocked read of ``_LIEF_WRAPPED`` races the
    # publish write under free-threading (and is the classic double-checked
    # locking bug without a barrier).
    with _LIEF_WRAP_LOCK:
        if _LIEF_WRAPPED:
            return
    import sys
    from pathlib import Path

    import rebrew

    package = str(Path(rebrew.__file__).parent)
    # Build the wrappers outside the lock (import rebrew / resolve attrs),
    # then publish under it so two threads racing a miss install once.
    guarded_attrs: list[tuple[Any, str, Any]] = []
    for module_name, name in _LIEF_ENTRY_POINTS:
        module = getattr(lief, module_name) if module_name else lief
        real = getattr(module, name)

        def guarded(source: Any, *args: Any, _real: Any = real, **kwargs: Any) -> Any:
            if isinstance(source, (bytes, bytearray, memoryview)) and sys._getframe(
                1
            ).f_code.co_filename.startswith(package):
                raise TypeError(
                    "LIEF was given bytes, which it opens as a path when they spell one;"
                    " pass io.BytesIO(data)"
                )
            return _real(source, *args, **kwargs)

        guarded_attrs.append((module, name, guarded))

    with _LIEF_WRAP_LOCK:
        if _LIEF_WRAPPED:
            return
        for module, name, guarded in guarded_attrs:
            setattr(module, name, guarded)
        _LIEF_WRAPPED = True


def _refuse_lief_bytes() -> None:
    """Guard selected LIEF functions when the immediate caller is in Rebrew.

    Tests can still pass fixture bytes directly.  Defers importing ``lief``
    until a test actually imports it, saving ~635 ms on every non-LIEF pytest
    process while applying the identical guard before any call runs.
    """
    import importlib.abc
    import sys

    loaded = sys.modules.get("lief")
    if loaded is not None:
        _wrap_lief_module(loaded)
        return

    class _LiefGuardFinder(importlib.abc.MetaPathFinder):
        @override
        def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> Any:
            if fullname != "lief":
                return None
            sys.meta_path.remove(self)
            spec = importlib.util.find_spec(fullname)
            if spec is None or spec.loader is None:
                return spec
            orig_loader = spec.loader

            class _WrappingLoader(importlib.abc.Loader):
                @override
                def create_module(self, spec: Any) -> Any:
                    return orig_loader.create_module(spec)

                @override
                def exec_module(self, module: Any) -> None:
                    orig_loader.exec_module(module)
                    _wrap_lief_module(module)

            spec.loader = _WrappingLoader()
            return spec

    with _LIEF_WRAP_LOCK:
        if not any(type(f).__name__ == "_LiefGuardFinder" for f in sys.meta_path):
            import importlib.util

            sys.meta_path.insert(0, _LiefGuardFinder())


#: Missing-extra groups by the module a gated test probes for.
_MISSING_GROUPS: tuple[tuple[str, str, str], ...] = (
    ("angr", "'prove' extra (angr)", "SKIPPED-prove: prove tests not run"),
    ("declib", "'binsync' extra (declib)", "SKIPPED-binsync: binsync tests not run"),
    ("resembl", "'similarity' group (resembl)", "SKIPPED-similarity: similarity tests not run"),
    ("m2c", "'m2c' group (m2c)", "SKIPPED-m2c: m2c end-to-end test not run"),
    # Core dependency in the default groups, but a ``uv run
    # --no-default-groups pytest`` venv lacks it and ``test_drift``
    # collects zero tests; named so the skip prints instead of a false
    # full green. ``make setup`` (fix line below) restores the groups.
    (
        "capstone",
        "core 'capstone' (no-default-groups venv)",
        "SKIPPED-capstone: capstone tests not run",
    ),
    # Optional fuzzy-hash backends no gate ships (user-installed PyPI
    # distributions, per ``test_package_metadata``): only
    # ``test_fingerprints`` reads the branch, and a bare run without them
    # says so instead of passing a bundle lacking the tlsh/ssdeep keys
    # off as full branch coverage (CI does not run it either).
    (
        "tlsh",
        "optional fuzzy backend 'tlsh' (user-installed, no gate ships it)",
        "SKIPPED-fuzzy: tlsh fingerprint branch not run",
    ),
    (
        "ppdeep",
        "optional fuzzy backend 'ppdeep' (user-installed, no gate ships it)",
        "SKIPPED-fuzzy: ssdeep fingerprint branch not run",
    ),
)


def _missing_extras() -> list[tuple[str, str]]:
    """``(module, label)`` for each CI test extra this venv lacks.

    Probe with ``find_spec`` (no angr import cost), once, in the controller only.
    """
    import importlib.util

    return [
        (module, label)
        for module, label, _skip in _MISSING_GROUPS
        if importlib.util.find_spec(module) is None
    ]


def _selection_paths(config: Any) -> list[str]:
    """Positional paths the caller named, normalized to ``/`` separators."""
    return [
        str(raw).replace("\\", "/")
        for raw in (getattr(config.known_args_namespace, "file_or_dir", None) or [])
    ]


def _warn_missing_test_extras(config: Any) -> None:
    """Name the extras a bare run skips, at the scope the caller selected.

    ``make test`` refuses a venv without CI's extras (``ensure-test-extras``);
    the documented bare ``uv run --frozen pytest`` reaches the suite through
    this plugin without that check. A full-suite selection (bare, ``tests``,
    or ``tests`` with ``-k``/``-m``, which still runs every collectable
    file's gated tests) warns that green is not CI coverage. A narrower
    selection names only the gates it reaches: a file probing a missing
    extra (whole-module ``importorskip``/``find_spec`` gate, or the
    ``resembl`` similarity fixture) prints its ``SKIPPED-`` line, since
    ``-rs`` surfaces a skip only once the gated test is collected. An
    unrelated file prints nothing.
    """
    if os.environ.get("PYTEST_XDIST_WORKER"):
        return
    missing = _missing_extras()
    if not missing:
        return
    by_module = {module: (label, skip) for module, label, skip in _MISSING_GROUPS}
    fix = (
        "Run 'make setup' (or 'uv sync --locked --all-extras --group similarity --group m2c'),"
        " then re-run; 'make test' refuses this venv instead of warning."
    )
    if _full_suite(config):
        print(
            "SKIPPED-tests: full-suite pytest without "
            + ", ".join(label for _mod, label in missing)
            + " (those tests skip, so a green run here is not CI coverage). "
            + fix
        )
        return
    # Narrow run: only a gated file inherits a skip. Match the named file
    # stem (``tests/test_prove.py::TestX`` included); ``tests`` itself
    # names every missing gate it could contain.
    missing_modules = {module for module, _label in missing}
    for raw in _selection_paths(config):
        norm = raw.rstrip("/")
        if norm.startswith("./"):
            norm = norm[2:]
        stem = Path(norm.partition("::")[0]).name.removesuffix(".py")
        for module in sorted(missing_modules):
            if stem in _GATED_FILES.get(module, frozenset()) or norm == "tests":
                label, skip = by_module[module]
                print(f"{skip} (missing {label}; {fix})")


#: Test files whose collection or fixtures probe a missing extra.
_GATED_FILES: dict[str, frozenset[str]] = {
    "angr": frozenset(
        {
            "test_prove",
            "test_prove_coverage",
            "test_prove_memory_watch",
            "test_prove_soundness",
            "test_prove_strings",
            "test_cross_import",
            "test_near_diag",
            "test_near_diag_cli",
            "test_switch",
            "test_decompiler",
        }
    ),
    # Whole-module ``importorskip("declib")`` files collect zero tests
    # without it, so ``-rs`` stays silent; ``test_doctor`` and
    # ``test_binsync_state`` gate only some tests on it.
    "declib": frozenset(
        {
            "test_binsync_cli",
            "test_binsync_diff",
            "test_binsync_export",
            "test_binsync_import",
            "test_binsync_overlay",
            "test_binsync_reconcile",
            "test_binsync_roundtrip",
            "test_binsync_state",
            "test_property_binsync_serial",
            "test_doctor",
        }
    ),
    "resembl": frozenset({"test_scoring", "test_verify_extended"}),
    # ``test_m2c_end_to_end`` skipif-gates on the m2c group, which the CI
    # test job syncs.
    "m2c": frozenset({"test_decompiler"}),
    # ``test_drift``'s whole-module ``importorskip("capstone")`` collects
    # zero tests without it (``-rs`` silent); ``test_cu_map`` gates only
    # some tests on it.
    "capstone": frozenset({"test_drift", "test_cu_map"}),
    # ``test_fingerprints`` probes ``tlsh``/``ppdeep`` via ``find_spec`` and
    # passes with the keys absent; named so a bare run says the fuzzy
    # branch did not run (stub-backend halves run either way).
    "tlsh": frozenset({"test_fingerprints"}),
    "ppdeep": frozenset({"test_fingerprints"}),
}


def _explicit_workers(args: list[str]) -> bool:
    """True when the caller already chose a worker count or turned xdist off."""
    for index, arg in enumerate(args):
        if arg in {"-n", "--numprocesses"} or arg.startswith("--numprocesses="):
            return True
        if arg.startswith("-n") and not arg.startswith("--"):
            rest = arg[2:]
            if rest in {"auto", "logical"} or rest.isdigit():
                return True
        plugin = ""
        if arg == "-p" and index + 1 < len(args):
            plugin = args[index + 1]
        elif arg.startswith("-p") and not arg.startswith("--"):
            plugin = arg[2:]
        if plugin in {"no:xdist", "noxdist"}:
            return True
    return False


def _full_suite(early_config: Any) -> bool:
    """True for a bare pytest or an invocation whose only path is ``tests``."""
    for raw in _selection_paths(early_config):
        norm = raw.rstrip("/")
        if norm.startswith("./"):
            norm = norm[2:]
        if norm.endswith("/."):
            norm = norm[:-2].rstrip("/")
        if norm != "tests":
            return False
    return True


#: Workers the full suite starts beyond the CPU count; see ``pytest_load_initial_conftests``.
_EXTRA_WORKERS = 2


def _cpu_count() -> int:
    """Logical CPUs this process may run on (0 when the count is unknown)."""
    return os.process_cpu_count() or 0


def pytest_load_initial_conftests(early_config: Any, parser: Any, args: list[str]) -> None:
    """Inject ``-n <CPUs + 2> --dist worksteal --output-sync=target`` for the full suite once xdist has registered ``-n``.

    Require the xdist plugin and either no positional paths or paths that
    normalize to ``tests``. Selection by ``-k`` or ``-m`` can still qualify.
    Skip workers, SlipCover runs, explicit worker options or xdist disablement,
    and invocations with ``--collect-only``, ``--pdb`` or ``--trace``.
    A full-suite run that stays serial for a machine reason (no xdist, or
    fewer than two CPUs) names that skip: a silent serial run reads as the
    parallel full suite while taking the serial wall time.
    """
    del parser
    if os.environ.get("PYTEST_XDIST_WORKER") or os.environ.get("SLIPCOVER_ENABLED"):
        return
    if _explicit_workers(args):
        return
    if any(flag in args for flag in _SERIAL_FLAGS):
        return
    if not _full_suite(early_config):
        return
    if not early_config.pluginmanager.has_plugin("xdist"):
        print(
            "SKIPPED-xdist: xdist not available; full suite runs serially"
            " (install the dev group for the parallel run)"
        )
        return
    cpus = _cpu_count()
    if 0 < cpus < 2:
        print(
            f"SKIPPED-xdist: only {cpus} CPU visible; full suite runs serially"
            " (worksteal injection needs at least 2 CPUs)"
        )
        return
    # Leading, so a --dist the caller passes still wins. Two workers past the
    # CPU count: many tests wait on child processes, sockets or timers, and
    # with one worker per CPU the 2-CPU suite kept its cores 61% busy (785 s);
    # four workers took 620 s and six no less. Only two extra, not a multiple:
    # each worker collects the whole suite (~25 CPU-s), which a 32-CPU run
    # would pay 32 more times for workers it cannot keep busy.
    workers = str(cpus + _EXTRA_WORKERS) if cpus else "auto"
    # Leading, so a --dist/--output-sync the caller passes still wins.
    # output-sync=target keeps one worker's output together: without it
    # parallel workers interleave teardown/failure lines and the excerpt
    # points at whichever worker ended last, not the failed test.
    args[:0] = ["-n", workers, "--dist", "worksteal", "--output-sync=target"]

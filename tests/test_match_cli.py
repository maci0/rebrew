"""Tests for watch mode and command guards in rebrew.matching.cli."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import typer
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner


def _params() -> SimpleNamespace:
    return SimpleNamespace(
        seed_c=Path("/tmp/f.c"),
        cl="cl.exe",
        inc=[],
        cflags="/O2",
        symbol="_f",
        msvc_env={},
        cc=None,
        timeout=30,
        cfg=SimpleNamespace(metadata_dir=Path("/tmp/meta"), compile_timeout=30),
        va_int=0x1000,
        target_bytes=b"\x55\x8b\xec\x5d\xc3",
    )


class TestMatchCliWatch:
    def test_watch_with_all_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matching.cli import app

        cfg = SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
            default_jobs=2,
        )
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["batch", "--watch"])
        assert result.exit_code == 2
        assert "No such option: --watch" in result.output

    def test_watch_enters_watch_mode_and_retests(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        monkeypatch.setattr("rebrew.cli.stdin_is_tty", lambda: True)
        cfg = SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
            default_jobs=2,
        )
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.matching.cli.resolve_arg_params", lambda *a, **k: _params())

        seen: dict = {}
        monkeypatch.setattr(
            "rebrew.matching.cli.run_single_ga",
            lambda *a, **k: seen.update(called=True),
        )
        captured: dict = {}
        monkeypatch.setattr(
            "rebrew.utils.watch_files",
            lambda paths, retest: captured.update(paths=paths, retest=retest),
        )
        result = CliRunner().invoke(app, ["run", "--watch", "f.c"])
        assert result.exit_code == 0
        # First invocation must enter watch mode, not run the GA itself.
        assert seen == {}
        (watched,) = captured["paths"]
        assert watched == Path("f.c").resolve()
        # Re-invoking the retest re-enters main() with watch=False → runs the GA.
        captured["retest"]()
        assert seen["called"] is True


class TestMatchAllTargets:
    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
            ignored_symbols=[],
            default_jobs=2,
            root=tmp_path,
            target_name="server_dll",
            all_targets=["server_dll", "client_exe"],
        )

    def test_runs_each_target(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matching.cli import app

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)

        def _fake_load_config(root: Path, target: str | None = None) -> SimpleNamespace:
            return SimpleNamespace(
                metadata_dir=tmp_path,
                reversed_dir=tmp_path / "src",
                module="SERVER",
                source_ext=".c",
                ignored_symbols=[],
                default_jobs=2,
                root=root,
                target_name=target or "server_dll",
                all_targets=cfg.all_targets,
            )

        monkeypatch.setattr("rebrew.config.load_config", _fake_load_config)
        seen: dict = {}
        calls: list[str] = []

        def _fake_run_all(cfg=None, **kwargs: object) -> tuple[int, int]:
            calls.append(getattr(cfg, "target_name", "?"))
            seen.setdefault("n", 0)
            seen["n"] += 1
            return (1, 0) if seen["n"] == 1 else (0, 1)

        monkeypatch.setattr("rebrew.matching.cli.run_all", _fake_run_all)
        result = CliRunner().invoke(app, ["batch", "--all-targets", "--json"])
        # Documented exit contract: 1 = no match; a failed stub fails the batch
        # (exit 0 would be a false green for CI gates).
        assert result.exit_code == 1
        assert calls == ["server_dll", "client_exe"]

        payload = cli_payload(result)
        assert payload["mode"] == "all-targets"
        assert payload["matched"] == 1
        assert payload["failed"] == 1

    def test_batch_rejects_retired_all_flag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["batch", "--all-targets", "--all"])
        assert result.exit_code == 2
        assert "No such option: --all" in result.output

    def test_one_broken_target_does_not_discard_the_others(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failing target is counted as failed; the other targets still aggregate."""
        from rebrew.matching.cli import app

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)

        def _fake_load_config(root: Path, target: str | None = None) -> SimpleNamespace:
            if target == "client_exe":
                raise FileNotFoundError(f"no config for target {target!r}")
            return SimpleNamespace(
                metadata_dir=tmp_path,
                reversed_dir=tmp_path / "src",
                module="SERVER",
                source_ext=".c",
                ignored_symbols=[],
                default_jobs=2,
                root=root,
                target_name=target or "server_dll",
                all_targets=cfg.all_targets,
            )

        monkeypatch.setattr("rebrew.config.load_config", _fake_load_config)
        calls: list[str] = []

        def _fake_run_all(cfg=None, **kwargs: object) -> tuple[int, int]:
            calls.append(getattr(cfg, "target_name", "?"))
            return 2, 0

        monkeypatch.setattr("rebrew.matching.cli.run_all", _fake_run_all)
        result = CliRunner().invoke(app, ["batch", "--all-targets", "--json"])
        # The broken target is an infrastructure failure (exit 2), not a
        # mismatch, and the healthy target still aggregates.
        assert result.exit_code == 2
        assert calls == ["server_dll"]
        payload = cli_payload(result)
        assert payload["mode"] == "all-targets"
        assert payload["matched"] == 2
        assert payload["failed"] == 0
        assert payload["errors"] == 1

    def test_dry_run_keeps_a_compiler_exception_as_exit_2(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.config.load_config",
            lambda root, target=None: SimpleNamespace(
                metadata_dir=tmp_path,
                reversed_dir=tmp_path / "src",
                module="SERVER",
                source_ext=".c",
                ignored_symbols=[],
                default_jobs=2,
                root=root,
                target_name=target or "server_dll",
                all_targets=cfg.all_targets,
            ),
        )
        seen: list[str] = []

        def _boom(cfg: Any = None, **kwargs: object) -> tuple[int, int]:
            seen.append(getattr(cfg, "target_name", "?"))
            raise RuntimeError("compiler unavailable")

        monkeypatch.setattr("rebrew.matching.cli.run_all", _boom)
        result = CliRunner().invoke(app, ["batch", "--all-targets", "--dry-run", "--json"])
        assert result.exit_code == 2
        assert seen == ["server_dll", "client_exe"]
        payload = cli_payload(result)
        assert payload["failed"] == 0
        assert payload["errors"] == 2

    def test_all_targets_watch_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["batch", "--all-targets", "--watch"])
        assert result.exit_code == 2
        assert "No such option: --watch" in result.output


class TestResolveBuildParamsSymbol:
    """--symbol must select the matching annotation in a multi-function file
    (VA/SIZE derive from it, not from the first annotation)."""

    def _make_multi(self, tmp_path: Path) -> Path:
        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        f = src / "multi.c"
        write_source(
            f,
            "/* ADDRESS: SERVER 0x401000 */\n\nint first_fn(void) { return 0; }\n\n/* ADDRESS: SERVER 0x401100 */\n\nint second_fn(void) { return 1; }\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x401000": {"kind": "FUNCTION", "size": 64},
                "SERVER.0x401100": {"kind": "FUNCTION", "size": 128},
            },
        )
        return f

    def _prepare(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Any, Path]:
        from bin_util import make_pe

        from rebrew.config import load_config

        toml = tmp_path / "rebrew-project.toml"
        toml.write_text(
            '[project]\ndefault_target = "server"\n\n'
            "[targets.server]\n"
            'binary = "x.dll"\nformat = "pe"\narch = "x86_32"\n'
            'reversed_dir = "src/SERVER"\nmodule = "SERVER"\n',
            encoding="utf-8",
        )
        cfg = load_config(tmp_path)
        (tmp_path / "x.dll").write_bytes(
            make_pe(b"\x55\x8b\xec\x5d\xc3" * 120, image_base=0x400000)
        )
        f = self._make_multi(tmp_path)
        monkeypatch.chdir(tmp_path)
        return cfg, f

    def test_selects_matching_annotation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import resolve_build_params

        cfg, f = self._prepare(tmp_path, monkeypatch)

        params = resolve_build_params(
            cfg, str(f), None, None, None, "_second_fn", None, None, False, True
        )
        assert params.symbol == "_second_fn"
        assert params.va_int == 0x401100
        assert params.target_size == 128

    def test_no_symbol_falls_back_to_first(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import resolve_build_params

        cfg, f = self._prepare(tmp_path, monkeypatch)

        params = resolve_build_params(cfg, str(f), None, None, None, None, None, None, False, True)
        assert params.symbol == "_first_fn"
        assert params.va_int == 0x401000
        assert params.target_size == 64

    def test_cl_override_backslash_path_survives(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A ``--compiler`` override with a Windows path keeps its backslashes.

        POSIX ``shlex.split`` ate every ``\\`` (``C:toolscl.exe``) and the
        bare-space rejoin split a spaced path in two; downstream
        re-splits with ``safe_shlex_split``, so the stored override must
        round-trip through it as one argv element.
        """
        from rebrew.matching.cli import resolve_build_params
        from rebrew.utils import safe_shlex_split

        cfg, f = self._prepare(tmp_path, monkeypatch)
        cl_dir = tmp_path / "tools"
        cl_dir.mkdir(exist_ok=True)
        (cl_dir / "CL.EXE").touch()
        params = resolve_build_params(
            cfg, str(f), r"wine tools\CL.EXE", None, None, "_first_fn", None, None, False, True
        )
        parts = safe_shlex_split(params.cl)
        assert parts == ["wine", str(cl_dir / "CL.EXE")]

    def test_va_selects_matching_annotation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """resolve_build_params with target_va set must select THAT annotation
        in a multi-function file, not the first one (workflow: `rebrew
        diff/match/prove 0x<va>` was diffing the wrong function)."""
        from rebrew.matching.cli import resolve_build_params

        cfg, f = self._prepare(tmp_path, monkeypatch)

        params = resolve_build_params(
            cfg, str(f), None, None, None, None, "0x401100", None, False, True
        )
        assert params.symbol == "_second_fn"
        assert params.va_int == 0x401100
        assert params.target_size == 128


class TestFindFunctionRange:
    """_find_function_range — GA mutation scoping helper."""

    def test_finds_matching_function(self) -> None:
        from rebrew.matching.ga import _find_function_range

        src = """int helper(void) { return 0; }

int target_fn(int x) {
    return x + 1;
}

int other(void) { return 2; }
"""
        r = _find_function_range(src, "_target_fn")
        assert r is not None
        assert "target_fn" in src[r[0] : r[1]]
        assert "helper" not in src[r[0] : r[1]]

    def test_underscore_prefix_optional(self) -> None:
        from rebrew.matching.ga import _find_function_range

        src = "int foo(void) { return 1; }"
        r = _find_function_range(src, "foo")
        assert r is not None
        assert "foo" in src[r[0] : r[1]]

    def test_decorated_symbol_scopes_the_c_function(self) -> None:
        """``name@@N``, ``@name@N``, and ``_name@N`` are the C function ``name``.

        ``lstrip("_")`` left the decoration in the name, so the GA scored
        the whole file.
        """
        from rebrew.matching.ga import _find_function_range

        src = """int other(void) { return 0; }
int __stdcall sleepish(int a) { return a; }
int __vectorcall hook(int a, int b, int c) { return a; }
int __fastcall keeps(int a) { return a; }
"""
        for symbol, name in (
            ("_sleepish@4", "sleepish"),
            ("hook@@12", "hook"),
            ("@keeps@4", "keeps"),
        ):
            found = _find_function_range(src, symbol)
            assert found is not None, symbol
            body = src[found[0] : found[1]]
            assert name in body
            assert "other" not in body

    def test_double_underscore_scopes_the_underscored_name(self) -> None:
        """``__foo`` is the function ``_foo``. ``lstrip`` made it ``foo``."""
        from rebrew.matching.ga import _find_function_range

        src = "int foo(void) { return 1; }\nint _foo(void) { return 2; }\n"
        found = _find_function_range(src, "__foo")
        assert found is not None
        body = src[found[0] : found[1]]
        assert "_foo" in body
        assert "return 1" not in body
        # ``_foo`` is still the cdecl symbol of ``foo``.
        cdecl = _find_function_range(src, "_foo")
        assert cdecl is not None
        assert "return 1" in src[cdecl[0] : cdecl[1]]

    def test_missing_symbol_returns_none(self) -> None:
        from rebrew.matching.ga import _find_function_range

        src = "int foo(void) { return 1; }"
        assert _find_function_range(src, "_nonexistent") is None

    def test_non_c_garbage_returns_none(self) -> None:
        from rebrew.matching.ga import _find_function_range

        assert _find_function_range("not c at all", "_foo") is None

    def test_cp1252_seed_is_scoped_by_byte_offsets(self) -> None:
        """A cp1252 seed (read_compile_source: surrogateescape) still scopes."""
        from rebrew.matching.ga import _find_function_range

        raw = b'const char *s = "Caf\xe9";\nint foo(void) { return 1; }\n'
        src = raw.decode("utf-8", errors="surrogateescape")
        r = _find_function_range(src, "_foo")
        assert r is not None
        assert raw[r[0] : r[1]] == b"int foo(void) { return 1; }"

    def test_set_target_range_scopes_cursor(self) -> None:
        """set_target_range must restrict mutation queries to the byte window."""
        from rebrew.matcher import ast_engine
        from rebrew.matcher.mutations.queries import LazyQuery
        from rebrew.matcher.mutations.runtime import query_cursor, set_target_range

        src = b"int a(void) { return 1; } int b(void) { return 2; }"
        set_target_range(0, len(b"int a(void) { return 1; } "))  # only function a
        try:
            q = LazyQuery(
                ast_engine.C_LANGUAGE,
                "(function_definition declarator: (function_declarator declarator: (identifier) @name)) @fn",
            )
            tree = ast_engine.parse_c_ast(src)
            cursor = query_cursor(q)
            names = []
            for m in cursor.matches(tree.root_node):
                captures = m[1] if isinstance(m, tuple) else m.captures
                if "name" in captures:
                    names.append(captures["name"][0].text.decode())
            assert names == ["a"]  # function b is outside the range
        finally:
            set_target_range(None, None)

    def test_lazy_query_first_use_is_thread_safe(self) -> None:
        """Parallel GA workers share module-level _LazyQuery singletons.

        First-use compilation must not race: two threads observing
        ``_query is None`` would both construct a Query (GIL may release
        inside the constructor) and leave an inconsistent handle.
        """
        import threading

        from rebrew.matcher import ast_engine
        from rebrew.matcher.mutations.queries import LazyQuery

        q = LazyQuery(ast_engine.C_LANGUAGE, "(identifier) @id")
        results: list[object] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(16)
        lock = threading.Lock()

        def _worker() -> None:
            try:
                barrier.wait(timeout=30)
                compiled = q.get()
                with lock:
                    results.append(compiled)
            except BaseException as exc:
                with lock:
                    errors.append(exc)

        from thread_util import join_all

        threads = [threading.Thread(target=_worker) for _ in range(16)]
        for t in threads:
            t.start()
        join_all(threads, timeout=60)
        assert errors == []
        assert len(results) == 16
        assert len({id(r) for r in results}) == 1
        assert q._query is results[0]


class TestSeedKunaHelp:
    def test_seed_kuna_help_has_no_em_dash(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matching.cli import app

        monkeypatch.setenv("COLUMNS", "200")
        help_text = CliRunner().invoke(app, ["run", "--help"])
        assert help_text.exit_code == 0
        rendered = help_text.output
        assert "kuna \u2014" not in rendered
        assert "kuna, requires the `kuna` binary on PATH" in rendered


class TestMatchCliDryRun:
    """Dry-run guards for matching commands and seed previews."""

    def test_single_function_dry_run_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        cfg = SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
            default_jobs=2,
        )
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)

        def _boom(*args: object, **kwargs: object) -> None:
            raise AssertionError("run_single_ga ran for a single function under --dry-run")

        monkeypatch.setattr("rebrew.matching.cli.run_single_ga", _boom)
        result = CliRunner().invoke(app, ["run", "--dry-run", "f.c"])
        assert result.exit_code == 2
        assert "--dry-run requires --seed-llm" in result.output

    @pytest.mark.parametrize("operation", ["flags", "toolchains"])
    def test_compiler_sweeps_reject_preview_before_loading_config(
        self, operation: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        def unexpected(**kwargs: Any) -> None:
            raise AssertionError("unsupported option reached project loading")

        monkeypatch.setattr("rebrew.matching.cli.require_config", unexpected)
        result = CliRunner().invoke(app, [operation, "f.c", "--dry-run"])
        assert result.exit_code == 2
        assert "No such option" in result.output


class TestAllTargetsParallel:
    """Matching splits the job budget across targets when enough jobs are available."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
            ignored_symbols=[],
            default_jobs=4,
            root=tmp_path,
            target_name="server_dll",
            all_targets=["server_dll", "client_exe"],
        )

    def test_jobs_split_across_targets(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.matching.cli import app

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.config.load_config",
            lambda root, target=None: SimpleNamespace(
                metadata_dir=tmp_path,
                reversed_dir=tmp_path / "src",
                module="SERVER",
                source_ext=".c",
                ignored_symbols=[],
                default_jobs=4,
                root=root,
                target_name=target or "server_dll",
                all_targets=cfg.all_targets,
            ),
        )
        job_args: list[int] = []

        def _fake_run_all(cfg=None, **kwargs: object) -> tuple[int, int]:
            job_args.append(int(kwargs.get("jobs", 0)))
            return (1, 0)

        monkeypatch.setattr("rebrew.matching.cli.run_all", _fake_run_all)
        result = CliRunner().invoke(app, ["batch", "--all-targets", "--json"])
        assert result.exit_code == 0
        # 4 jobs over 2 targets → 2 each; total wine concurrency stays ~4.
        assert job_args == [2, 2]

    def test_single_target_keeps_full_jobs(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.matching.cli import app

        cfg = self._cfg(tmp_path)
        cfg.all_targets = ["server_dll"]
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        job_args: list[int] = []

        def _fake_run_all(cfg=None, **kwargs: object) -> tuple[int, int]:
            job_args.append(int(kwargs.get("jobs", 0)))
            return (1, 0)

        monkeypatch.setattr("rebrew.matching.cli.run_all", _fake_run_all)
        result = CliRunner().invoke(app, ["batch", "--all-targets", "--json"])
        assert result.exit_code == 0
        assert job_args == [4]  # no split needed

    def test_many_targets_capped_at_jobs(self, tmp_path: Path, monkeypatch) -> None:
        """More targets than --jobs must not run every target at once."""
        from rebrew.matching.cli import app
        from rebrew.utils import ContextThreadPoolExecutor as RealPool

        cfg = self._cfg(tmp_path)
        cfg.all_targets = [f"t{i}" for i in range(8)]
        cfg.default_jobs = 4
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.config.load_config",
            lambda root, target=None: SimpleNamespace(
                metadata_dir=tmp_path,
                reversed_dir=tmp_path / "src",
                module="SERVER",
                source_ext=".c",
                ignored_symbols=[],
                default_jobs=4,
                root=root,
                target_name=target or "t0",
                all_targets=cfg.all_targets,
            ),
        )
        job_args: list[int] = []
        pool_sizes: list[int] = []

        def _fake_run_all(cfg=None, **kwargs: object) -> tuple[int, int]:
            job_args.append(int(kwargs.get("jobs", 0)))
            return (1, 0)

        class _CapturingPool(RealPool):
            def __init__(self, *args: object, **kwargs: object) -> None:
                pool_sizes.append(int(kwargs.get("max_workers") or args[0]))
                super().__init__(*args, **kwargs)

        monkeypatch.setattr("rebrew.matching.cli.run_all", _fake_run_all)
        # Patch where interruptible_pool builds its executor.
        import rebrew.utils as _utils_mod

        monkeypatch.setattr(_utils_mod, "ContextThreadPoolExecutor", _CapturingPool)
        result = CliRunner().invoke(app, ["batch", "--all-targets", "--json"])
        assert result.exit_code == 0
        # 4 jobs cap concurrent targets at 4; each gets jobs//4 = 1.
        assert job_args == [1] * 8
        assert pool_sizes == [4]

    def test_banded_targets_match_serial_counts_and_run_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Banded ``--all-targets`` must equal the serial aggregate, job for job.

        With more targets than jobs, completion order reverses on
        purpose: in the banded run t0 blocks on an event t1 sets after
        recording itself, so t1 provably completes first (the old sleep
        stagger recorded submission under lock before sleeping, so
        witnessed order was scheduling noise, never asserted). The
        thread pool used here is the real ``interruptible_pool`` (not
        the capturing pool above), so a band starting late, a target
        run twice, or a fallen-back-to-serial path fails: counts must
        match the ``--jobs 1`` run exactly, every target must run
        exactly once per run, and the banded run must really use
        worker threads.
        """
        import threading

        from rebrew.matching.cli import app

        cfg = self._cfg(tmp_path)
        names = [f"t{i}" for i in range(5)]
        cfg.all_targets = names
        cfg.default_jobs = 3
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.config.load_config",
            lambda root, target=None: SimpleNamespace(
                metadata_dir=tmp_path,
                reversed_dir=tmp_path / "src",
                module="SERVER",
                source_ext=".c",
                ignored_symbols=[],
                default_jobs=3,
                root=root,
                target_name=target or "t0",
                all_targets=names,
            ),
        )
        calls: list[str] = []
        lock = threading.Lock()
        worker_threads: set[int] = set()
        main_thread = threading.get_ident()
        releaser_done = threading.Event()
        banded_mode = True

        def _fake_run_all(cfg=None, **kwargs: object) -> tuple[int, int]:
            name = getattr(cfg, "target_name", "?")
            idx = names.index(name) if name in names else 0
            if banded_mode and idx == 1:
                with lock:
                    calls.append(name)
                    worker_threads.add(threading.get_ident())
                releaser_done.set()
            elif banded_mode and idx == 0:
                # Timeout: a serial fallback runs t0 first and would wait
                # forever for t1; proceed and fail below instead.
                releaser_done.wait(timeout=5)
                with lock:
                    calls.append(name)
                    worker_threads.add(threading.get_ident())
            else:
                with lock:
                    calls.append(name)
                    worker_threads.add(threading.get_ident())
            return (idx % 2, 1 - idx % 2)

        monkeypatch.setattr("rebrew.matching.cli.run_all", _fake_run_all)

        worker_threads.clear()
        calls.clear()
        releaser_done.clear()
        banded = CliRunner().invoke(app, ["batch", "--all-targets", "--json"])
        banded_calls = list(calls)
        banded_threads = set(worker_threads)

        # Witness: t1 completed before t0 recorded completion.
        assert banded_calls.index("t1") < banded_calls.index("t0"), banded_calls
        assert banded_threads - {main_thread}, "banded run used no worker threads"
        banded_mode = False
        worker_threads.clear()
        calls.clear()
        serial = CliRunner().invoke(app, ["batch", "--all-targets", "--json", "--jobs", "1"])
        serial_calls = list(calls)

        assert banded.exit_code == serial.exit_code == 1
        assert cli_payload(banded) == cli_payload(serial)
        assert sorted(banded_calls) == sorted(names)
        assert sorted(serial_calls) == sorted(names)
        assert banded_threads - {main_thread}, "banded run used no worker threads"
        # Planted fault: dropping the first target must fail the every-job compare.
        assert sorted(banded_calls) != sorted(names[1:])


class TestMatchCliLink:
    """PRD 04: rebrew match run --link threads a linker command into the linked GA."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
            default_jobs=2,
            compile_timeout=30,
            compiler_profile="mingw-16.2.0",
            posix_style=True,
        )

    def test_link_reaches_linked_build_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        cfg = self._cfg(tmp_path)
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.matching.cli.resolve_arg_params",
            lambda *a, **k: _params(),
        )
        captured: dict = {}
        monkeypatch.setattr(
            "rebrew.matching.cli.run_single_ga",
            lambda *a, **k: captured.update(args=a, kwargs=k),
        )
        result = CliRunner().invoke(
            app, ["run", "--no-compare-obj", "--link", "link /SUBSYSTEM:WINDOWS", "f.c"]
        )
        assert result.exit_code == 0, result.output
        # The linked build path (compare_obj=False) receives --link by keyword.
        assert captured["args"][5] is False  # compare_obj=False
        assert captured["kwargs"]["link"] == "link /SUBSYSTEM:WINDOWS"


class TestKunaSeed:
    @pytest.mark.parametrize(
        ("candidate", "expected", "selected_name"),
        [
            ("int FUN_00401000(void) { return 1; }\n", ["int f(void) { return 1; }\n"], "f"),
            ("int FUN_00401000(int n) { return n; }\n", None, "f"),
            ("int FUN_00401000(void) { return f(); }\n", None, "f"),
            ("int FUN_00401000(void) { return 1; }" + " " * 8000, None, "f"),
            ("int orig(void) {" + "orig();" * 600 + "return 1; }", None, "selected_" + "x" * 70),
        ],
    )
    def test_kuna_seed_injected_into_ga(
        self,
        tmp_path: Path,
        monkeypatch,
        candidate: str,
        expected: list[str] | None,
        selected_name: str,
    ) -> None:
        """--seed-kuna fetches Kuna's decompilation, fixes it, and injects it
        into the GA's initial population (extra_seeds)."""
        from types import SimpleNamespace

        import rebrew.decompiler as dc_mod
        import rebrew.matching.run as match_mod

        seen: dict = {}

        class FakeGA:
            def __init__(self, *a, **k) -> None:
                seen["extra_seeds"] = k.get("extra_seeds")

            def run(self, clock=None):
                return ("src", 50.0)

            def close(self):
                pass

            pairs_count = 0
            elapsed_sec = 1.0
            stagnant_gens = 0
            rng_seed = 0

        monkeypatch.setattr(match_mod, "BinaryMatchingGA", FakeGA)
        monkeypatch.setattr(
            dc_mod,
            "kuna_seed_source",
            lambda b, va, root: candidate,
        )

        cfg = SimpleNamespace(
            target_binary=tmp_path / "x.exe",
            root=tmp_path,
            compile_timeout=60,
            posix_style=False,
            compiler_profile="mingw-16.2.0",
        )
        p = SimpleNamespace(
            cfg=cfg,
            seed_src=f"int {selected_name}(void) {{ return 0; }}\n",
            seed_c=tmp_path / "f.c",
            target_bytes=b"\x90" * 8,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_" + selected_name,
            va_int=0x401000,
            msvc_env=None,
            cc=None,
            target_size=8,
        )
        import typer

        with pytest.raises(typer.Exit):
            # best_score 50.0 → the no-match exit contract (EXIT_MISMATCH);
            # the seeding assertion below is what this test checks.
            match_mod.run_single_ga(
                p,
                out_dir=str(tmp_path / "out"),
                pop_size=4,
                generations=1,
                jobs=1,
                compare_obj=False,
                lib=None,
                ldflags=None,
                seed=None,
                json_output=False,
                extra_seed=None,
                no_seed=False,
                kuna_seed=True,
            )
        # Presence first: four params expect None, which an unconstructed
        # FakeGA (empty ``seen``) would also satisfy via ``.get``.
        assert "extra_seeds" in seen, seen
        assert seen["extra_seeds"] == expected

    def test_kuna_seed_dry_run_skips_ga(self, tmp_path: Path, monkeypatch) -> None:
        """--seed-kuna --dry-run prints the fixed decompilation and returns
        without constructing the GA."""
        from types import SimpleNamespace

        import rebrew.decompiler as dc_mod
        import rebrew.matching.run as match_mod

        constructed: list = []

        class FakeGA:
            def __init__(self, *a, **k) -> None:
                constructed.append(a)

        monkeypatch.setattr(match_mod, "BinaryMatchingGA", FakeGA)
        monkeypatch.setattr(
            dc_mod, "kuna_seed_source", lambda b, va, root: "int f(void) { return 2; }\n"
        )
        p = SimpleNamespace(
            cfg=SimpleNamespace(target_binary=tmp_path / "x.exe", root=tmp_path),
            seed_src="int f(void) { return 0; }",
            symbol="_f",
            va_int=0x401000,
        )
        match_mod.run_single_ga(
            p,
            out_dir=str(tmp_path / "out"),
            pop_size=4,
            generations=1,
            jobs=1,
            compare_obj=False,
            lib=None,
            ldflags=None,
            seed=None,
            json_output=False,
            extra_seed=None,
            no_seed=False,
            kuna_seed=True,
            dry_run=True,
        )
        assert constructed == []  # the GA must not run under --dry-run


class TestLlmSeedMisconfiguration:
    """An invalid [llm] setting must not unwind out of a GA run.

    llm_config raises ConfigError (a ValueError) on a bad endpoint, an
    unpinned model alias, or an unparsable budget.  Letting that escape
    kills a run that may already be hours into Wine compiles.
    """

    @staticmethod
    def _params(tmp_path: Path) -> SimpleNamespace:
        return SimpleNamespace(
            cfg=SimpleNamespace(
                target_binary=tmp_path / "x.exe",
                root=tmp_path,
                compile_timeout=60,
                posix_style=False,
                compiler_profile="mingw-16.2.0",
            ),
            seed_src="int f(void) { return 0; }\n",
            seed_c=tmp_path / "f.c",
            target_bytes=b"\x90" * 8,
            cl="cl",
            inc="",
            cflags="/O2",
            symbol="_f",
            va_int=0x401000,
            msvc_env=None,
            cc=None,
            target_size=8,
        )

    def test_ga_runs_without_llm_seeds(self, tmp_path: Path, monkeypatch, capsys) -> None:
        import rebrew.matching.run as match_mod

        seen: dict = {}

        class FakeGA:
            def __init__(self, *a, **k) -> None:
                seen["extra_seeds"] = k.get("extra_seeds")

            def run(self, clock=None):
                return ("src", 50.0)

            def close(self):
                pass

            pairs_count = 0
            elapsed_sec = 1.0
            stagnant_gens = 0
            rng_seed = 0

        monkeypatch.setattr(match_mod, "BinaryMatchingGA", FakeGA)
        monkeypatch.setenv("REBREW_LLM_ENDPOINT", "https://llm.example/v1")
        monkeypatch.setenv("REBREW_LLM_MODEL", "latest")

        p = self._params(tmp_path)
        p.cfg.llm_endpoint = ""
        p.cfg.llm_api_key = ""
        p.cfg.llm_model = ""
        with pytest.raises(typer.Exit):
            match_mod.run_single_ga(
                p,
                out_dir=str(tmp_path / "out"),
                pop_size=4,
                generations=1,
                jobs=1,
                compare_obj=False,
                lib=None,
                ldflags=None,
                seed=None,
                json_output=False,
                extra_seed=None,
                no_seed=False,
                llm_seed=True,
            )
        captured = capsys.readouterr()
        out = captured.out + captured.err
        assert "misconfigured" in out
        assert "unpinned alias" in out
        assert "extra_seeds" in seen, seen  # the GA ran...
        assert seen["extra_seeds"] is None  # ...seeded from source only

    def test_config_value_cannot_inject_console_markup(
        self, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        """A tagged budget value reports as text instead of unwinding the run.

        llm_config interpolates the offending value into its message, and
        rebrew.cli.console is a Rich Console that reads [...] as markup: a
        closing tag with nothing open raises MarkupError, which would abort a
        GA the surrounding code promises to degrade instead.
        """
        import rebrew.matching.run as match_mod

        seen: dict = {}

        class FakeGA:
            def __init__(self, *a, **k) -> None:
                seen["extra_seeds"] = k.get("extra_seeds")

            def run(self, clock=None):
                return ("src", 50.0)

            def close(self):
                pass

            pairs_count = 0
            elapsed_sec = 1.0
            stagnant_gens = 0
            rng_seed = 0

        monkeypatch.setattr(match_mod, "BinaryMatchingGA", FakeGA)
        monkeypatch.setenv("REBREW_LLM_ENDPOINT", "https://llm.example/v1")
        monkeypatch.setenv("REBREW_LLM_MAX_REQUESTS", "[/]not-a-number")

        p = self._params(tmp_path)
        p.cfg.llm_endpoint = ""
        p.cfg.llm_api_key = ""
        p.cfg.llm_model = ""
        with pytest.raises(typer.Exit):
            match_mod.run_single_ga(
                p,
                out_dir=str(tmp_path / "out"),
                pop_size=4,
                generations=1,
                jobs=1,
                compare_obj=False,
                lib=None,
                ldflags=None,
                seed=None,
                json_output=False,
                extra_seed=None,
                no_seed=False,
                llm_seed=True,
            )
        captured = capsys.readouterr()
        out = captured.out + captured.err
        assert "misconfigured" in out
        assert "not-a-number" in out  # the tag is shown, not interpreted
        assert "extra_seeds" in seen, seen
        assert seen["extra_seeds"] is None

    def test_dry_run_skips_the_ga(self, tmp_path: Path, monkeypatch) -> None:
        import rebrew.matching.run as match_mod

        constructed: list = []

        class FakeGA:
            def __init__(self, *a, **k) -> None:
                constructed.append(a)

        monkeypatch.setattr(match_mod, "BinaryMatchingGA", FakeGA)
        monkeypatch.setenv("REBREW_LLM_ENDPOINT", "https://llm.example/v1")
        monkeypatch.setenv("REBREW_LLM_MAX_REQUESTS", "many")

        p = self._params(tmp_path)
        p.cfg.llm_endpoint = ""
        p.cfg.llm_api_key = ""
        p.cfg.llm_model = ""
        match_mod.run_single_ga(
            p,
            out_dir=str(tmp_path / "out"),
            pop_size=4,
            generations=1,
            jobs=1,
            compare_obj=False,
            lib=None,
            ldflags=None,
            seed=None,
            json_output=False,
            extra_seed=None,
            no_seed=False,
            llm_seed=True,
            dry_run=True,
        )
        assert constructed == []  # nothing to bill, nothing to preview


class TestMatchOptionContracts:
    @pytest.mark.parametrize("option", ["--cl", "--inc"])
    def test_toolchain_sweep_rejects_overridden_profile_inputs(
        self, monkeypatch: pytest.MonkeyPatch, option: str
    ) -> None:
        from rebrew.matching.cli import app

        def _unexpected(**kwargs: object) -> None:
            pytest.fail("an invalid option reached the search writer")

        monkeypatch.setattr("rebrew.matching.cli.execute_search", _unexpected)
        result = CliRunner().invoke(app, ["toolchains", "f.c", option, "override"])
        assert result.exit_code == 2, result.output
        assert "No such option" in result.output

    @pytest.mark.parametrize("operation", ["flags", "toolchains"])
    @pytest.mark.parametrize(
        "options",
        [
            ["--output", "results"],
            ["--compare-obj"],
            ["--no-compare-obj"],
            ["--lib", "lib"],
            ["--link", "link.exe"],
            ["--ldflags", "/DEBUG"],
        ],
    )
    def test_sweeps_reject_unused_build_options(
        self, monkeypatch: pytest.MonkeyPatch, operation: str, options: list[str]
    ) -> None:
        from rebrew.matching.cli import app

        def _unexpected(**kwargs: object) -> None:
            pytest.fail("an invalid option reached the search writer")

        monkeypatch.setattr("rebrew.matching.cli.execute_search", _unexpected)
        result = CliRunner().invoke(app, [operation, "f.c", *options])
        assert result.exit_code == 2, result.output
        assert "No such option" in result.output

    @pytest.mark.parametrize("options", [["--jobs", "2"], ["--tier", "quick"]])
    def test_toolchain_sweep_requires_flags_for_flag_tuning(
        self, monkeypatch: pytest.MonkeyPatch, options: list[str]
    ) -> None:
        from rebrew.matching.cli import app

        def _unexpected(**kwargs: object) -> None:
            pytest.fail("an inapplicable option reached the search writer")

        monkeypatch.setattr("rebrew.matching.cli.execute_search", _unexpected)
        result = CliRunner().invoke(app, ["toolchains", "f.c", *options, "--json"])
        assert result.exit_code == 2, result.output
        assert "requires --flags" in cli_payload(result)["error"]

    def test_toolchain_flag_sweep_forwards_tuning_to_driver(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        monkeypatch.setattr(
            "rebrew.matching.cli.require_config", lambda **kw: SimpleNamespace(default_jobs=4)
        )
        monkeypatch.setattr("rebrew.matching.cli.resolve_arg_params", lambda *a, **kw: _params())
        seen: dict = {}

        def _sweep(*args: object, **kwargs: object) -> None:
            seen["args"] = args
            seen["kwargs"] = kwargs

        monkeypatch.setattr("rebrew.matching.cli.run_single_toolchain_flag_sweep", _sweep)
        result = CliRunner().invoke(
            app, ["toolchains", "f.c", "--flags", "--jobs", "2", "--tier", "quick", "--json"]
        )
        assert result.exit_code == 0, result.output
        assert seen["args"][1:4] == ("quick", 2, True)

    @pytest.mark.parametrize(
        "options",
        [
            ["--ignore-lint"],
            ["--seed-file", "solved.c"],
            ["--no-seeds"],
            ["--seed-kuna"],
        ],
    )
    def test_batch_rejects_single_function_options_before_execution(
        self, monkeypatch: pytest.MonkeyPatch, options: list[str]
    ) -> None:
        from rebrew.matching.cli import app

        def _unexpected(**kwargs: object) -> None:
            pytest.fail("an invalid option reached the search writer")

        monkeypatch.setattr("rebrew.matching.cli.execute_search", _unexpected)
        result = CliRunner().invoke(app, ["batch", *options])
        assert result.exit_code == 2, result.output
        assert "No such option" in result.output

    @pytest.mark.parametrize(
        "options",
        [
            ["--resume"],
            ["--seed-solutions-file", "runs.jsonl"],
            ["--seed-solved"],
            ["--no-seed-solved"],
        ],
    )
    def test_run_rejects_batch_options_before_execution(
        self, monkeypatch: pytest.MonkeyPatch, options: list[str]
    ) -> None:
        from rebrew.matching.cli import app

        def _unexpected(**kwargs: object) -> None:
            pytest.fail("an invalid option reached the search writer")

        monkeypatch.setattr("rebrew.matching.cli.execute_search", _unexpected)
        result = CliRunner().invoke(app, ["run", "f.c", *options])
        assert result.exit_code == 2, result.output
        assert "No such option" in result.output

    def test_negative_batch_limit_fails_before_execution(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        def _unexpected(**kwargs: object) -> None:
            pytest.fail("a negative limit reached the search writer")

        monkeypatch.setattr("rebrew.matching.cli.execute_search", _unexpected)
        result = CliRunner().invoke(app, ["batch", "--max-stubs", "-1"])
        assert result.exit_code == 2, result.output
        assert "--max-stubs" in result.output

    def test_batch_retains_resume_and_seeding_controls(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        cfg = SimpleNamespace(root=tmp_path, default_jobs=2)
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        seen: dict = {}

        def _run_all(**kwargs: object) -> tuple[int, int]:
            seen.update(kwargs)
            return 0, 0

        monkeypatch.setattr("rebrew.matching.cli.run_all", _run_all)
        result = CliRunner().invoke(
            app,
            [
                "batch",
                "--resume",
                "--seed-solutions-file",
                "runs.jsonl",
                "--no-seed-solved",
                "--max-stubs",
                "0",
                "--dry-run",
            ],
        )
        assert result.exit_code == 0, result.output
        assert seen["resume"] is True
        assert seen["seed_solutions_path"] == Path("runs.jsonl")
        assert seen["seed_from_solved"] is False
        assert seen["max_stubs"] == 0

    @pytest.mark.parametrize("operation", ["run", "batch", "flags", "toolchains"])
    def test_help_uses_operation_specific_panels(self, operation: str) -> None:
        from rebrew.matching.cli import app

        result = CliRunner().invoke(app, [operation, "--help"])
        assert result.exit_code == 0, result.output
        assert "Single-Function" not in result.output
        assert "Batch Mode" not in result.output
        if operation in ("flags", "toolchains"):
            assert "GA Tuning" not in result.output


class TestMatchRunCount:
    """``rebrew match run --count`` states the GA's compile ceiling and compiles nothing."""

    @staticmethod
    def _staged(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = SimpleNamespace(
            metadata_dir=tmp_path,
            reversed_dir=tmp_path / "src",
            module="SERVER",
            source_ext=".c",
            default_jobs=2,
        )
        monkeypatch.setattr("rebrew.matching.cli.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.matching.cli.resolve_arg_params", lambda *a, **k: _params())

        def _boom(*args: object, **kwargs: object) -> None:
            raise AssertionError("the GA ran under --count")

        monkeypatch.setattr("rebrew.matching.cli.run_single_ga", _boom)

    def test_count_is_every_member_of_every_generation_and_the_ceiling_check(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matching.cli import app

        self._staged(tmp_path, monkeypatch)
        result = CliRunner().invoke(app, ["run", "-g", "3", "-p", "5", "--count", "--json", "f.c"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result) == {"candidates": 3 * 5 + 1}

    @pytest.mark.parametrize("seeding", [["--seed-file", "other.c"], ["--seed-llm"]])
    def test_extra_seeds_have_no_count(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, seeding: list[str]
    ) -> None:
        from rebrew.matching.cli import app

        self._staged(tmp_path, monkeypatch)
        result = CliRunner().invoke(app, ["run", *seeding, "--count", "--json", "f.c"])
        assert result.exit_code != 0
        assert "--count cannot bound a search with extra seeds" in result.output

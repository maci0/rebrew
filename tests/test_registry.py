"""Tests for declarative component registration (rebrew.registry).

Covers entry-point discovery, import failure reporting, the single-source
conflict policy, and each registry's merge path (toolchains, decompiler
backends, GA mutations, CLI commands).
"""

from __future__ import annotations

import contextlib
import logging
import random
import sys
import threading
import tomllib
import types
from pathlib import Path
from types import SimpleNamespace
from typing import Any
lazy from collections.abc import Generator

import pytest
import typer
from cli_json import cli_payload
from rich.console import Console
from typer.testing import CliRunner

from rebrew.registry import (
    RegistryError,
    entry_point_registrations,
    import_registration,
    iter_optional_callables,
    merge_into,
    merge_provider_dict,
)


def test_registry_public_all() -> None:
    """Star-imports must not leak typing/stdlib names into consumer namespaces."""
    import rebrew.registry as reg

    assert reg.__all__ == [
        "Registration",
        "RegistryError",
        "entry_point_registrations",
        "import_registration",
        "iter_optional_callables",
        "iter_optional_provider_dicts",
        "load_registration_optional",
        "merge_into",
        "merge_provider_dict",
        "refresh_all",
    ]
    for name in reg.__all__:
        assert getattr(reg, name, None) is not None, name
    ns: dict[str, Any] = {}
    exec("from rebrew.registry import *", ns)  # noqa: S102
    exported = {k for k in ns if not k.startswith("_")}
    assert exported == set(reg.__all__)


#: Interpreter thread switch interval (seconds) while a test races readers
#: against a writer, so the threads alternate within one publish.
_RACE_SWITCH_INTERVAL = 1e-6


@contextlib.contextmanager
def _fine_thread_switching() -> Generator[None]:
    """Run the body with :data:`_RACE_SWITCH_INTERVAL`, restoring the previous interval."""
    previous = sys.getswitchinterval()
    sys.setswitchinterval(_RACE_SWITCH_INTERVAL)
    try:
        yield
    finally:
        sys.setswitchinterval(previous)


def _fake_entry_points(**groups: list[tuple[str, str]]) -> Any:
    """A stand-in for ``importlib.metadata.entry_points()`` (a callable).

    ``group -> [(name, value), ...]`` — each value is ``module`` or
    ``module:attr``, exactly the shape of a setuptools entry point."""

    def _entry_points() -> SimpleNamespace:
        def _select(group: str) -> list[SimpleNamespace]:
            return [SimpleNamespace(name=n, value=v) for n, v in groups.get(group, ())]

        return SimpleNamespace(select=_select)

    return _entry_points


def _install_fake_module(
    monkeypatch: pytest.MonkeyPatch, name: str, **attrs: Any
) -> types.ModuleType:
    """Insert an importable fake module into sys.modules (importlib hits it).

    Registered through ``monkeypatch.setitem`` so the entry is gone again when
    the test ends: a bare ``sys.modules[name] = mod`` leaves every fake plugin
    importable for the rest of the session.
    """
    mod = types.ModuleType(name)
    for k, v in attrs.items():
        setattr(mod, k, v)
    monkeypatch.setitem(sys.modules, name, mod)
    return mod


#: ``DetectionTables`` field -> the module global a refresh rebinds beside it.
_DETECTION_FIELDS = {
    "profile_compat": "PROFILE_COMPAT_ALL",
    "rich_build_profiles": "RICH_BUILD_PROFILES_ALL",
    "linker_era_profiles": "LINKER_ERA_PROFILES_ALL",
    "detectors": "_PLUGIN_DETECTORS",
}


def _publish_detection_tables(monkeypatch: pytest.MonkeyPatch, **fields: Any) -> None:
    """Republish the detection snapshot with *fields* replaced.

    Readers take :func:`rebrew.toolchain_detect.detection_tables`, so a fixture
    that patched one module global alone would no longer be what any reader
    sees — it would be testing a fiction.
    """
    import dataclasses

    import rebrew.toolchain_detect as td

    for field, value in fields.items():
        monkeypatch.setattr(td, _DETECTION_FIELDS[field], value)
    monkeypatch.setattr(
        td, "_DETECTION_TABLES", dataclasses.replace(td.detection_tables(), **fields)
    )


#: Module globals that ``refresh_*()`` rebinds.  A plugin test that calls a
#: refresh with a fake entry point would otherwise leave that plugin in the
#: process-wide registry for every test that runs after it.  The mutation
#: weight memo is positional over ``ALL_MUTATIONS``, so it is cleared with it.
_REGISTRY_SNAPSHOTS: tuple[tuple[str, str], ...] = (
    ("rebrew.formats.binary_loader", "_PLUGIN_LOADERS"),
    ("rebrew.compiler.cache", "_CACHE_BACKENDS"),
    ("rebrew.decompiler", "_BACKEND_MAP"),
    ("rebrew.decompiler", "_AUTO_PROBE_BACKENDS"),
    ("rebrew.binary.discover", "_DISCOVERER_MAP"),
    ("rebrew.matcher.compiler", "_FLAGS_MAP"),
    ("rebrew.matcher.compiler", "_TIERS_MAP"),
    ("rebrew.matcher.mutator", "ALL_MUTATIONS"),
    ("rebrew.metadata.functions", "_LIBRARY_PRESETS_ALL"),
    ("rebrew.registry", "_entry_points_snapshot"),
    ("rebrew.compiler.toolchain", "TOOLCHAINS"),
    ("rebrew.compiler.toolchain", "TOOLCHAIN_ORIGINS"),
    ("rebrew.toolchain_detect", "LINKER_ERA_PROFILES_ALL"),
    ("rebrew.toolchain_detect", "_DETECTION_TABLES"),
    ("rebrew.toolchain_detect", "_PLUGIN_DETECTORS"),
    ("rebrew.toolchain_detect", "PROFILE_COMPAT_ALL"),
    ("rebrew.toolchain_detect", "RICH_BUILD_PROFILES_ALL"),
)


@pytest.fixture(autouse=True)
def _isolate_registry_state() -> Any:
    """Keep refresh-induced registry changes test-local.

    The ``refresh_*`` functions rebind module globals, so without this a
    plugin registered by one test stays in the process-wide registry for
    every test that runs after it.
    """
    import importlib

    from rebrew.matcher import mutator

    saved: list[tuple[Any, str, Any]] = []
    for mod_name, attr in _REGISTRY_SNAPSHOTS:
        module = importlib.import_module(mod_name)
        if hasattr(module, attr):
            saved.append((module, attr, getattr(module, attr)))
    yield
    for module, attr, value in saved:
        setattr(module, attr, value)
    mutator._mutation_weight_list.cache_clear()


def test_registry_snapshot_table_matches_production() -> None:
    """Every entry in the isolation table must resolve, or a renamed global
    silently drops out of the fixture and plugin tests start leaking again."""
    import importlib

    missing = [
        f"{mod_name}.{attr}"
        for mod_name, attr in _REGISTRY_SNAPSHOTS
        if not hasattr(importlib.import_module(mod_name), attr)
    ]
    assert not missing, missing


def _activate_cli_plugins(app: typer.Typer, existing: set[str] | None = None) -> Any:
    """Mount third-party CLI components onto *app*.

    The caller patches ``rebrew.registry.entry_points``; this builds a fresh
    context with the app as the ``cli`` service and activates the discovered
    components on it, the same path :func:`rebrew.app.main.compose` uses.
    """
    from rich.console import Console

    from rebrew.app.plugin import (
        CLI_SERVICE,
        CONSOLE_SERVICE,
        Context,
        activate,
        entry_point_components,
    )

    console = Console(stderr=True)
    ctx = Context()
    ctx.provide(CLI_SERVICE, app)
    ctx.provide(CONSOLE_SERVICE, console)
    components, warnings = entry_point_components(set(existing or ()))
    for warning in warnings:
        console.print(f"[yellow]warning:[/yellow] {warning}")
    activate(components, ctx)
    return ctx


class TestEntryPointRegistrations:
    def test_parses_module_and_attr(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.toolchains": [("a", "rebrew.diagnose"), ("b", "rebrew.diagnose:main")]}
            ),
        )
        regs = entry_point_registrations("rebrew.toolchains")
        assert [(r.name, r.target) for r in regs] == [
            ("a", "rebrew.diagnose"),
            ("b", "rebrew.diagnose:main"),
        ]
        assert all(r.origin == "entry-point" for r in regs)

    def test_bad_value_skipped_with_a_warning(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.commands": [("bad", ":nope")]}),
        )
        with caplog.at_level("WARNING", logger="rebrew.registry"):
            regs = entry_point_registrations("rebrew.commands")
        assert regs == []  # skipped with a warning, not an aborted group
        assert any("bad = ':nope'" in rec.getMessage() for rec in caplog.records)

    def test_bad_value_warns_and_keeps_good(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """One malformed entry must not abort discovery of the whole group."""
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{
                    "rebrew.commands": [
                        ("bad", ":nope"),
                        ("good", "rebrew.diagnose:main"),
                    ]
                }
            ),
        )
        with caplog.at_level("WARNING", logger="rebrew.registry"):
            regs = entry_point_registrations("rebrew.commands")
        assert [r.name for r in regs] == ["good"]
        assert any("bad" in r.message for r in caplog.records)

    def test_scans_once_until_import_dir_changes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Querying many groups re-reads distribution metadata only after sys.path changes."""
        fake = _fake_entry_points(**{"rebrew.commands": [("a", "rebrew.diagnose")]})
        calls: list[int] = []

        def _counting() -> Any:
            calls.append(1)
            return fake()

        monkeypatch.setattr("rebrew.registry.entry_points", _counting)
        monkeypatch.setattr(sys, "path", [*sys.path, str(tmp_path)])
        assert [r.name for r in entry_point_registrations("rebrew.commands")] == ["a"]
        assert entry_point_registrations("rebrew.toolchains") == []
        assert len(calls) == 1
        (tmp_path / "new.dist-info").mkdir()  # an install bumps the site dir mtime
        entry_point_registrations("rebrew.commands")
        assert len(calls) == 2


class TestImportRegistration:
    def test_imports_module(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.commands": [("d", "rebrew.diagnose")]}),
        )
        (reg,) = entry_point_registrations("rebrew.commands")
        assert (reg.name, reg.target, reg.origin) == ("d", "rebrew.diagnose", "entry-point")
        assert import_registration(reg).__name__ == "rebrew.diagnose"

    def test_imports_attr(self) -> None:
        from rebrew.diagnose import main as diagnose_main

        reg = SimpleNamespace(
            name="x", module="rebrew.diagnose", attr="main", group="g", origin="entry-point"
        )
        assert import_registration(reg) is diagnose_main

    def test_missing_module_raises(self) -> None:
        reg = SimpleNamespace(
            name="x", module="rebrew.no_such_module", attr="", group="g", origin="entry-point"
        )
        with pytest.raises(
            RegistryError, match="module 'rebrew.no_such_module' not importable"
        ) as ei:
            import_registration(reg)
        assert ei.value.group == "g"
        assert ei.value.name == "x"
        assert ei.value.origin == "entry-point"

    def test_missing_attr_raises(self) -> None:
        reg = SimpleNamespace(
            name="x", module="rebrew.diagnose", attr="nope", group="g", origin="entry-point"
        )
        with pytest.raises(RegistryError, match="has no attribute 'nope'") as ei:
            import_registration(reg)
        assert ei.value.group == "g" and ei.value.name == "x"


class TestMerge:
    def test_merge_into_conflict_raises(self) -> None:
        registry = {"a": 1}
        with pytest.raises(RegistryError, match="duplicate") as ei:
            merge_into(registry, "a", 2, "data-file x.toml", group="toolchains")
        assert ei.value.group == "toolchains"
        assert ei.value.name == "a"
        assert ei.value.origin == "data-file x.toml"

    def test_merge_provider_dict_ok(self) -> None:
        registry: dict[str, int] = {}
        merge_provider_dict(registry, lambda: {"a": 1, "b": 2}, "entry-point", group="g")
        assert registry == {"a": 1, "b": 2}

    def test_merge_provider_dict_conflict_raises(self) -> None:
        registry = {"a": 1}
        with pytest.raises(RegistryError, match="duplicate"):
            merge_provider_dict(registry, lambda: {"a": 2}, "entry-point", group="g")

    def test_merge_provider_dict_non_dict_raises(self) -> None:
        with pytest.raises(RegistryError, match="expected dict"):
            merge_provider_dict({}, lambda: [1], "entry-point", group="g")

    def test_merge_provider_dict_raising_provider_raises(self) -> None:
        def _boom() -> dict[str, Any]:
            raise RuntimeError("kaboom")

        with pytest.raises(RegistryError, match="kaboom"):
            merge_provider_dict({}, _boom, "entry-point", group="g")


class TestToolchainRegistry:
    def test_overlay_adds_toolchain(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(tmp_path))
        (tmp_path / "custom.toml").write_text(
            '[mytc]\nimage = "rebrew/custom:1.0-win32"\nbinary = "mycc"\n'
            'flags_style = "posix"\nobj_ext = ".o"\ndescription = "custom"\n',
            encoding="utf-8",
        )
        from rebrew.compiler.toolchain import build_toolchain_registry

        registry = build_toolchain_registry()
        assert "msvc-6.0" in registry  # built-ins intact
        spec = registry["mytc"]
        assert spec.image == "rebrew/custom:1.0-win32"
        assert spec.flags_style == "posix"
        assert spec.obj_ext == ".o"

    def test_overlay_conflict_raises(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(tmp_path))
        (tmp_path / "dup.toml").write_text('["msvc-6.0"]\nbinary = "cl"\n', encoding="utf-8")
        from rebrew.compiler.toolchain import build_toolchain_registry

        with pytest.raises(RegistryError, match="duplicate.*msvc-6.0"):
            build_toolchain_registry()

    def test_overlay_unknown_field_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(tmp_path))
        (tmp_path / "bad.toml").write_text('[mytc]\ncompiler = "cl"\n', encoding="utf-8")
        from rebrew.compiler.toolchain import build_toolchain_registry

        with pytest.raises(RegistryError, match="unknown field"):
            build_toolchain_registry()

    @pytest.mark.parametrize(
        ("field", "message"),
        [
            ("host_path = 5", "host_path must be a string"),
            ("bits = [32]", "bits must be an integer"),
            ('bits = "32"', "bits must be an integer"),
            ("image = [1]", "image must be a string"),
            ("binary = true", "binary must be a string"),
        ],
    )
    def test_overlay_wrongly_typed_field_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, field: str, message: str
    ) -> None:
        """The registry is built when the module loads, so a wrongly typed field
        escaped every command as TypeError instead of this declaration error."""
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(tmp_path))
        (tmp_path / "bad.toml").write_text(f"[mytc]\n{field}\n", encoding="utf-8")
        from rebrew.compiler.toolchain import build_toolchain_registry

        with pytest.raises(RegistryError, match=message):
            build_toolchain_registry()

    def test_overlay_bad_flags_style_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(tmp_path))
        (tmp_path / "bad.toml").write_text(
            '[mytc]\nbinary = "cl"\nflags_style = "gnu"\n', encoding="utf-8"
        )
        from rebrew.compiler.toolchain import build_toolchain_registry

        with pytest.raises(RegistryError, match="flags_style must be"):
            build_toolchain_registry()

    def test_overlay_bad_arg_style_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(tmp_path))
        (tmp_path / "bad.toml").write_text(
            '[mytc]\nbinary = "cl"\narg_style = "kandr"\n', encoding="utf-8"
        )
        from rebrew.compiler.toolchain import build_toolchain_registry

        with pytest.raises(RegistryError, match="arg_style must be"):
            build_toolchain_registry()

    def test_overlay_dir_missing_raises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(tmp_path / "nope"))
        from rebrew.compiler.toolchain import ToolchainError, build_toolchain_registry

        with pytest.raises(ToolchainError, match="is not a directory") as ei:
            build_toolchain_registry()
        assert ei.value.kind == "validation"

    def test_entry_point_provider_adds_toolchain(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler.toolchain import ToolchainSpec, build_toolchain_registry

        monkeypatch.delenv("REBREW_TOOLCHAIN_OVERLAY_DIR", raising=False)
        _install_fake_module(
            monkeypatch,
            "tc_provider_test",
            provider=lambda: {"plugtc": ToolchainSpec(name="plugtc", image=None, binary="pcc")},
        )
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.toolchains": [("plugtc", "tc_provider_test:provider")]}),
        )
        registry = build_toolchain_registry()
        assert registry["plugtc"].binary == "pcc"

    def test_entry_point_provider_conflict_raises(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.compiler.toolchain import ToolchainSpec, build_toolchain_registry

        monkeypatch.delenv("REBREW_TOOLCHAIN_OVERLAY_DIR", raising=False)
        _install_fake_module(
            monkeypatch,
            "tc_provider_conflict",
            provider=lambda: {"msvc-6.0": ToolchainSpec(name="msvc-6.0", image=None, binary="cl")},
        )
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.toolchains": [("msvc-6.0", "tc_provider_conflict:provider")]}
            ),
        )
        with pytest.raises(RegistryError, match="duplicate.*msvc-6.0"):
            build_toolchain_registry()


class TestIterOptionalCallables:
    """The shared body every optional callable registry merges through."""

    def test_yields_callables_and_skips_the_rest(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        _install_fake_module(monkeypatch, "optional_good", thing=lambda: None)
        _install_fake_module(monkeypatch, "optional_broken", thing=7)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{
                    "rebrew.binary_loaders": [
                        ("good", "optional_good:thing"),
                        ("bad", "optional_broken:thing"),
                        ("gone", "no_such_module:thing"),
                    ]
                }
            ),
        )
        log = logging.getLogger("rebrew.test_optional_callables")
        with caplog.at_level("WARNING", logger=log.name):
            found = list(iter_optional_callables("rebrew.binary_loaders", log, expected="loader"))
        assert [reg.name for reg, _fn in found] == ["good"]
        messages = " ".join(r.message for r in caplog.records)
        assert "expected a callable loader, got int" in messages
        assert "no_such_module" in messages

    def test_sort_key_ranks_registrations(self, monkeypatch: pytest.MonkeyPatch) -> None:
        _install_fake_module(monkeypatch, "optional_sort", thing=lambda: None)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{
                    "rebrew.mutations": [
                        ("zulu", "optional_sort:thing"),
                        ("alpha", "optional_sort:thing"),
                    ]
                }
            ),
        )
        found = list(
            iter_optional_callables(
                "rebrew.mutations",
                logging.getLogger("rebrew.test_optional_callables"),
                expected="mutation",
                sort_key=lambda reg: (reg.name, reg.module, reg.attr),
            )
        )
        assert [reg.name for reg, _fn in found] == ["alpha", "zulu"]


class TestDecompilerRegistry:
    def test_entry_point_backend_added(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.decompiler import _merge_entry_point_backends

        def _fake_backend(binary: Path, va: int, root: Path, **_kwargs: Any) -> str | None:
            return None

        _install_fake_module(monkeypatch, "backend_provider_test", backend=_fake_backend)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.decompiler_backends": [("plugdec", "backend_provider_test:backend")]}
            ),
        )
        merged, _auto = _merge_entry_point_backends()
        assert "plugdec" in merged
        assert merged["plugdec"] is _fake_backend
        assert "r2ghidra" in merged  # packaged backends intact

    def test_entry_point_conflict_skipped_with_warning(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from rebrew.decompiler import _merge_entry_point_backends

        def _fake_backend(binary: Path, va: int, root: Path, **_kwargs: Any) -> str | None:
            return None

        _install_fake_module(monkeypatch, "backend_provider_dup", backend=_fake_backend)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.decompiler_backends": [("r2ghidra", "backend_provider_dup:backend")]}
            ),
        )
        with caplog.at_level("WARNING", logger="rebrew.decompiler"):
            merged, _auto = _merge_entry_point_backends()
        assert "r2ghidra" in merged  # packaged backend survives
        assert any("duplicate" in r.message for r in caplog.records)


class TestMutationRegistry:
    @pytest.mark.parametrize("duplicate_name", [False, True])
    def test_seeded_replay_ignores_discovery_order(
        self, monkeypatch: pytest.MonkeyPatch, duplicate_name: bool
    ) -> None:
        from rebrew.matcher import mutator

        def _mut_alpha(s: str, rng: random.Random) -> str:
            return f"int f(void) {{ return {rng.randrange(100)}; }}"

        def _mut_beta(s: str, rng: random.Random) -> str:
            return f"int f(void) {{ return {rng.randrange(100, 200)}; }}"

        module = types.ModuleType("mutation_replay_test")
        module.alpha = _mut_alpha
        module.beta = _mut_beta
        monkeypatch.setitem(sys.modules, module.__name__, module)
        registrations = [
            ("mut_alpha", f"{module.__name__}:alpha"),
            ("mut_alpha" if duplicate_name else "mut_beta", f"{module.__name__}:beta"),
        ]
        weights = dict.fromkeys((m.__name__ for m in mutator._BUILTIN_MUTATIONS), 0.0)
        weights.update({_mut_alpha.__name__: 1.0, _mut_beta.__name__: 1.0})
        histories = []
        try:
            for entries in (registrations, list(reversed(registrations))):
                monkeypatch.setattr(
                    "rebrew.registry.entry_points",
                    _fake_entry_points(**{"rebrew.mutations": entries}),
                )
                merged = mutator._merge_entry_point_mutations()
                assert merged[: len(mutator._BUILTIN_MUTATIONS)] == mutator._BUILTIN_MUTATIONS
                monkeypatch.setattr(mutator, "ALL_MUTATIONS", merged)
                mutator._mutation_weight_list.cache_clear()
                rng = random.Random(713)
                source = "int f(void) { return 0; }"
                history = []
                for _ in range(16):
                    source, name = mutator.mutate_code(
                        source, rng, track_mutation=True, mutation_weights=weights
                    )
                    history.append((source, name))
                histories.append(history)
            assert histories[0] == histories[1]
            assert all(name != "none" for _, name in histories[0])
        finally:
            mutator._mutation_weight_list.cache_clear()

    def test_entry_point_mutation_added(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher.mutator import _merge_entry_point_mutations

        def _mut_plugin(s: str, rng: Any) -> str | None:
            return None

        _install_fake_module(monkeypatch, "mutation_provider_test", mut_fn=_mut_plugin)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.mutations": [("mut_plugin_op", "mutation_provider_test:mut_fn")]}
            ),
        )
        merged = _merge_entry_point_mutations()
        assert any(m is _mut_plugin for m in merged)
        assert len(merged) > 100  # packaged operators still present

    def test_refresh_mutations_resets_weight_memo(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Weighted mutate_code after a refresh that adds a plugin must not
        reuse the weight list built for the previous ALL_MUTATIONS."""
        import random

        from rebrew.matcher import mutator

        calls: list[str] = []

        def _mut_plugin(s: str, rng: Any) -> str | None:
            calls.append(s)
            return None

        # Only the plugin __name__ has positive weight. A fresh memo must select it every time.
        weights = dict.fromkeys((m.__name__ for m in mutator._BUILTIN_MUTATIONS), 0.0)
        weights[_mut_plugin.__name__] = 5.0
        src = "int f(int a) { return a + 1; }\n"
        try:
            mutator.refresh_mutations()
            mutator.mutate_code(src, random.Random(1), mutation_weights=weights)
            assert calls == []

            _install_fake_module(monkeypatch, "mutation_weight_test", mut_fn=_mut_plugin)
            monkeypatch.setattr(
                "rebrew.registry.entry_points",
                _fake_entry_points(
                    **{"rebrew.mutations": [("mut_plugin_weighted", "mutation_weight_test:mut_fn")]}
                ),
            )
            mutator.refresh_mutations()
            assert mutator.mutate_code(src, random.Random(1), mutation_weights=weights) == src
            assert calls, "stale weight memo: plugin mutation never chosen"
        finally:
            monkeypatch.undo()
            mutator.refresh_mutations()

    def test_raising_plugin_mutation_skipped_not_fatal(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A plugin mutation that raises is a failed attempt, warned once,
        like the other optional plugin call sites; it must not abort the GA."""
        from rebrew.matcher import mutator

        def _mut_raising(s: str, rng: Any) -> str | None:
            raise ValueError("plugin bug")

        weights = dict.fromkeys((m.__name__ for m in mutator._BUILTIN_MUTATIONS), 0.0)
        weights[_mut_raising.__name__] = 1.0
        src = "int f(int a) { return a + 1; }\n"
        monkeypatch.setattr(mutator, "ALL_MUTATIONS", [*mutator._BUILTIN_MUTATIONS, _mut_raising])
        mutator._mutation_weight_list.cache_clear()
        try:
            with caplog.at_level("WARNING", logger="rebrew.matcher.mutator"):
                out = mutator.mutate_code(
                    src, random.Random(1), track_mutation=True, mutation_weights=weights
                )
                mutator.mutate_code(src, random.Random(2), mutation_weights=weights)
        finally:
            mutator._mutation_weight_list.cache_clear()
        assert out == (src, "none")
        warned = [r for r in caplog.records if "_mut_raising" in r.getMessage()]
        assert len(warned) == 1
        assert "plugin bug" in warned[0].getMessage()

    def test_entry_point_conflict_skipped_with_warning(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from rebrew.matcher.mutator import _merge_entry_point_mutations

        def _mut_plugin(s: str, rng: Any) -> str | None:
            return None

        _install_fake_module(monkeypatch, "mutation_provider_dup", mut_fn=_mut_plugin)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{
                    "rebrew.mutations": [
                        ("mut_hoist_repeated_deref", "mutation_provider_dup:mut_fn")
                    ]
                }
            ),
        )
        with caplog.at_level("WARNING", logger="rebrew.matcher.mutator"):
            merged = _merge_entry_point_mutations()
        assert not any(m is _mut_plugin for m in merged)  # skipped
        assert len(merged) > 100  # packaged operators intact
        assert any("duplicate" in r.message for r in caplog.records)

    def test_module_without_attr_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher.mutator import _merge_entry_point_mutations

        _install_fake_module(monkeypatch, "mutation_provider_mod")
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.mutations": [("mut_x", "mutation_provider_mod")]}),
        )
        merged = _merge_entry_point_mutations()
        assert not any(m.__name__ == "mut_x" for m in merged)


class TestCliRegistry:
    def test_discovered_single_command_registered(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fresh = typer.Typer()
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.commands": [("diagtest", "rebrew.diagnose")]}),
        )
        _activate_cli_plugins(fresh)
        names = [c.name for c in fresh.registered_commands]
        assert "diagtest" in names

    def test_discovered_multi_command_registered(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fresh = typer.Typer()
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.multicommands": [("libtest", "rebrew.library.cli")]}),
        )
        _activate_cli_plugins(fresh)
        names = [g.name for g in fresh.registered_groups]
        assert "libtest" in names

    def test_attr_form_registered(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fresh = typer.Typer()
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.commands": [("diagattr", "rebrew.diagnose:main")]}),
        )
        _activate_cli_plugins(fresh)
        assert "diagattr" in [c.name for c in fresh.registered_commands]

    def test_stub_fallback_for_broken_plugin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fresh = typer.Typer()

        @fresh.command(name="dummy")
        def _dummy() -> None:
            """Keep the app a multi-command group so the stub body runs."""

        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.commands": [("broken", "rebrew.no_such_module")]}),
        )
        _activate_cli_plugins(fresh)
        names = [c.name for c in fresh.registered_commands]
        assert "broken" in names
        result = CliRunner().invoke(fresh, ["broken"])
        # Exit 2 alone also passes a Typer usage error; pin the stub body.
        assert result.exit_code == 2, result.output  # EXIT_ERROR
        assert "could not load 'rebrew.no_such_module'" in result.output
        assert "No module named 'rebrew.no_such_module'" in result.output

    def test_registry_error_at_import_degrades_to_stub(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A module whose import raises RegistryError (e.g. a conflicting
        plugin registry) degrades to a stub instead of bricking the CLI."""
        from rebrew.app.plugin import (
            CLI_SERVICE,
            CONSOLE_SERVICE,
            CliComponent,
            Context,
            Panel,
            activate,
        )

        fresh = typer.Typer()

        @fresh.command(name="dummy")
        def _dummy() -> None:
            """Keep the app a multi-command group so the stub body runs."""

        console = Console(stderr=True)
        ctx = Context()
        ctx.provide(CLI_SERVICE, fresh)
        ctx.provide(CONSOLE_SERVICE, console)

        import importlib as _il

        real_import_module = _il.import_module

        def _boom(name: str, *args: object, **kwargs: object) -> object:
            if name in {"rebrew.diagnose", "rebrew.library.cli"}:
                raise RegistryError("duplicate toolchain registration 'x'")
            return real_import_module(name, *args, **kwargs)

        monkeypatch.setattr("rebrew.registry.importlib.import_module", _boom)
        activate(
            [
                CliComponent(
                    name="somecmd",
                    module="rebrew.diagnose",
                    help="help",
                    panel=Panel.DEVELOPMENT,
                ),
                CliComponent(
                    name="somegroup",
                    module="rebrew.library.cli",
                    help="help",
                    panel=Panel.PROJECT_SETUP,
                    is_group=True,
                ),
            ],
            ctx,
        )
        # The patch must be gone for invocation: a global ``import_module``
        # replacement breaks CliRunner's lazy resolution, so the stub never
        # ran standalone (exit 1, RegistryError escaping) and this test only
        # passed behind earlier tests that had imported the commands.
        monkeypatch.undo()
        cmd = CliRunner().invoke(fresh, ["somecmd"])
        assert cmd.exit_code == 2, cmd.output
        assert "could not load 'rebrew.diagnose'" in cmd.output
        assert "duplicate toolchain registration" in cmd.output
        grp = CliRunner().invoke(fresh, ["somegroup"])
        assert grp.exit_code == 2, grp.output
        assert "could not load 'rebrew.library.cli'" in grp.output
        assert "duplicate toolchain registration" in grp.output

    def test_duplicate_does_not_shadow_builtin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A colliding plugin must NOT replace the packaged command.

        The loader skips a third-party name already held by a built-in, so the
        built-in stays usable instead of being shadowed by a stub.
        """
        fresh = typer.Typer()
        ran: list[str] = []

        @fresh.command(name="test")
        def _packaged_test() -> None:
            """Packaged command."""
            ran.append("packaged")

        @fresh.command(name="other")
        def _other() -> None:
            """Keeps the app a multi-command group."""

        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.commands": [("test", "rebrew.diagnose")]}),
        )
        _activate_cli_plugins(fresh, existing={"test"})
        # The packaged command still runs; a shadowing stub would exit 2.
        # Exit 0 alone also passes a no-op replacement that runs nothing, so
        # pin that the packaged body itself executed.
        result = CliRunner().invoke(fresh, ["test"])
        assert result.exit_code == 0, result.output
        assert ran == ["packaged"]

    def test_wrong_kind_plugin_degrades_to_stub(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A module:attr plugin of the wrong kind (non-callable single
        command) degrades to a stub instead of bricking registration."""
        fresh = typer.Typer()

        @fresh.command(name="dummy")
        def _dummy() -> None:
            """Keep the app a multi-command group so the stub body runs."""

        _install_fake_module(monkeypatch, "wrong_kind_plugin", not_a_command=42)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.commands": [("wrongkind", "wrong_kind_plugin:not_a_command")]}
            ),
        )
        _activate_cli_plugins(fresh)
        names = [c.name for c in fresh.registered_commands]
        assert "wrongkind" in names
        result = CliRunner().invoke(fresh, ["wrongkind"])
        assert result.exit_code == 2, result.output
        assert "could not load 'wrong_kind_plugin'" in result.output
        assert "bad CLI plugin 'wrongkind'" in result.output

    def test_multi_wrong_kind_plugin_degrades_to_stub(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A non-Typer-app object in rebrew.multicommands degrades to a stub."""
        fresh = typer.Typer()

        @fresh.command(name="dummy")
        def _dummy() -> None:
            """Keep the app a multi-command group so the stub body runs."""

        _install_fake_module(monkeypatch, "wrong_kind_multi", not_an_app=42)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.multicommands": [("wrongmulti", "wrong_kind_multi:not_an_app")]}
            ),
        )
        _activate_cli_plugins(fresh)
        result = CliRunner().invoke(fresh, ["wrongmulti"])
        assert result.exit_code == 2, result.output
        assert "could not load 'wrong_kind_multi'" in result.output
        assert "bad CLI plugin 'wrongmulti'" in result.output


class TestFlagSetRegistry:
    @pytest.mark.parametrize("bad_field", ["id", "flags", "duplicate"])
    def test_malformed_axis_fields_are_skipped(
        self, bad_field: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.flags import FlagSet
        from rebrew.matcher import compiler

        bad_value: Any = []
        axis = FlagSet(
            id=bad_value if bad_field == "id" else "axis",
            flags=bad_value if bad_field == "flags" else ("-O2",),
        )
        axes = [axis, axis] if bad_field == "duplicate" else [axis]
        _install_fake_module(
            monkeypatch,
            "invalid_flag_fields",
            provider=lambda: {"msvc-6.0": (axes, {"full": None})},
        )
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.flag_sets": [("p", "invalid_flag_fields:provider")]}),
        )
        flags, _ = compiler.refresh_flag_sets()
        assert flags["msvc-6.0"] == compiler._PACKAGED_FLAGS_MAP["msvc-6.0"]

    def test_removal_restores_packaged_flags_and_drops_plugin_profiles(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.flags import FlagSet
        from rebrew.matcher import compiler

        replacement = [FlagSet(id="plugin", flags=("-Oplugin",))]
        provided = {
            "mytc": (replacement, {"quick": ["plugin"]}),
            "msvc-6.0": (replacement, {"quick": ["plugin"]}),
        }
        _install_fake_module(monkeypatch, "removable_flag_provider", provider=lambda: provided)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.flag_sets": [("p", "removable_flag_provider:provider")]}),
        )
        flags, tiers = compiler.refresh_flag_sets()
        assert flags["msvc-6.0"] == replacement
        # Neither the provider nor a caller owns the published nested tables.
        replacement.clear()
        provided["mytc"][1]["quick"].clear()
        flags["msvc-6.0"].clear()
        tiers["mytc"]["quick"].clear()
        current_flags, current_tiers = compiler._flag_set_snapshot()
        assert current_flags["mytc"] and current_flags["msvc-6.0"]
        assert current_tiers["mytc"]["quick"] == ["plugin"]
        monkeypatch.setattr("rebrew.registry.entry_points", _fake_entry_points())
        restored, restored_tiers = compiler.refresh_flag_sets()
        assert "mytc" not in restored and "mytc" not in restored_tiers
        assert restored["msvc-6.0"] == compiler._PACKAGED_FLAGS_MAP["msvc-6.0"]

    @pytest.mark.parametrize("value", [(None, {}), ([], None), ([], {"quick": ["missing"]})])
    def test_malformed_flag_shapes_do_not_replace_packaged_axes(
        self, value: Any, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.matcher import compiler

        _install_fake_module(
            monkeypatch, "invalid_flag_shape", provider=lambda: {"msvc-6.0": value}
        )
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.flag_sets": [("p", "invalid_flag_shape:provider")]}),
        )
        flags, _ = compiler.refresh_flag_sets()
        assert flags["msvc-6.0"] == compiler._PACKAGED_FLAGS_MAP["msvc-6.0"]

    def _patch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _provider() -> dict[str, object]:
            from rebrew.flags import FlagSet

            return {
                "mytc": (
                    [FlagSet(id="my_opt", flags=("-O1", "-O2"))],
                    {"quick": ["my_opt"], "full": None},
                )
            }

        _install_fake_module(monkeypatch, "flag_provider_test", provider=_provider)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.flag_sets": [("p", "flag_provider_test:provider")]}),
        )

    def test_plugin_flag_set_merged(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher import compiler

        self._patch(monkeypatch)
        flags, tiers = compiler._merged_flag_sets()
        assert "mytc" in flags and "mytc" in tiers
        assert "msvc-6.0" in flags and "watcom-2.0-win32" in tiers  # packaged intact

    def test_plugin_sweep_uses_plugin_axes(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher import compiler

        self._patch(monkeypatch)
        flags, tiers = compiler._merged_flag_sets()
        monkeypatch.setattr(compiler, "_FLAGS_MAP", flags)
        monkeypatch.setattr(compiler, "_TIERS_MAP", tiers)
        combos = compiler.generate_flag_combinations(tier="quick", profile="mytc")
        assert "-O1" in combos and "-O2" in combos
        assert not any("/O2" in c for c in combos)  # not the MSVC axes

    #: Publishes the refresher makes while the sweeper reads.
    _FLAG_SET_REFRESHES = 10_000

    def test_concurrent_refresh_publishes_one_generation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A sweep worker never pairs one generation's flags with another's tiers.

        ``refresh_flag_sets`` rebinds two module globals; readers combine them
        into the axes a sweep runs.  A torn read (new flags, previous tiers)
        selects an axis id neither list defines, so the profile sweeps as the
        empty combo — a whole sweep silently discarded.
        """
        from rebrew.flags import FlagSet
        from rebrew.matcher import compiler

        def _generation(axis_id: str, axis_flag: str) -> tuple[dict[str, Any], dict[str, Any]]:
            return (
                {"genprofile": [FlagSet(id=axis_id, flags=(axis_flag,))]},
                {"genprofile": {"quick": [axis_id]}},
            )

        # Distinct axis ids: one generation's tiers name no axis of the other's flags.
        gen_a = _generation("axis-a", "-Oa")
        gen_b = _generation("axis-b", "-Ob")
        # Alternate generations so a reader straddling a publish sees both.
        published: list[Any] = [gen_a]

        def _fake_merge() -> tuple[dict[str, Any], dict[str, Any]]:
            return published[0]

        monkeypatch.setattr(compiler, "_merged_flag_sets", _fake_merge)
        with monkeypatch.context() as ctx:
            ctx.setattr(compiler, "_FLAGS_MAP", gen_a[0])
            ctx.setattr(compiler, "_TIERS_MAP", gen_a[1])
            bad: list[tuple[str, ...]] = []
            sweeping = threading.Event()
            stop = threading.Event()

            def _refresh() -> None:
                sweeping.wait(5)
                for _ in range(self._FLAG_SET_REFRESHES):
                    published[0] = gen_a if published[0] is gen_b else gen_b
                    compiler.refresh_flag_sets()
                stop.set()

            def _sweep() -> None:
                sweeping.set()
                while not stop.is_set() and len(bad) < 5000:
                    bad.append(
                        tuple(
                            compiler.generate_flag_combinations(tier="quick", profile="genprofile")
                        )
                    )

            refresher = threading.Thread(target=_refresh, daemon=True)
            sweeper = threading.Thread(target=_sweep, daemon=True)
            with _fine_thread_switching():
                sweeper.start()
                refresher.start()
                refresher.join(10)
                stop.set()
                sweeper.join(10)
            assert not refresher.is_alive() and not sweeper.is_alive(), "a race thread hung"
        assert bad, "the sweep thread never ran"
        for combos in bad:
            # A torn generation yields the empty axis product ("",); a
            # consistent one yields the published axis plus its none-option.
            assert combos in (("", "-Oa"), ("", "-Ob")), f"torn generation: {combos}"

    def test_snapshot_reads_under_the_publish_lock(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """``_flag_set_snapshot`` acquires the lock ``refresh_flag_sets`` publishes under.

        The lock is what makes the two globals one generation; a reader that
        skips it can take the new flag set against the previous tiers.
        """
        from rebrew.matcher import compiler

        lock = threading.Lock()
        monkeypatch.setattr(compiler, "_FLAG_SETS_LOCK", lock)
        monkeypatch.setattr(compiler, "_FLAGS_MAP", {"genprofile": []})
        monkeypatch.setattr(compiler, "_TIERS_MAP", {"genprofile": {"quick": []}})

        returned: list[Any] = []
        done = threading.Event()

        def _read() -> None:
            returned.append(compiler._flag_set_snapshot())
            done.set()

        reader = threading.Thread(target=_read, daemon=True)
        lock.acquire()
        try:
            reader.start()
            assert not done.wait(0.2), "snapshot read while the publish lock was held"
        finally:
            lock.release()
        assert done.wait(5.0), "snapshot never returned after the lock was released"
        reader.join(timeout=5)
        assert not reader.is_alive(), "snapshot reader thread still running"
        assert returned[0] == ({"genprofile": []}, {"genprofile": {"quick": []}})

    def test_bad_provider_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.matcher import compiler

        _install_fake_module(monkeypatch, "flag_provider_bad", provider=lambda: [1, 2])
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.flag_sets": [("p", "flag_provider_bad:provider")]}),
        )
        flags, tiers = compiler._merged_flag_sets()
        assert "msvc-6.0" in flags  # packaged axes intact


class TestLibraryPresetRegistry:
    def _patch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _provider() -> dict[str, dict[str, str]]:
            return {"my-runtime": {"toolchain": "mytc", "cflags": "-O2"}}

        _install_fake_module(monkeypatch, "preset_provider_test", provider=_provider)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.library_presets": [("p", "preset_provider_test:provider")]}
            ),
        )

    def test_plugin_preset_applies(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.metadata.functions as metadata

        self._patch(monkeypatch)
        all_presets = metadata._merged_library_presets()
        assert "my-runtime" in all_presets
        assert "msvcrt-static" in all_presets  # packaged intact
        # wire the merged registry in, then confirm resolution uses it
        monkeypatch.setattr(metadata, "_LIBRARY_PRESETS_ALL", all_presets)
        merged, presets = metadata.apply_library_presets({"library": "my-runtime"})
        assert presets == ("my-runtime",)
        assert merged["toolchain"] == "mytc"
        assert merged["cflags"] == "-O2"
        merged2, _ = metadata.apply_library_presets({"library": "msvcrt-static"})
        assert merged2["toolchain"] == "msvc-6.0"

    def test_plugin_preset_recognized_by_library_cli(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.metadata.functions as metadata

        self._patch(monkeypatch)
        monkeypatch.setattr(metadata, "_LIBRARY_PRESETS_ALL", metadata._merged_library_presets())
        from rebrew.library.cli import app as library_app

        # --preset my-runtime must not be rejected as unknown
        result = CliRunner().invoke(
            library_app, ["set", "--preset", "my-runtime", str(tmp_path), "--json"]
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["presets"] == ["my-runtime"]
        assert (payload["toolchain"], payload["cflags"]) == ("mytc", "-O2")
        assert tomllib.loads((tmp_path / "rebrew-libraries.toml").read_text()) == {
            "library": "my-runtime"
        }


class TestToolchainDetectorRegistry:
    def _patch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _provider() -> dict[str, list[str]]:
            return {"msvc": ["mytc"], "delphi": ["mytc"]}

        _install_fake_module(monkeypatch, "detector_provider_test", provider=_provider)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.toolchain_detectors": [("p", "detector_provider_test:provider")]}
            ),
        )

    def test_plugin_family_alignment(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.toolchain_detect as td

        self._patch(monkeypatch)
        compat = td.merged_profile_compat()
        assert "mytc" in compat["msvc"]
        assert compat["delphi"] == {"mytc"}  # un-matchable family opened
        _publish_detection_tables(monkeypatch, profile_compat=compat)
        info = td.ToolchainInfo(
            family="msvc", arch="x86_32", msvc_version="6.0", suggested_profiles=None
        )
        aligned, _ = td.profile_matches_detection("mytc", info)
        assert aligned

    def test_bad_provider_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.toolchain_detect import merged_profile_compat

        _install_fake_module(
            monkeypatch, "detector_provider_bad", provider=lambda: {"msvc": "nope"}
        )
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.toolchain_detectors": [("p", "detector_provider_bad:provider")]}
            ),
        )
        compat = merged_profile_compat()
        assert "msvc-6.0" in compat["msvc"]  # packaged family table intact


class TestRegistryOwnership:
    @pytest.mark.parametrize(
        ("module_name", "refresh_name", "table_name"),
        [
            ("formats.binary_loader", "refresh_loaders", "_PLUGIN_LOADERS"),
            ("compiler.cache", "refresh_cache_backends", "_CACHE_BACKENDS"),
            ("decompiler", "refresh_backends", "_BACKEND_MAP"),
            ("binary.discover", "refresh_discoverers", "_DISCOVERER_MAP"),
            ("matcher.mutator", "refresh_mutations", "ALL_MUTATIONS"),
            ("metadata.functions", "refresh_library_presets", "_LIBRARY_PRESETS_ALL"),
        ],
    )
    def test_refresh_results_do_not_alias_the_published_table(
        self, module_name: str, refresh_name: str, table_name: str
    ) -> None:
        import importlib

        module = importlib.import_module(f"rebrew.{module_name}")
        returned = getattr(module, refresh_name)()
        live = getattr(module, table_name)
        assert returned == live
        assert returned is not live
        returned.clear()
        assert getattr(module, table_name) == live

    def test_preset_snapshots_do_not_alias_nested_fields(self) -> None:
        from rebrew.metadata import functions as metadata

        expected = metadata.all_library_presets()
        returned = metadata.refresh_library_presets()
        returned["msvcrt-static"]["toolchain"] = "bad"
        current = metadata.all_library_presets()
        current["msvcrt-static"].clear()
        assert metadata.all_library_presets() == expected
        assert metadata.LIBRARY_PRESETS["msvcrt-static"] == expected["msvcrt-static"]

    def test_optional_list_registry_skips_duplicate_names(
        self, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from rebrew.formats import binary_loader

        _install_fake_module(
            monkeypatch, "duplicate_loaders", first=lambda *a: None, second=lambda *a: None
        )
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{
                    "rebrew.binary_loaders": [
                        ("same", "duplicate_loaders:first"),
                        ("same", "duplicate_loaders:second"),
                    ]
                }
            ),
        )
        loaders = binary_loader.refresh_loaders()
        assert [name for name, _ in loaders] == ["same"]
        assert "duplicate" in caplog.text

    def test_optional_provider_skips_non_string_keys(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew import toolchain_detect

        _install_fake_module(
            monkeypatch,
            "invalid_provider_key",
            provider=lambda: {42: ["mytc"], "build:9999": ["mytc"]},
        )
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.msvc_versions": [("p", "invalid_provider_key:provider")]}
            ),
        )
        toolchain_detect.refresh_detection_tables()
        assert toolchain_detect.detection_tables().rich_build_profiles[9999] == ("mytc",)


class TestDetectionTablesSnapshot:
    """The detection registries publish as ONE generation.

    They are one component: a profile a plugin adds to the version tables and
    the family it adds to the compat table must be visible to the same reader,
    or `cmake-toolchain` writes a compiler version its own tables disagree
    about.  A refresh is the only writer, and its contribution leaves with the
    entry point that declared it.
    """

    def test_snapshot_matches_the_globals_of_that_generation(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.toolchain_detect as td

        td.refresh_detection_tables()
        tables = td.detection_tables()
        assert tables.profile_compat == td.PROFILE_COMPAT_ALL
        assert tables.rich_build_profiles == td.RICH_BUILD_PROFILES_ALL
        assert tables.linker_era_profiles == td.LINKER_ERA_PROFILES_ALL
        assert tables.detectors == td._PLUGIN_DETECTORS

    def test_returned_tables_cannot_modify_the_live_generation(self) -> None:
        import rebrew.toolchain_detect as td

        snapshot = td.detection_tables()
        expected = td.detection_tables()
        assert snapshot.profile_compat["msvc"] is not None
        snapshot.profile_compat["msvc"].clear()
        snapshot.rich_build_profiles.clear()
        snapshot.linker_era_profiles.clear()
        snapshot.detectors.append(("fake", lambda: None))
        assert td.detection_tables() == expected

    def test_plugin_contribution_arrives_and_leaves_with_its_entry_point(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.toolchain_detect as td
        from rebrew.buildsys.cmake_tc import _cmake_c_compiler_versions

        def _detector_provider() -> dict[str, list[str]]:
            return {"msvc": ["mytc2"]}

        def _version_provider() -> dict[str, list[str]]:
            return {"linker:12.0": ["mytc2"], "build:9999": ["mytc2"]}

        _install_fake_module(monkeypatch, "detector_pair_a", provider=_detector_provider)
        _install_fake_module(monkeypatch, "detector_pair_b", provider=_version_provider)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{
                    "rebrew.toolchain_detectors": [("a", "detector_pair_a:provider")],
                    "rebrew.msvc_versions": [("b", "detector_pair_b:provider")],
                }
            ),
        )
        td.refresh_detection_tables()
        assert "mytc2" in td.detection_tables().profile_compat["msvc"]
        # Both halves came from ONE generation, so the era+build pair resolves.
        assert _cmake_c_compiler_versions()["mytc2"] == "12.00.9999"

        # Unload the plugin: the refresh is its inverse, and it must leave the
        # contribution gone from every table it touched.
        monkeypatch.setattr("rebrew.registry.entry_points", _fake_entry_points())
        td.refresh_detection_tables()
        assert "mytc2" not in td.detection_tables().profile_compat["msvc"]
        assert "mytc2" not in _cmake_c_compiler_versions()


class TestPluginToolchainConfig:
    """A plugin toolchain must be selectable and routed like a packaged one."""

    def _project(self, tmp_path: Path, profile: str) -> Path:
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "T"\n'
            f'[targets.T]\nbinary = "{tmp_path}/t.exe"\n'
            f'[compiler]\nprofile = "{profile}"\n',
            encoding="utf-8",
        )
        return tmp_path

    def _overlay(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        overlay = tmp_path / "overlay"
        overlay.mkdir(exist_ok=True)
        (overlay / "mytc.toml").write_text(
            '[mytc]\nbinary = "mycc"\nflags_style = "posix"\nobj_ext = ".o"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(overlay))

    def test_plugin_profile_not_rewritten(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config import load_config

        self._overlay(tmp_path, monkeypatch)
        # TOOLCHAINS is a module-level snapshot built at first import; rebuild
        # it with the overlay, as a process started with the env set would have.
        import rebrew.compiler.toolchain as toolchain

        monkeypatch.setattr(toolchain, "TOOLCHAINS", toolchain.build_toolchain_registry())
        root = self._project(tmp_path, "mytc")
        cfg = load_config(root=root)
        assert cfg.compiler_profile == "mytc"
        assert cfg.posix_style is True
        assert cfg.base_cflags == ""

    def test_plugin_profile_without_overlay_is_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config import ConfigError, load_config

        monkeypatch.delenv("REBREW_TOOLCHAIN_OVERLAY_DIR", raising=False)
        root = self._project(tmp_path, "not-a-real-toolchain")
        with pytest.raises(ConfigError, match=r"unknown profile 'not-a-real-toolchain'"):
            load_config(root=root)


class TestBinaryDetectorRegistry:
    def _patch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.toolchain_detect import ToolchainInfo

        def _detect(path: Path) -> ToolchainInfo | None:
            if path.name == "junk.bin":
                return ToolchainInfo(
                    family="acme-c",
                    confidence="high",
                    version_hint="Acme C 2.0",
                    evidence=["acme magic"],
                    detected_by="plugin",
                )
            return None

        _install_fake_module(monkeypatch, "detector_fn_test", detect=_detect)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.binary_detectors": [("acme", "detector_fn_test:detect")]}
            ),
        )

    def test_plugin_detects_novel_family(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.toolchain_detect as td

        self._patch(monkeypatch)
        _publish_detection_tables(monkeypatch, detectors=td.discover_binary_detectors())
        junk = tmp_path / "junk.bin"
        junk.write_bytes(b"\x00" * 64)
        info = td.detect_toolchain(junk)
        assert info.family == "acme-c"
        assert info.detected_by == "plugin-acme"
        assert info.confidence == "high"
        # a binary the packaged backends recognize is untouched by plugins
        _publish_detection_tables(monkeypatch, detectors=[])
        assert td.detect_toolchain(junk).family == "unknown"

    def test_non_callable_detector_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.toolchain_detect as td

        _install_fake_module(monkeypatch, "detector_fn_bad", detect="not-callable")
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.binary_detectors": [("bad", "detector_fn_bad:detect")]}),
        )
        assert td.discover_binary_detectors() == []


class TestSixteenBitAlignment:
    """A bits=16 plugin toolchain joins the arch-alignment set."""

    def test_bits16_plugin_allowed_on_x86_16(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.toolchain as toolchain
        import rebrew.toolchain_detect as td

        overlay = tmp_path / "overlay"
        overlay.mkdir()
        (overlay / "mytc16.toml").write_text(
            '[mytc16]\nbinary = "acme"\nbits = 16\n', encoding="utf-8"
        )
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(overlay))
        monkeypatch.setattr(toolchain, "TOOLCHAINS", toolchain.build_toolchain_registry())

        assert "mytc16" in td.bitness16_profiles()
        assert "borland-3.1" in td.bitness16_profiles()  # packaged bits=16 intact

        compat = dict(td.PROFILE_COMPAT_ALL)
        compat.setdefault("acme-c", set()).add("mytc16")
        _publish_detection_tables(monkeypatch, profile_compat=compat)

        info16 = td.ToolchainInfo(family="acme-c", arch="x86_16")
        aligned, _ = td.profile_matches_detection("mytc16", info16)
        assert aligned

    def test_bits16_plugin_rejected_on_32bit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.toolchain as toolchain
        import rebrew.toolchain_detect as td

        overlay = tmp_path / "overlay"
        overlay.mkdir()
        (overlay / "mytc16.toml").write_text(
            '[mytc16]\nbinary = "acme"\nbits = 16\n', encoding="utf-8"
        )
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(overlay))
        monkeypatch.setattr(toolchain, "TOOLCHAINS", toolchain.build_toolchain_registry())

        info32 = td.ToolchainInfo(
            family="msvc", arch="x86_32", msvc_version="6.0", suggested_profiles=None
        )
        aligned, _ = td.profile_matches_detection("mytc16", info32)
        assert not aligned


class TestMsvcVersionRegistry:
    def _patch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _provider() -> dict[str, list[str]]:
            return {"build:8168": ["mytc"], "linker:12.0": ["mytc"]}

        _install_fake_module(monkeypatch, "msvc_ver_provider", provider=_provider)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.msvc_versions": [("p", "msvc_ver_provider:provider")]}),
        )

    def test_plugin_version_entries_merge(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.toolchain_detect as td

        self._patch(monkeypatch)
        rich, eras = td.merged_msvc_version_tables()
        # plugin appended after packaged profiles (packaged order preserved)
        assert "mytc" in rich[8168]
        assert rich[8168][0] == "msvc-6.0"
        assert "mytc" in eras[(12, 0)]
        assert eras[(12, 0)][0] == "msvc-6.0"
        # msvc-7.0 builds the VC 7.0 RTM compiler (13.00.9466), not the 7.1 build.
        assert rich[3077] == ("msvc-7.1",)
        assert "msvc-7.0" in rich[9466]
        assert "msvc-7.0" in eras[(13, 0)]
        assert "msvc-7.0" not in eras[(13, 10)]

    def test_bad_key_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.toolchain_detect as td

        _install_fake_module(monkeypatch, "msvc_ver_bad", provider=lambda: {"8168": ["mytc"]})
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.msvc_versions": [("p", "msvc_ver_bad:provider")]}),
        )
        rich, eras = td.merged_msvc_version_tables()
        # A bare integer key is not ``build:<n>``: the row is dropped and the
        # packaged table is unchanged. Non-emptiness alone would pass if the
        # key were parsed as 8168 and ``mytc`` were appended.
        assert rich[8168] == td.RICH_BUILD_PROFILES[8168]
        assert "mytc" not in rich[8168]
        assert eras == td.LINKER_ERA_PROFILES

    def test_empty_profiles_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.toolchain_detect as td

        _install_fake_module(monkeypatch, "msvc_ver_empty", provider=lambda: {"build:8168": []})
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.msvc_versions": [("p", "msvc_ver_empty:provider")]}),
        )
        rich, eras = td.merged_msvc_version_tables()
        # An empty profile list is skipped, not stored as a build with no names.
        assert rich[8168] == td.RICH_BUILD_PROFILES[8168]
        assert eras == td.LINKER_ERA_PROFILES

    def test_plugin_passes_version_exact_check(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.toolchain_detect as td

        self._patch(monkeypatch)
        rich, _ = td.merged_msvc_version_tables()
        compat = dict(td.PROFILE_COMPAT_ALL)
        compat["msvc"] = set(compat["msvc"]) | {"mytc"}  # family alignment
        _publish_detection_tables(monkeypatch, rich_build_profiles=rich, profile_compat=compat)
        info = td.ToolchainInfo(
            family="msvc", msvc_version="6.0", suggested_profiles=list(rich[8168])
        )
        aligned, _ = td.profile_matches_detection("mytc", info)
        assert aligned


class TestBinaryLoaderRegistry:
    def _patch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.formats.binary_model import BinaryInfo

        def _load(path: Path, fmt: str) -> BinaryInfo | None:
            if path.name == "junk.bin":
                return BinaryInfo(path=path, format="plugin")
            return None

        _install_fake_module(monkeypatch, "loader_plugin_test", load=_load)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.binary_loaders": [("plug", "loader_plugin_test:load")]}),
        )

    def test_plugin_loads_unparseable_binary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.formats.binary_loader as bl

        self._patch(monkeypatch)
        monkeypatch.setattr(bl, "_PLUGIN_LOADERS", bl._discover_binary_loaders())
        junk = tmp_path / "junk.bin"
        junk.write_bytes(b"\x00" * 64)
        info = bl.load_binary(junk)
        assert info.format == "plugin"

    def test_no_plugin_loader_still_raises(self, tmp_path: Path) -> None:
        import rebrew.formats.binary_loader as bl

        junk = tmp_path / "junk.bin"
        junk.write_bytes(b"\x00" * 64)
        with pytest.raises(ValueError, match="cannot be parsed as an executable"):
            bl.load_binary(junk)

    def test_wrong_return_type_loader_skipped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        import rebrew.formats.binary_loader as bl

        _install_fake_module(
            monkeypatch, "loader_plugin_dict", load=lambda path, fmt: {"format": "plugin"}
        )
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.binary_loaders": [("dict", "loader_plugin_dict:load")]}),
        )
        monkeypatch.setattr(bl, "_PLUGIN_LOADERS", bl._discover_binary_loaders())
        junk = tmp_path / "junk.bin"
        junk.write_bytes(b"\x00" * 64)
        with pytest.raises(ValueError, match="cannot be parsed as an executable"):
            bl.load_binary(junk)
        assert "expected BinaryInfo | None" in caplog.text

    def test_non_callable_loader_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.formats.binary_loader as bl

        _install_fake_module(monkeypatch, "loader_plugin_bad", load="nope")
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.binary_loaders": [("bad", "loader_plugin_bad:load")]}),
        )
        assert bl._discover_binary_loaders() == []


class TestPluginHelpPanel:
    def test_discovered_command_in_plugins_panel(self, monkeypatch: pytest.MonkeyPatch) -> None:
        fresh = typer.Typer()
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.commands": [("diagtest", "rebrew.diagnose")]}),
        )
        _activate_cli_plugins(fresh)
        cmd = next(c for c in fresh.registered_commands if c.name == "diagtest")
        assert cmd.rich_help_panel == "Plugins"


class TestCacheBackendRegistry:
    """The compile-cache store is a pluggable component (rebrew.cache_backends)."""

    class _MemoryBackend:
        """A trivial in-memory CacheBackend for tests."""

        def __init__(self, cache_dir: Path, size_limit: int = 0) -> None:
            self.hits = 0
            self.misses = 0
            self._store: dict[str, bytes] = {}

        def get(self, key: str) -> bytes | None:
            if key in self._store:
                self.hits += 1
                return self._store[key]
            self.misses += 1
            return None

        def put(self, key: str, obj_bytes: bytes) -> None:
            self._store[key] = obj_bytes

        @property
        def volume(self) -> int:
            return sum(len(v) for v in self._store.values())

        @property
        def count(self) -> int:
            return len(self._store)

        def clear(self) -> None:
            self._store.clear()

        def close(self) -> None:
            return None

        def stats(self) -> dict[str, int | float]:
            return {"entries": self.count, "volume_mib": 0.0, "size_limit_mib": 0}

    def _patch(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _factory(
            cache_dir: Path, size_limit: int = 0
        ) -> TestCacheBackendRegistry._MemoryBackend:
            return self._MemoryBackend(cache_dir, size_limit)

        _install_fake_module(monkeypatch, "cache_backend_test", factory=_factory)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.cache_backends": [("mem", "cache_backend_test:factory")]}
            ),
        )

    def test_plugin_backend_discovered(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compiler.cache as cc

        self._patch(monkeypatch)
        backends = cc._discover_cache_backends()
        assert "mem" in backends
        assert "diskcache" in backends  # packaged default intact
        monkeypatch.setattr(cc, "_CACHE_BACKENDS", backends)
        cache = cc.get_compile_cache(Path("/tmp"), "mem")
        cache.put("k", b"obj")
        assert cache.get("k") == b"obj"
        assert cache.count == 1

    def test_plugin_conflict_skipped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compiler.cache as cc

        _install_fake_module(monkeypatch, "cache_backend_dup", factory=lambda *a, **k: None)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.cache_backends": [("diskcache", "cache_backend_dup:factory")]}
            ),
        )
        backends = cc._discover_cache_backends()
        assert backends["diskcache"] is cc.CompileCache  # packaged backend survives

    def test_unknown_backend_errors(self, tmp_path: Path) -> None:
        import rebrew.compiler.cache as cc

        with pytest.raises(ValueError, match="unknown cache backend"):
            cc.get_compile_cache(tmp_path, "nope")

    def test_config_selects_backend(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compiler.cache as cc
        from rebrew.config import load_config

        self._patch(monkeypatch)
        monkeypatch.setattr(cc, "_CACHE_BACKENDS", cc._discover_cache_backends())
        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "T"\n'
            f'[targets.T]\nbinary = "{tmp_path}/t.exe"\n[cache]\nbackend = "mem"\n',
            encoding="utf-8",
        )
        cfg = load_config(root=tmp_path)
        assert cfg.cache_backend == "mem"
        cache = cc.get_compile_cache(tmp_path, cfg.cache_backend)
        assert type(cache).__name__ == "_MemoryBackend"


class TestToolchainOrigin:
    """list_toolchains reports where each toolchain came from."""

    def test_origins_recorded(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compiler.toolchain as toolchain

        overlay = tmp_path / "overlay"
        overlay.mkdir()
        (overlay / "mytc.toml").write_text('[mytc]\nbinary = "mycc"\n', encoding="utf-8")
        monkeypatch.setenv("REBREW_TOOLCHAIN_OVERLAY_DIR", str(overlay))
        monkeypatch.setattr(toolchain, "TOOLCHAINS", toolchain.build_toolchain_registry())
        assert toolchain.TOOLCHAIN_ORIGINS["msvc-6.0"] == "packaged"
        assert toolchain.TOOLCHAIN_ORIGINS["mytc"] == f"data-file {overlay / 'mytc.toml'}"
        rows = {r["name"]: r for r in toolchain.list_toolchains()}
        assert rows["mytc"]["origin"] == f"data-file {overlay / 'mytc.toml'}"
        assert rows["msvc-6.0"]["origin"] == "packaged"

    def test_docker_probed_once_for_the_whole_table(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """One `docker info` per listing, not one per toolchain.

        `docker_available` memoizes only a positive answer, so a present CLI
        against an unresponsive daemon re-probes every call; a per-row probe
        made the listing pay that timeout once per registered toolchain.
        """
        import rebrew.compiler.toolchain as toolchain

        probes: list[int] = []

        def fake_available() -> bool:
            probes.append(1)
            return False

        monkeypatch.setattr(toolchain, "docker_available", fake_available)
        rows = toolchain.list_toolchains()
        assert probes == [1]
        assert len(rows) == len(toolchain.TOOLCHAINS)
        assert all(row["docker"] is False for row in rows)


#: Refreshes the writer publishes while the registry reader runs.
_REGISTRY_REFRESHES = 300
#: Reads after which the registry reader stops even if the writer is still running.
_REGISTRY_READS_MAX = 50_000


class TestToolchainRegistryConcurrency:
    """A refresh must publish a new generation, never edit the live one.

    Readers take no lock (``TOOLCHAINS.items()`` in ``init-profiles``,
    ``sorted(TOOLCHAINS)`` on the unknown-toolchain error path).  An in-place
    ``update()``/``del`` let a single read straddle two generations: a retired
    name still visible while its replacement is not.  Republishing instead
    gives every reader one frozen, self-consistent snapshot.
    """

    def test_refresh_does_not_mutate_a_published_registry(self) -> None:
        import rebrew.compiler.toolchain as toolchain

        before = toolchain.TOOLCHAINS
        toolchain.refresh_toolchain_registry()
        after = toolchain.TOOLCHAINS
        assert after is not before, "a refresh must publish a new generation, not edit the old"
        assert set(after) == set(before)

    def test_snapshot_held_across_a_refresh_stays_complete_and_frozen(self) -> None:
        import rebrew.compiler.toolchain as toolchain

        # Publish a generation carrying a name the next refresh retires.
        stale = next(iter(toolchain.TOOLCHAINS.values()))
        published = {**toolchain.TOOLCHAINS, "obsolete-tc": stale}
        toolchain.TOOLCHAINS = published
        try:
            toolchain.refresh_toolchain_registry()
            assert "obsolete-tc" not in toolchain.TOOLCHAINS
            # The reader that resolved the old generation still holds every
            # name it saw, rather than a map edited under it mid-iteration.
            assert set(published) == set(toolchain.TOOLCHAINS) | {"obsolete-tc"}
            assert all(published[name] is not None for name in published)
        finally:
            toolchain.refresh_toolchain_registry()

    def test_concurrent_readers_never_see_a_half_retired_registry(self) -> None:
        import rebrew.compiler.toolchain as toolchain

        stale = next(iter(toolchain.TOOLCHAINS.values()))
        mixed: list[str] = []
        start = threading.Event()
        done = threading.Event()

        def reader() -> None:
            start.set()
            for _ in range(_REGISTRY_READS_MAX):
                if done.is_set():
                    return
                registry = toolchain.TOOLCHAINS
                names = set(registry)
                # Every name the reader saw must still resolve in the very same
                # generation; an in-place refresh could drop one mid-scan.
                if any(name not in registry for name in names):
                    mixed.append("registry lost a name during a single read")

        t = threading.Thread(target=reader, name="registry-reader")
        with _fine_thread_switching():
            t.start()
            start.wait(5)
            try:
                for _ in range(_REGISTRY_REFRESHES):
                    toolchain.TOOLCHAINS = {**toolchain.TOOLCHAINS, "obsolete-tc": stale}
                    toolchain.refresh_toolchain_registry()
            finally:
                done.set()
                t.join(10)
                toolchain.refresh_toolchain_registry()

        assert not t.is_alive(), "reader thread did not finish"
        assert mixed == []

    def test_published_registry_is_frozen(self) -> None:
        import rebrew.compiler.toolchain as toolchain

        with pytest.raises(TypeError):
            toolchain.TOOLCHAINS["injected"] = None  # type: ignore[index]
        with pytest.raises(TypeError):
            del toolchain.TOOLCHAINS["msvc-6.0"]

    def test_snapshot_reads_both_maps_as_one_generation(self) -> None:
        import rebrew.compiler.toolchain as toolchain

        registry, origins = toolchain.registry_snapshot()
        assert registry is toolchain.TOOLCHAINS
        assert origins is toolchain.TOOLCHAIN_ORIGINS
        assert set(origins) == set(registry)


class TestDoctorCacheCheck:
    def test_valid_backend_passes(self) -> None:
        from rebrew.doctor import check_cache_backend

        result = check_cache_backend(SimpleNamespace(cache_backend="diskcache"))
        assert result.status == "pass"

    def test_unknown_backend_fails(self) -> None:
        from rebrew.doctor import check_cache_backend

        result = check_cache_backend(SimpleNamespace(cache_backend="nope"))
        assert result.status == "fail"
        assert "not a registered backend" in result.message


class TestInitSkillsOverlay:
    def test_init_renders_user_skills(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew import init
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        user = tmp_path / "user-skills"
        (user / "my-skill").mkdir(parents=True)
        (user / "my-skill" / "SKILL.md").write_text(
            "---\nname: my-skill\ndescription: Community skill.\n---\n# For <target>\n",
            encoding="utf-8",
        )
        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(user))
        dest = tmp_path / "proj"
        dest.mkdir()
        init._copy_agent_skills(dest, "BENCH")
        rendered = dest / ".agents" / "skills" / "my-skill" / "SKILL.md"
        assert rendered.is_file()
        assert "<target>" not in rendered.read_text(encoding="utf-8")  # substituted
        # packaged skills still rendered
        assert (dest / ".agents" / "skills" / "rebrew-workflow" / "SKILL.md").is_file()

    def test_init_user_skill_overrides_packaged(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew import init
        from rebrew.skills import REBREW_SKILLS_DIR_ENV

        user = tmp_path / "user-skills"
        (user / "override").mkdir(parents=True)
        (user / "override" / "SKILL.md").write_text(
            "---\nname: rebrew-workflow\ndescription: Override.\n---\n# overridden <target>\n",
            encoding="utf-8",
        )
        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(user))
        dest = tmp_path / "proj"
        dest.mkdir()
        init._copy_agent_skills(dest, "BENCH")
        rendered = dest / ".agents" / "skills" / "rebrew-workflow" / "SKILL.md"
        assert "overridden" in rendered.read_text(encoding="utf-8")


class TestRealEntryPointMetadata:
    """Discovery through real importlib.metadata dist-info — no monkeypatch.

    The rest of the suite fakes ``entry_points()``; this test builds an
    installed-style distribution (a ``*.dist-info`` dir with an
    ``entry_points.txt`` + a module on sys.path) and exercises the actual
    discovery path, proving the mechanism works against real metadata."""

    def test_mutation_discovered_via_real_dist_info(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dist = tmp_path / "rebrew_plugin_demo-0.1.dist-info"
        dist.mkdir(parents=True)
        (dist / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: rebrew-plugin-demo\nVersion: 0.1\n",
            encoding="utf-8",
        )
        (dist / "entry_points.txt").write_text(
            "[rebrew.mutations]\nmut_demo = rebrew_plugin_demo:mut_demo\n",
            encoding="utf-8",
        )
        (tmp_path / "rebrew_plugin_demo.py").write_text(
            "def mut_demo(s, rng):\n    return None\n",
            encoding="utf-8",
        )
        monkeypatch.syspath_prepend(str(tmp_path))

        from rebrew.matcher.mutator import _merge_entry_point_mutations

        merged = _merge_entry_point_mutations()
        assert any(m.__name__ == "mut_demo" for m in merged)

    def test_command_discovered_via_real_dist_info(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dist = tmp_path / "rebrew_plugin_cmd-0.1.dist-info"
        dist.mkdir(parents=True)
        (dist / "METADATA").write_text(
            "Metadata-Version: 2.1\nName: rebrew-plugin-cmd\nVersion: 0.1\n",
            encoding="utf-8",
        )
        (dist / "entry_points.txt").write_text(
            "[rebrew.commands]\ndemo-cmd = rebrew.diagnose\n",
            encoding="utf-8",
        )
        monkeypatch.syspath_prepend(str(tmp_path))

        fresh = typer.Typer()
        _activate_cli_plugins(fresh)
        assert "demo-cmd" in [c.name for c in fresh.registered_commands]


class TestUnknownProfile:
    """A retired or unknown profile name is a config error, not msvc-6.0."""

    def test_retired_alias_is_error(self, tmp_path: Path) -> None:
        from rebrew.config import ConfigError, load_config

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "T"\n'
            f'[targets.T]\nbinary = "{tmp_path}/t.exe"\n'
            f'[compiler]\nprofile = "msvc6.3"\n',
            encoding="utf-8",
        )
        with pytest.raises(ConfigError, match=r"unknown profile 'msvc6.3'"):
            load_config(root=tmp_path)


class TestDecompilerAutoProbe:
    """A plugin backend opts into --auto probing via __rebrew_auto_probe__."""

    def _patch(self, monkeypatch: pytest.MonkeyPatch, marked: bool) -> None:
        def _fake_backend(binary: Path, va: int, root: Path, **_kwargs: Any) -> str | None:
            return None

        if marked:
            _fake_backend.__rebrew_auto_probe__ = True  # type: ignore[attr-defined]
        _install_fake_module(monkeypatch, "backend_auto_test", backend=_fake_backend)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.decompiler_backends": [("auto-dec", "backend_auto_test:backend")]}
            ),
        )

    def test_marked_backend_joins_auto_probe(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.decompiler import _merge_entry_point_backends

        self._patch(monkeypatch, marked=True)
        _map, auto = _merge_entry_point_backends()
        assert "auto-dec" in auto
        assert auto[:3] == ("r2ghidra", "r2dec", "kuna")  # curated order first

    def test_unmarked_backend_stays_name_only(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.decompiler import _merge_entry_point_backends

        self._patch(monkeypatch, marked=False)
        _map, auto = _merge_entry_point_backends()
        assert "auto-dec" not in auto
        assert "auto-dec" in _map  # still selectable by name

    def test_refresh_keeps_plugin_backend_and_its_probe_slot(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A second discovery pass must not treat the first pass's plugin as a duplicate.

        Seeding the merge from the published map re-merged every entry-point
        backend into itself, so ``refresh_backends()`` warned per backend, kept
        the stale callable, and dropped the backend out of the republished
        auto-probe order.
        """
        import rebrew.decompiler as dc
        from rebrew.decompiler import _merge_entry_point_backends, refresh_backends

        self._patch(monkeypatch, marked=True)
        saved = (dc._BACKEND_MAP, dc._AUTO_PROBE_BACKENDS)
        try:
            _merge_entry_point_backends()
            published = refresh_backends()
            _map, auto = _merge_entry_point_backends()
            assert "auto-dec" in auto
            assert published["auto-dec"] is _map["auto-dec"]
        finally:
            dc._BACKEND_MAP, dc._AUTO_PROBE_BACKENDS = saved


class TestEntryPointProvenance:
    """Entry-point toolchains record their provider module in the origin."""

    def test_origin_names_provider_module(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.compiler.toolchain as toolchain
        from rebrew.compiler.toolchain import ToolchainSpec

        monkeypatch.delenv("REBREW_TOOLCHAIN_OVERLAY_DIR", raising=False)
        _install_fake_module(
            monkeypatch,
            "prov_module_test",
            provider=lambda: {"plugtc": ToolchainSpec(name="plugtc", image=None, binary="pcc")},
        )
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(**{"rebrew.toolchains": [("plugtc", "prov_module_test:provider")]}),
        )
        monkeypatch.setattr(toolchain, "TOOLCHAINS", toolchain.build_toolchain_registry())
        assert toolchain.TOOLCHAIN_ORIGINS["plugtc"] == "entry-point:prov_module_test"


class TestSkillsDirWarning:
    def test_missing_skills_dir_warns_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
    ) -> None:
        from rebrew.skills import REBREW_SKILLS_DIR_ENV, _list_skills

        monkeypatch.setenv(REBREW_SKILLS_DIR_ENV, str(tmp_path / "nope"))
        with caplog.at_level("WARNING", logger="rebrew.skills"):
            _list_skills()
            _list_skills()  # second call must not re-warn
        assert sum("is not a directory" in r.message for r in caplog.records) == 1


class TestNativeElfToolchains:
    """gcc/clang are ELF profiles backed by their docker images (the compiler
    runs natively inside the image) — an ELF profile must actually compile."""

    def test_gcc_clang_in_registry(self) -> None:
        from rebrew.compiler.toolchain import TOOLCHAINS

        for name in ("gcc-14.2.0", "clang-18.1.8"):
            spec = TOOLCHAINS.get(name)
            assert spec is not None
            assert spec.image is not None
            assert spec.image.endswith("-linux-x64")
            assert spec.image_entrypoint is not None  # the image ENTRYPOINT is published
            assert spec.image_entrypoint.startswith("/")
            assert spec.runtime == "native"
            assert spec.flags_style == "posix"
            assert spec.obj_ext == ".o"

    @pytest.mark.parametrize("profile", ["gcc-14.2.0", "clang-18.1.8"])
    def test_elf_profile_compiles(self, tmp_path: Path, profile: str) -> None:
        import warnings

        from rebrew.compiler.compile import compile_to_obj
        from rebrew.compiler.toolchain import TOOLCHAINS, image_present
        from rebrew.config import load_config

        image = TOOLCHAINS[profile].image
        assert image is not None
        if not image_present(image):
            pytest.skip(f"{image} not built")

        (tmp_path / "rebrew-project.toml").write_text(
            '[project]\ndefault_target = "T"\n'
            f'[targets.T]\nbinary = "{tmp_path}/t.elf"\nformat = "elf"\n'
            f'[compiler]\nprofile = "{profile}"\n',
            encoding="utf-8",
        )
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            cfg = load_config(root=tmp_path)
        src = tmp_path / "f.c"
        src.write_text("int f(int a){return a+1;}\n", encoding="utf-8")
        obj, err = compile_to_obj(cfg, src, "", tmp_path, obj_name="f.o")
        assert obj is not None, err
        assert err == ""
        # The returned path is the named ELF object, not merely a string:
        # it exists, carries the ELF magic, and exposes symbol `f`.
        from rebrew.matcher.parsers import list_obj_symbols

        obj_path = Path(obj)
        assert obj_path.is_file()
        assert obj_path.name == "f.o"
        assert obj_path.read_bytes()[:4] == b"\x7fELF"
        assert "f" in list_obj_symbols(obj_path)


class TestRefreshAll:
    """refresh_all() re-runs discovery and refreshes every registry snapshot."""

    def test_refresh_all_counts(self) -> None:
        from rebrew.registry import refresh_all

        counts = refresh_all()
        assert counts["toolchains"] >= 39
        assert counts["decompiler_backends"] >= 4
        assert counts["mutations"] > 100
        assert counts["cache_backends"] >= 1
        assert counts["library_presets"] >= 5
        assert counts["toolchain_detectors"] >= 1
        assert counts["msvc_versions"] >= 1

    def test_refresh_reads_entry_points_edited_in_place(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.compiler.cache import available_cache_backends
        from rebrew.registry import refresh_all

        dist = tmp_path / "refresh_test-1.0.dist-info"
        dist.mkdir()
        (dist / "METADATA").write_text("Name: refresh-test\nVersion: 1.0\n", encoding="utf-8")
        entry_file = dist / "entry_points.txt"
        entry_file.write_text(
            "[rebrew.cache_backends]\nold = rebrew.diagnose:main\n", encoding="utf-8"
        )
        monkeypatch.syspath_prepend(str(tmp_path))
        assert any(r.name == "old" for r in entry_point_registrations("rebrew.cache_backends"))
        entry_file.write_text(
            "[rebrew.cache_backends]\nnew = rebrew.diagnose:main\n", encoding="utf-8"
        )
        refresh_all()
        names = {r.name for r in entry_point_registrations("rebrew.cache_backends")}
        assert "new" in names
        assert "old" not in names
        assert "new" in available_cache_backends()
        assert "old" not in available_cache_backends()

    def test_refresh_all_keys_are_group_names(self) -> None:
        """Every count key is an entry-point group minus the ``rebrew.`` prefix."""
        from rebrew.registry import refresh_all

        assert set(refresh_all()) == {
            "toolchains",
            "decompiler_backends",
            "mutations",
            "flag_sets",
            "library_presets",
            "binary_detectors",
            "toolchain_detectors",
            "msvc_versions",
            "binary_loaders",
            "cache_backends",
            "metadata_backends",
            "discoverers",
        }

    def test_toolchain_refresh_never_empties_registry(self) -> None:
        """Concurrent readers must not observe TOOLCHAINS mid-clear.

        ``refresh_toolchain_registry`` used to ``clear()`` then ``update()``;
        verify -j N / GA workers reading unlocked saw an empty map and failed
        with "unknown toolchain" for the duration of the rebuild.
        """
        import threading
        import time

        from rebrew.compiler.toolchain import (
            TOOLCHAIN_ORIGINS,
            TOOLCHAINS,
            refresh_toolchain_registry,
        )

        errors: list[BaseException] = []
        stop = threading.Event()

        def _reader() -> None:
            try:
                while not stop.wait(0.001):
                    if not TOOLCHAINS or "msvc-6.0" not in TOOLCHAINS:
                        raise AssertionError("TOOLCHAINS empty or missing msvc-6.0 mid-refresh")
                    # Origins publish under the same lock as TOOLCHAINS — a
                    # mid-merge origins map must not drop packaged names.
                    if "msvc-6.0" not in TOOLCHAIN_ORIGINS:
                        raise AssertionError("TOOLCHAIN_ORIGINS missing msvc-6.0 mid-refresh")
            except BaseException as exc:
                errors.append(exc)
                stop.set()

        readers = [threading.Thread(target=_reader, daemon=True) for _ in range(4)]
        for t in readers:
            t.start()
        try:
            for _ in range(3):
                refresh_toolchain_registry()
                assert "msvc-6.0" in TOOLCHAINS
                assert "msvc-6.0" in TOOLCHAIN_ORIGINS
                time.sleep(0.01)
        finally:
            stop.set()
            for t in readers:
                t.join(timeout=10)
        assert not any(t.is_alive() for t in readers), "reader thread wedged"
        assert errors == []

    def test_refresh_picks_up_installed_plugin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import rebrew.compiler.cache as cc
        from rebrew.registry import refresh_all

        self._patch_plugin(monkeypatch)
        assert "mem2" not in cc._CACHE_BACKENDS
        counts = refresh_all()
        assert counts["cache_backends"] >= 2
        assert "mem2" in cc._CACHE_BACKENDS  # snapshot refreshed in place

    def _patch_plugin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def _factory(cache_dir: Path, size_limit: int = 0) -> object:
            return None

        _install_fake_module(monkeypatch, "cache_backend_refresh", factory=_factory)
        monkeypatch.setattr(
            "rebrew.registry.entry_points",
            _fake_entry_points(
                **{"rebrew.cache_backends": [("mem2", "cache_backend_refresh:factory")]}
            ),
        )


class TestNativeCacheKey:
    """Native specs must key the compile cache by their binary, not the
    config's MSVC compiler_command (gcc vs clang would otherwise collide)."""

    def test_gcc_and_clang_get_distinct_ids(self, tmp_path: Path) -> None:
        import warnings

        from rebrew.compiler.cache import compile_cache_key
        from rebrew.config import load_config

        def _id(profile: str) -> str:
            (tmp_path / "rebrew-project.toml").write_text(
                '[project]\ndefault_target = "T"\n'
                f'[targets.T]\nbinary = "{tmp_path}/t.elf"\nformat = "elf"\n'
                f'[compiler]\nprofile = "{profile}"\n',
                encoding="utf-8",
            )
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                cfg = load_config(root=tmp_path)
            from rebrew.compiler.toolchain import TOOLCHAINS

            spec = TOOLCHAINS[cfg.compiler_profile]
            return f"native:{spec.binary}"

        k_gcc = compile_cache_key("int f(){}", "f.c", [], [], _id("gcc-14.2.0"))
        k_clang = compile_cache_key("int f(){}", "f.c", [], [], _id("clang-18.1.8"))
        assert k_gcc != k_clang
        assert "wine" not in _id("gcc-14.2.0")  # not the MSVC default


class TestSkillNameSanitization:
    """A skill's frontmatter name must never escape the skills directory."""

    def test_safe_name_helper(self) -> None:
        from rebrew.skills import safe_skill_name

        assert safe_skill_name("../../evil") == "..-..-evil"
        assert safe_skill_name("/abs/path") == "abs-path"
        assert safe_skill_name("rebrew-workflow") == "rebrew-workflow"
        assert safe_skill_name("!!!") == ""


class TestFlagDataSyncPreservation:
    """A sync run must not wipe the hand-maintained flag families."""

    def test_splice_preserves_tail(self, tmp_path: Path) -> None:
        from tools.sync_decomp_flags import splice_preserved_tail

        generated = '"""Auto-generated..."""\n\nCOMMON_MSVC_FLAGS = []\n'
        existing = (
            '"""Auto-generated..."""\nCOMMON_MSVC_FLAGS = []\n'
            "# --- Hand-maintained flag families below ---\n"
            "WATCOM_FLAGS = []\nGCC_FLAGS = []\n"
        )
        p = tmp_path / "flag_data.py"
        p.write_text(existing, encoding="utf-8")
        out = splice_preserved_tail(generated, p)
        assert "WATCOM_FLAGS" in out and "GCC_FLAGS" in out
        assert "COMMON_MSVC_FLAGS = []" in out

    def test_splice_no_existing_file(self, tmp_path: Path) -> None:
        from tools.sync_decomp_flags import splice_preserved_tail

        generated = '"""gen"""\n'
        out = splice_preserved_tail(generated, tmp_path / "missing.py")
        assert out == generated


class TestImportRegistrationWrapping:
    def test_non_import_error_is_wrapped(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A plugin module raising anything at import (SyntaxError, ValueError)
        escaped the RegistryError the skip/degrade policy keys on, so one broken
        optional plugin bricked the module importing it."""
        import importlib

        from rebrew.registry import Registration, RegistryError, import_registration

        def _boom(name: str) -> object:
            raise ValueError("broken plugin")

        monkeypatch.setattr(importlib, "import_module", _boom)
        reg = Registration(
            name="x", module="broken", attr="", group="rebrew.cache_backends", origin="test"
        )
        with pytest.raises(RegistryError):
            import_registration(reg)


class TestConcurrentEntryPoints:
    def test_concurrent_installed_entry_points(self) -> None:
        """Concurrent entry-point discovery must not race or corrupt the snapshot."""
        import threading

        from thread_util import join_all

        from rebrew import registry

        old = registry._entry_points_snapshot
        try:
            registry._entry_points_snapshot = None
            results: list[Any] = []
            barrier = threading.Barrier(8)

            def _worker() -> None:
                barrier.wait()
                results.append(registry._installed_entry_points())

            threads = [threading.Thread(target=_worker, daemon=True) for _ in range(8)]
            for t in threads:
                t.start()
            join_all(threads)

            assert len(results) == 8
            assert registry._entry_points_snapshot is not None
        finally:
            registry._entry_points_snapshot = old

    def test_slow_scan_does_not_overwrite_fresh_listing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A scan paused across a plugin install must not publish its stale listing."""
        import os
        import threading
        import time

        from thread_util import join_all

        from rebrew import registry

        (tmp_path / "a-1.dist-info").mkdir()
        monkeypatch.setattr(sys, "path", [str(tmp_path)])
        with registry._IMPORT_DIRECTORY_LOCK:
            registry._IMPORT_DIRECTORY_CONTENTS.clear()
        real_scandir = os.scandir
        paused = threading.Event()
        release = threading.Event()
        first = [True]

        def slow_scandir(path: Any) -> Any:
            entries = list(real_scandir(path))
            if first[0] and str(path) == str(tmp_path):
                first[0] = False
                paused.set()
                release.wait(timeout=10)

            class _Ctx:
                def __enter__(self) -> Any:
                    return iter(entries)

                def __exit__(self, *args: object) -> bool:
                    return False

            return _Ctx()

        monkeypatch.setattr(registry.os, "scandir", slow_scandir)
        result: dict[str, Any] = {}

        def _reader() -> None:
            result["fp"] = registry._sys_path_fingerprint()

        thread = threading.Thread(target=_reader, daemon=True)
        thread.start()
        assert paused.wait(timeout=10)
        (tmp_path / "b-2.dist-info").mkdir()
        # Nudge the directory mtime past the slow scan's stamp tick.
        future = time.time_ns() + 2_000_000_000
        os.utime(tmp_path, ns=(future, future))
        fresh = registry._sys_path_fingerprint()
        assert "b-2.dist-info" in [m[0] for m in fresh[0][2]]
        release.set()
        join_all([thread])
        assert "b-2.dist-info" in [m[0] for m in result["fp"][0][2]]
        again = registry._sys_path_fingerprint()
        assert "b-2.dist-info" in [m[0] for m in again[0][2]]


def test_project_outputs_do_not_rescan_installed_distributions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import rebrew.registry as registry

    calls = []

    def installed() -> Any:
        calls.append(1)
        return _fake_entry_points()()

    monkeypatch.setattr(registry, "entry_points", installed)
    monkeypatch.setattr(sys, "path", [str(tmp_path)])
    entry_point_registrations("rebrew.commands")
    (tmp_path / "report.json").write_text("{}")
    entry_point_registrations("rebrew.commands")
    assert len(calls) == 1
    metadata = tmp_path / "plugin-1.0.dist-info"
    metadata.mkdir()
    entry_point_registrations("rebrew.commands")
    assert len(calls) == 2
    metadata.rename(tmp_path / "plugin-1.1.dist-info")
    entry_point_registrations("rebrew.commands")
    assert len(calls) == 3
    (tmp_path / "plugin-1.1.dist-info").rmdir()
    entry_point_registrations("rebrew.commands")
    assert len(calls) == 4

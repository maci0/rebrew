"""Tests for the component/context runtime (rebrew.app.plugin)."""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import partial
from types import MethodType
from typing import Any

import pytest
import typer
from rich.console import Console

from rebrew.app.plugin import (
    CLI_SERVICE,
    CONSOLE_SERVICE,
    CliComponent,
    CoeffectScope,
    ComponentError,
    Context,
    Panel,
    _is_coroutine_callable,
    activate,
)


class TestContext:
    def test_provide_twice_raises(self) -> None:
        ctx = Context()
        ctx.provide("a", 1)
        with pytest.raises(ComponentError, match="already provided"):
            ctx.provide("a", 2)

    def test_resolve_missing_raises(self) -> None:
        with pytest.raises(ComponentError, match="not provided"):
            Context().resolve("nope")

    def test_effects_run_in_reverse_order(self) -> None:
        ctx = Context()
        order: list[str] = []
        ctx.effect(lambda: order.append("first"))
        ctx.effect(lambda: order.append("second"))
        ctx.dispose()
        assert order == ["second", "first"]

    def test_dispose_is_idempotent(self) -> None:
        ctx = Context()
        calls: list[int] = []
        ctx.effect(lambda: calls.append(1))
        ctx.dispose()
        ctx.dispose()
        assert calls == [1]

    def test_effect_after_dispose_raises(self) -> None:
        ctx = Context()
        ctx.dispose()
        assert ctx.disposed
        with pytest.raises(ComponentError, match="disposed"):
            ctx.effect(lambda: None)

    def test_provide_is_revertible(self) -> None:
        """A provision is an effect: its inverse, the key's restriction, runs
        in reverse order with the others, after any effect recorded later."""
        ctx = Context()
        seen: list[bool] = []
        ctx.provide("a", 1)
        assert ctx.resolve("a") == 1
        ctx.effect(lambda: seen.append(ctx.has("a")))
        ctx.dispose()
        assert seen == [True]
        assert not ctx.has("a")

    def test_dispose_withdraws_provisions(self) -> None:
        ctx = Context()
        ctx.provide("a", 1)
        ctx.dispose()
        assert not ctx.has("a")
        with pytest.raises(ComponentError, match="disposed"):
            ctx.provide("b", 2)


@dataclass
class _Component:
    """A test component that can publish a service and record activation."""

    needs: tuple[str, ...] = ()
    services: tuple[tuple[str, Any], ...] = ()
    log: list[str] = field(default_factory=list)
    name: str = "component"
    order: list[str] | None = None

    @property
    def provides(self) -> tuple[str, ...]:
        return tuple(key for key, _ in self.services)

    def apply(self, ctx: Context) -> None:
        self.log.append(self.name)
        if self.order is not None:
            self.order.append(self.name)
        for key, value in self.services:
            ctx.provide(key, value)


class TestActivate:
    def test_activates_a_component_with_no_needs(self) -> None:
        comp = _Component(name="a")
        activate([comp], Context())
        assert comp.log == ["a"]

    def test_declared_dependency_decides_order(self) -> None:
        """A component needing a service activates only after its provider."""
        ctx = Context()
        order: list[str] = []
        provider = _Component(name="provider", services=(("svc", 42),), order=order)
        consumer = _Component(name="consumer", needs=("svc",), order=order)
        # Consumer listed first on purpose; the declaration fixes the order.
        activate([consumer, provider], ctx)
        assert order == ["provider", "consumer"]
        assert ctx.resolve("svc") == 42

    def test_unsatisfied_needs_stay_inactive_until_provided(self) -> None:
        ctx = Context()
        comp = _Component(name="lonely", needs=("missing",))
        activate([comp], ctx)
        assert comp.log == []
        ctx.provide("missing", 42)
        assert comp.log == ["lonely"]

    def test_dependency_cycle_stays_inactive(self) -> None:
        ctx = Context()
        a = _Component(name="a", needs=("b_svc",))
        b = _Component(name="b", needs=("a_svc",))
        activate([a, b], ctx)
        assert a.log == [] and b.log == []


@dataclass
class _RevertibleComponent:
    """A component that records activation and reverts through an effect."""

    needs: tuple[str, ...] = ()
    provides: tuple[str, ...] = ()
    log: list[str] = field(default_factory=list)

    def apply(self, ctx: Context) -> None:
        self.log.append("on")
        ctx.effect(lambda: self.log.append("off"))


class TestReactiveCoeffects:
    def test_component_activates_when_its_service_appears(self) -> None:
        """A change classified as activating runs the component's effects."""
        ctx = Context()
        scope = CoeffectScope(ctx)
        comp = _RevertibleComponent(needs=("svc",))
        scope.add(comp)
        assert comp.log == []
        ctx.provide("svc", 1)
        assert comp.log == ["on"]

    def test_closing_one_scope_leaves_another_untouched(self) -> None:
        """Closing a scope reverts its activations and no other scope's."""
        ctx = Context()
        steady = _RevertibleComponent()
        dependent = _RevertibleComponent(needs=("svc",))
        CoeffectScope(ctx).add(steady)
        scope = CoeffectScope(ctx)
        scope.add(dependent)
        ctx.provide("svc", 1)
        scope.close()
        assert steady.log == ["on"]
        assert dependent.log == ["on", "off"]
        ctx.dispose()
        assert steady.log == ["on", "off"]

    def test_a_component_that_provides_activates_its_waiter(self) -> None:
        """Activation may satisfy another specification in the same pass."""
        ctx = Context()
        scope = CoeffectScope(ctx)
        waiter = _RevertibleComponent(needs=("svc",))
        provider = _Component(name="provider", services=(("svc", 7),))
        scope.add(waiter)
        scope.add(provider)
        assert waiter.log == ["on"]
        assert ctx.resolve("svc") == 7

    def test_close_reverts_every_activation(self) -> None:
        ctx = Context()
        scope = CoeffectScope(ctx)
        comp = _RevertibleComponent(needs=("svc",))
        waiting = _RevertibleComponent(needs=("missing",))
        scope.add(comp)
        scope.add(waiting)
        ctx.provide("svc", 1)
        scope.close()
        assert comp.log == ["on", "off"]
        ctx.provide("missing", 1)
        assert waiting.log == []

    def test_dispose_closes_scope_and_reverts_once(self) -> None:
        ctx = Context()
        scope = CoeffectScope(ctx)
        comp = _RevertibleComponent()
        scope.add(comp)
        ctx.dispose()
        assert comp.log == ["on", "off"]
        scope.close()
        ctx.dispose()
        assert comp.log == ["on", "off"]

    def test_close_then_dispose_reverts_once(self) -> None:
        ctx = Context()
        scope = CoeffectScope(ctx)
        comp = _RevertibleComponent()
        scope.add(comp)
        scope.close()
        ctx.dispose()
        assert comp.log == ["on", "off"]

    def test_add_after_close_does_not_activate(self) -> None:
        ctx = Context()
        scope = CoeffectScope(ctx)
        scope.close()
        late = _RevertibleComponent()
        scope.add(late)
        assert late.log == []


class TestCliComponent:
    @pytest.mark.parametrize("is_group", [False, True])
    def test_lazy_export_failure_mounts_stub_and_preserves_other_commands(
        self, monkeypatch: pytest.MonkeyPatch, is_group: bool
    ) -> None:
        import sys
        from types import ModuleType

        from typer.testing import CliRunner

        module = ModuleType("cordis_lazy_cli")

        def missing(name: str) -> Any:
            raise ValueError(f"lazy export {name} failed")

        def healthy() -> None:
            """A healthy sibling command."""

        monkeypatch.setattr(module, "healthy", healthy, raising=False)
        monkeypatch.setattr(module, "__getattr__", missing, raising=False)
        monkeypatch.setitem(sys.modules, module.__name__, module)
        app = typer.Typer()

        @app.callback()
        def root() -> None:
            pass

        ctx = self._context(app)
        broken = CliComponent(
            name="broken",
            module=module.__name__,
            help="x",
            panel=Panel.PLUGINS,
            is_group=is_group,
        )
        sibling = CliComponent(
            name="healthy", module=module.__name__, attr="healthy", help="x", panel=Panel.PLUGINS
        )
        scope = activate([broken, sibling], ctx)
        result = CliRunner().invoke(app, ["broken"])
        assert result.exit_code == 2 and "lazy export" in result.output
        assert CliRunner().invoke(app, ["healthy"]).exit_code == 0
        scope.close()
        assert app.registered_commands == [] and app.registered_groups == []
        ctx.dispose()

    def test_unavailable_stub_uses_one_json_error_envelope(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json
        import sys

        from typer.testing import CliRunner

        import rebrew.app.plugin as plug

        app = plug.make_stub_app("broken.module", ValueError("bad import"), Console(stderr=True))
        monkeypatch.setattr(sys, "argv", ["rebrew", "broken", "--json"])
        result = CliRunner().invoke(app, [])

        assert result.exit_code == 2
        assert result.stdout == ""
        assert len(result.stderr.strip().splitlines()) == 1
        error = json.loads(result.stderr)["error"]
        assert error["kind"] == "failure"
        assert "broken.module" in error["message"]
        assert "bad import" in error["message"]

    def _context(self, app: typer.Typer) -> Context:
        ctx = Context()
        ctx.provide(CLI_SERVICE, app)
        ctx.provide(CONSOLE_SERVICE, Console(stderr=True))
        return ctx

    def test_mounts_command_and_disposer_removes_it(self) -> None:
        app = typer.Typer()
        ctx = self._context(app)
        component = CliComponent(
            name="diag", module="rebrew.diagnose", help="diag", panel=Panel.ANALYSIS
        )
        activate([component], ctx)
        assert [c.name for c in app.registered_commands] == ["diag"]
        ctx.dispose()
        assert app.registered_commands == []

    def test_mounts_group_and_disposer_removes_it(self) -> None:
        app = typer.Typer()
        ctx = self._context(app)
        component = CliComponent(
            name="lib",
            module="rebrew.library.cli",
            help="lib",
            panel=Panel.PROJECT_SETUP,
            is_group=True,
        )
        activate([component], ctx)
        assert [g.name for g in app.registered_groups] == ["lib"]
        ctx.dispose()
        assert app.registered_groups == []

    def test_broken_module_mounts_unavailable_stub(self) -> None:
        app = typer.Typer()
        ctx = self._context(app)
        component = CliComponent(
            name="broken", module="rebrew.no_such_module", help="x", panel=Panel.PLUGINS
        )
        activate([component], ctx)
        assert [c.name for c in app.registered_commands] == ["broken"]
        assert app.registered_commands[0].rich_help_panel == Panel.PLUGINS

    def test_wrong_kind_group_mounts_unavailable_stub(self) -> None:
        app = typer.Typer()
        ctx = self._context(app)
        component = CliComponent(
            name="wrong",
            module="rebrew.diagnose",
            attr="main",
            help="x",
            panel=Panel.PLUGINS,
            is_group=True,
        )
        activate([component], ctx)
        assert [g.name for g in app.registered_groups] == ["wrong"]

    def test_wrong_kind_error_carries_structured_fields(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.app.plugin as plug
        from rebrew.registry import RegistryError

        seen: list[Exception] = []
        real = plug.make_stub_app

        def _capture(module: str, error: Exception, console: Console) -> typer.Typer:
            seen.append(error)
            return real(module, error, console)

        monkeypatch.setattr(plug, "make_stub_app", _capture)
        app = typer.Typer()
        component = CliComponent(
            name="wrong",
            module="rebrew.diagnose",
            attr="main",
            help="x",
            panel=Panel.PLUGINS,
            is_group=True,
            origin="entry-point",
        )
        activate([component], self._context(app))
        [error] = seen
        assert isinstance(error, RegistryError)
        assert (error.group, error.name, error.origin) == (
            plug.MULTI_COMMANDS_GROUP,
            "wrong",
            "entry-point",
        )


class TestBuiltinManifest:
    def test_names_and_targets_are_unique(self) -> None:
        from rebrew.app.builtins import BUILTIN_COMPONENTS

        names = [c.name for c in BUILTIN_COMPONENTS]
        targets = [
            (c.module, c.attr or ("app" if c.is_group else "main")) for c in BUILTIN_COMPONENTS
        ]
        assert len(names) == len(set(names))
        assert len(targets) == len(set(targets))

    def test_panels_are_declared(self) -> None:
        from rebrew.app.builtins import BUILTIN_COMPONENTS

        # Non-empty first: ``all(...)`` over an empty manifest passes
        # vacuously, so an emptied BUILTIN_COMPONENTS must fail here.
        assert BUILTIN_COMPONENTS
        assert all(c.panel in Panel.ALL for c in BUILTIN_COMPONENTS)

    def test_domain_app_first_access_composes_once_under_race(self) -> None:
        """Concurrent first ``<domain>_app`` access must publish one app."""
        import threading

        from thread_util import join_all

        import rebrew.app.builtins as builtins_mod

        # Evict one domain's cached app so the race runs regardless of which
        # earlier test composed every domain; restore it afterwards. Without
        # this the test depends on execution order (StopIteration once the
        # umbrella has composed all domains).
        domain = next(iter(builtins_mod.DOMAIN_COMPONENTS))
        attr = f"{domain}_app"
        cached_app = builtins_mod.__dict__.pop(attr, None)
        cached_scope = builtins_mod._DOMAIN_SCOPES.pop(domain, None)
        original = builtins_mod._domain_app
        composes: list[str] = []
        # Hold the compose window open until every racer has attempted access.
        # Widening by a fixed sleep was load-dependent: on a loaded host the
        # other threads might not start within it, and the race never happened.
        # The winner blocks in counting() until the main thread has seen all
        # four attempts; without single-flight the rest compose concurrently.
        state = threading.Condition()
        attempted = 0
        composing = False
        release = threading.Event()

        def counting(name: str, *, base: Any = None) -> Any:
            nonlocal composing
            with state:
                composes.append(name)
                composing = True
                state.notify_all()
            # Timeout is a deadlock guard, not synchronization: main sets
            # release once all racers are in flight.
            assert release.wait(timeout=10)
            return original(name, base=base)

        builtins_mod._domain_app = counting  # type: ignore[misc]
        seen: list[Any] = []
        errors: list[BaseException] = []
        observed_lock = threading.Lock()

        def fetch() -> None:
            nonlocal attempted
            try:
                with state:
                    attempted += 1
                    state.notify_all()
                app = getattr(builtins_mod, attr)
                with observed_lock:
                    seen.append(app)
            except BaseException as exc:  # surfaced by the assertion below
                with observed_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=fetch) for _ in range(4)]
        published: Any = None
        try:
            for thread in threads:
                thread.start()
            with state:
                # Deadlock guard only; in a correct run all four attempt and
                # one composes promptly without needing the timeout.
                ready = state.wait_for(lambda: attempted == 4 and composing, timeout=10)
            assert ready, f"racers never contended: attempted={attempted} composing={composing}"
            release.set()
            join_all(threads)
            # Pin what the race itself published before the finally evicts it;
            # a no-publish race must fail here, not pass on the restored entry.
            published = builtins_mod.__dict__.get(attr)
        finally:
            release.set()
            builtins_mod._domain_app = original  # type: ignore[misc]
            # Restore the evicted cache entry if this race did not publish
            # its own (it does on success); drop the race's entry otherwise
            # when there was none cached before, leaving first-access lazy.
            if cached_app is None:
                builtins_mod.__dict__.pop(attr, None)
                builtins_mod._DOMAIN_SCOPES.pop(domain, None)
            else:
                builtins_mod.__dict__[attr] = cached_app
                if cached_scope is not None:
                    builtins_mod._DOMAIN_SCOPES[domain] = cached_scope
        assert not errors, errors
        assert composes == [domain]
        assert len({id(app) for app in seen}) == 1
        assert published is seen[0], "race did not publish the app it returned"


class _Probe:
    """Minimal Component: records apply calls, optionally provides."""

    def __init__(
        self,
        name: str,
        needs: tuple[str, ...] = (),
        provides: dict[str, Any] | None = None,
        calls: list[str] | None = None,
    ) -> None:
        self._name = name
        self.needs = needs
        self._provides = provides or {}
        self.provides = tuple(self._provides)
        self.calls = calls if calls is not None else []

    def apply(self, ctx: Context) -> None:
        self.calls.append(self._name)
        for key, value in self._provides.items():
            ctx.provide(key, value)


class TestMultiScope:
    """Every provision classifies against every scope (Definition 22)."""

    def test_two_scopes_on_one_context_both_classify(self) -> None:
        ctx = Context()
        first = _Probe("first", needs=("a",))
        second = _Probe("second", needs=("a",))
        CoeffectScope(ctx).add(first)
        CoeffectScope(ctx).add(second)
        ctx.provide("a", 1)
        assert first.calls == ["first"]
        assert second.calls == ["second"]

    def test_closed_scope_stops_classifying(self) -> None:
        ctx = Context()
        first = _Probe("first", needs=("a",))
        scope = CoeffectScope(ctx)
        scope.add(first)
        scope.close()
        ctx.provide("a", 1)
        assert first.calls == []


class TestCliComponentNeeds:
    def test_default_needs_declares_cli_services(self) -> None:
        """CliComponent.apply resolves both services, so both are declared:
        the component mounts only once both are provided."""
        ctx = Context()
        app = typer.Typer()
        ctx.provide(CLI_SERVICE, app)
        scope = CoeffectScope(ctx)
        comp = CliComponent(name="probe", module="rebrew.status", help="h", panel="Development")
        assert comp.needs == (CLI_SERVICE, CONSOLE_SERVICE)
        scope.add(comp)
        assert app.registered_commands == []
        ctx.provide(CONSOLE_SERVICE, Console())
        assert len(app.registered_commands) == 1
        scope.close()
        assert app.registered_commands == []


class TestMidApplyFailure:
    def test_failed_apply_leaves_no_residue(self) -> None:
        """Effects installed before apply() raises belong to no live entry;
        _activate reverts them inline so nothing orphans."""

        class _Boom:
            needs: tuple[str, ...] = ()
            provides: tuple[str, ...] = ("half",)

            def apply(self, ctx: Context) -> None:
                ctx.provide("half", 1)
                raise RuntimeError("mid-apply failure")

        ctx = Context()
        scope = CoeffectScope(ctx)
        with pytest.raises(RuntimeError, match="mid-apply failure"):
            scope.add(_Boom())
        assert not ctx.has("half")
        assert [effect.key for effect in ctx._effects] == [None]


class TestCompositionLifecycle:
    def test_close_during_apply_reverts_late_effects(self) -> None:
        ctx = Context()
        scope = CoeffectScope(ctx)
        log: list[str] = []

        class _Closes:
            needs: tuple[str, ...] = ()
            provides: tuple[str, ...] = ("late",)

            def apply(self, c: Context) -> None:
                scope.close()
                c.provide("late", 1)
                c.effect(lambda: log.append("off"))

        scope.add(_Closes())
        assert log == ["off"]
        assert not ctx.has("late")
        assert ctx._effects == []

    def test_cleanup_preserves_all_failures(self) -> None:
        ctx = Context()
        ctx.provide("service", 1)

        def _fail(message: str) -> None:
            raise RuntimeError(message)

        ctx.effect(lambda: _fail("first"))
        ctx.effect(lambda: _fail("second"))
        with pytest.raises(ExceptionGroup) as caught:
            ctx.dispose()
        assert [str(error) for error in caught.value.exceptions] == ["second", "first"]
        assert not ctx.has("service")

    def test_activation_and_cleanup_failures_are_both_reported(self) -> None:
        ctx = Context()

        class _Fail:
            needs: tuple[str, ...] = ()
            provides: tuple[str, ...] = ("half",)

            def apply(self, c: Context) -> None:
                c.provide("half", 1)

                def _cleanup() -> None:
                    raise ValueError("cleanup failed")

                c.effect(_cleanup)
                raise RuntimeError("apply failed")

        with pytest.raises(ExceptionGroup) as caught:
            activate([_Fail()], ctx)
        assert [str(error) for error in caught.value.exceptions] == [
            "apply failed",
            "cleanup failed",
        ]
        assert not ctx.has("half")
        assert ctx._effects == []

    def test_failed_composition_rolls_back_previously_active_components(self) -> None:
        ctx = Context()
        stable = _RevertibleComponent()

        class _Fail:
            needs: tuple[str, ...] = ()
            provides: tuple[str, ...] = ("half",)

            def apply(self, c: Context) -> None:
                c.provide("half", 1)
                raise RuntimeError("apply failed")

        with pytest.raises(RuntimeError, match="apply failed"):
            activate([stable, _Fail()], ctx)
        assert stable.log == ["on", "off"]
        assert not ctx.has("half")
        assert ctx._scopes == [] and ctx._effects == []

    def test_failed_provider_is_never_visible_to_other_scopes(self) -> None:
        ctx = Context()
        consumer = _RevertibleComponent(needs=("half",))
        activate([consumer], ctx)

        class _Fail:
            needs: tuple[str, ...] = ()
            provides: tuple[str, ...] = ("half",)

            def apply(self, c: Context) -> None:
                c.provide("half", 1)
                assert consumer.log == []
                raise RuntimeError("apply failed")

        with pytest.raises(RuntimeError, match="apply failed"):
            CoeffectScope(ctx).add(_Fail())
        assert consumer.log == []

    def test_successful_provider_commits_to_other_scopes(self) -> None:
        ctx = Context()
        consumer = _RevertibleComponent(needs=("service",))
        activate([consumer], ctx)

        class _Provider:
            needs: tuple[str, ...] = ()
            provides: tuple[str, ...] = ("service",)

            def apply(self, c: Context) -> None:
                c.provide("service", 1)
                assert consumer.log == []

        activate([_Provider()], ctx)
        assert consumer.log == ["on"]

    @pytest.mark.parametrize("operation", ["close", "dispose"])
    def test_transitive_teardown_keeps_dependencies_available(self, operation: str) -> None:
        ctx = Context()
        ctx.provide("base", 1)
        log: list[str] = []

        class _Provider:
            needs = ("base",)
            provides: tuple[str, ...] = ("middle",)

            def apply(self, c: Context) -> None:
                c.effect(lambda: log.append(f"provider:{c.resolve('base')}"))
                c.provide("middle", 2)

        class _Consumer:
            needs = ("middle",)
            provides: tuple[str, ...] = ()

            def apply(self, c: Context) -> None:
                c.effect(lambda: log.append(f"consumer:{c.resolve('middle')}"))

        # Registration order is the reverse of activation order.
        scope = activate([_Consumer(), _Provider()], ctx)
        if operation == "close":
            scope.close()
        else:
            ctx.dispose()
        assert log == ["consumer:2", "provider:1"]

    def test_cross_scope_teardown_precedes_provider_effects(self) -> None:
        ctx = Context()
        ctx.provide("base", 1)
        log: list[str] = []

        class _Provider:
            needs = ("base",)
            provides: tuple[str, ...] = ("middle",)

            def apply(self, c: Context) -> None:
                c.provide("middle", 2)
                c.effect(lambda: log.append("provider"))

        class _Consumer:
            needs = ("middle",)
            provides: tuple[str, ...] = ()

            def apply(self, c: Context) -> None:
                c.effect(lambda: log.append(f"consumer:{c.resolve('middle')}"))

        activate([_Provider()], ctx)
        activate([_Consumer()], ctx)
        ctx.dispose()
        assert log == ["consumer:2", "provider"]

    def test_dispose_runs_remaining_cleanup_after_failure(self) -> None:
        ctx = Context()
        ctx.provide("service", 1)
        log: list[str] = []
        ctx.effect(lambda: log.append("first"))

        def _fail() -> None:
            raise RuntimeError("cleanup failed")

        ctx.effect(_fail)
        ctx.effect(lambda: log.append("last"))
        with pytest.raises(RuntimeError, match="cleanup failed"):
            ctx.dispose()
        assert log == ["last", "first"]
        assert not ctx.has("service")
        ctx.dispose()
        assert log == ["last", "first"]

    def test_cancelled_apply_rolls_back(self) -> None:
        ctx = Context()

        class _Cancelled:
            needs: tuple[str, ...] = ()
            provides: tuple[str, ...] = ("half",)

            def apply(self, c: Context) -> None:
                c.provide("half", 1)
                raise KeyboardInterrupt

        scope = CoeffectScope(ctx)
        with pytest.raises(KeyboardInterrupt):
            scope.add(_Cancelled())
        assert not ctx.has("half")

    def test_scope_on_disposed_context_leaves_no_callback(self) -> None:
        ctx = Context()
        ctx.dispose()
        with pytest.raises(ComponentError, match="disposed"):
            CoeffectScope(ctx)
        assert ctx._scopes == []

    def test_nested_consumer_of_late_parent_provision_drains_first(self) -> None:
        host = Context()
        seen: list[int] = []

        class _Child:
            needs = ("service",)
            provides: tuple[str, ...] = ()

            def apply(self, ctx: Context) -> None:
                ctx.effect(lambda: seen.append(ctx.resolve("service")))

        class _Parent:
            needs: tuple[str, ...] = ()
            provides = ("service",)

            def apply(self, ctx: Context) -> None:
                activate([_Child()], ctx)
                ctx.provide("service", 1)

        activate([_Parent()], host)
        host.dispose()
        assert seen == [1]
        assert not host.has("service")

    def test_failed_reactive_activation_does_not_strand_healthy_siblings(self) -> None:
        host = Context()
        calls: list[str] = []

        class _Broken:
            needs = ("base",)
            provides: tuple[str, ...] = ()

            def apply(self, ctx: Context) -> None:
                calls.append("broken")
                raise RuntimeError("activation failed")

        healthy = _RevertibleComponent(needs=("base",))
        activate([_Broken(), healthy], host)
        with pytest.raises(RuntimeError, match="activation failed"):
            host.provide("base", 1)
        assert healthy.log == ["on"]
        host.provide("unrelated", 2)
        assert calls == ["broken"]
        host.dispose()
        assert healthy.log == ["on", "off"]

    def test_activation_order_reaches_same_service_table(self) -> None:
        from itertools import permutations

        for order in permutations(range(3)):
            host = Context()
            host.provide("base", 1)
            components = (
                _Component(needs=("base",), services=(("first", 2),)),
                _Component(needs=("first",), services=(("second", 3),)),
                _Component(needs=("second",)),
            )
            activate([components[index] for index in order], host)
            assert host._services == {"base": 1, "first": 2, "second": 3}
            host.dispose()
            assert host._services == {}

    def test_add_rejects_a_provision_already_bound(self) -> None:
        host = Context()
        host.provide("service", 1)
        with pytest.raises(ComponentError, match="already provided"):
            CoeffectScope(host).add(_Component(services=(("service", 2),)))
        assert host.resolve("service") == 1
        host.dispose()

    @pytest.mark.parametrize("declared", [("first", "missing"), ()])
    def test_provision_other_than_declared_rolls_back(self, declared: tuple[str, ...]) -> None:
        """Activation must provide exactly ``provides``: a missing or an
        undeclared key both roll the activation back."""
        host = Context()
        log: list[str] = []

        class _Mismatched:
            needs: tuple[str, ...] = ()
            provides = declared

            def apply(self, ctx: Context) -> None:
                ctx.provide("first", 1)
                ctx.effect(lambda: log.append("off"))

        with pytest.raises(ComponentError, match="did not provide"):
            activate([_Mismatched()], host)
        assert log == ["off"]
        assert not host.has("first")
        assert host._effects == []

    def test_nested_scope_closes_with_its_parent_activation(self) -> None:
        host = Context()
        host.provide("parent", 1)
        host.provide("child", 2)
        log: list[str] = []

        class _Child:
            needs = ("child",)
            provides: tuple[str, ...] = ()

            def apply(self, ctx: Context) -> None:
                ctx.effect(lambda: log.append(f"child:{ctx.resolve('child')}"))

        class _Parent:
            needs = ("parent",)
            provides: tuple[str, ...] = ()

            def apply(self, ctx: Context) -> None:
                ctx.effect(lambda: log.append(f"parent:{ctx.resolve('parent')}"))
                activate([_Child()], ctx)

        scope = activate([_Parent()], host)
        scope.close()
        assert log == ["child:2", "parent:1"]
        host.dispose()
        assert log == ["child:2", "parent:1"]


class TestEntryPointComponents:
    def test_third_party_mounts_and_disposer_removes_it(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Activating an entry-point component mounts its command.
        Disposing the context removes the command.
        """
        from types import SimpleNamespace

        import rebrew.app.plugin as plugin_mod

        fake_ep = SimpleNamespace(name="third", value="rebrew.diagnose", group="rebrew.commands")

        class _FakeEntryPoints:
            def select(self, *, group: str) -> list[Any]:
                return [fake_ep] if group == "rebrew.commands" else []

        monkeypatch.setattr("rebrew.registry.entry_points", lambda: _FakeEntryPoints())
        components, warnings = plugin_mod.entry_point_components(set())
        assert warnings == []
        assert [(c.name, c.origin) for c in components] == [("third", "entry-point")]
        app = typer.Typer()
        ctx = Context()
        ctx.provide(CLI_SERVICE, app)
        ctx.provide(CONSOLE_SERVICE, Console(stderr=True))
        activate(components, ctx)
        assert [c.name for c in app.registered_commands] == ["third"]
        ctx.dispose()
        assert app.registered_commands == []

    def test_duplicate_name_warns_and_keeps_builtin(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace

        import rebrew.app.plugin as plugin_mod

        fake_ep = SimpleNamespace(name="status", value="rebrew.status", group="rebrew.commands")

        class _FakeEntryPoints:
            def select(self, *, group: str) -> list[Any]:
                return [fake_ep] if group == "rebrew.commands" else []

        monkeypatch.setattr("rebrew.registry.entry_points", lambda: _FakeEntryPoints())
        components, warnings = plugin_mod.entry_point_components({"status"})
        assert components == []
        assert len(warnings) == 1 and "status" in warnings[0]


class TestAsyncCallableRefusal:
    def test_effect_rejects_native_coroutine_function_at_registration(self) -> None:
        async def async_disposer() -> None:
            pass

        ctx = Context()
        with pytest.raises(ComponentError, match="must be synchronous"):
            ctx.effect(async_disposer)

    def test_effect_rejects_callable_class_with_async_call_at_registration(self) -> None:
        class AsyncDisposer:
            async def __call__(self) -> None:
                pass

        ctx = Context()
        with pytest.raises(ComponentError, match="must be synchronous"):
            ctx.effect(AsyncDisposer())

    def test_effect_rejects_partial_coroutine_function_at_registration(self) -> None:
        from functools import partial

        async def async_disposer(_x: int) -> None:
            pass

        ctx = Context()
        with pytest.raises(ComponentError, match="must be synchronous"):
            ctx.effect(partial(async_disposer, 42))

    def test_effect_rejects_sync_callable_returning_awaitable_at_runtime(self) -> None:
        async def background_work() -> None:
            pass

        def sync_returning_awaitable() -> Any:
            return background_work()

        ctx = Context()
        ctx.effect(sync_returning_awaitable)
        with pytest.raises(ComponentError, match="returned an awaitable or async generator"):
            ctx.dispose()

    def test_effect_rejects_sync_callable_returning_async_generator_at_runtime(self) -> None:
        async def background_agen() -> Any:
            yield 1

        def sync_returning_agen() -> Any:
            return background_agen()

        ctx = Context()
        ctx.effect(sync_returning_agen)
        with pytest.raises(ComponentError, match="returned an awaitable or async generator"):
            ctx.dispose()

    def test_cleanup_preserves_subsequent_inverses_when_awaitable_refused(self) -> None:
        async def background_work() -> None:
            pass

        cleaned: list[str] = []
        ctx = Context()
        ctx.effect(lambda: cleaned.append("first"))
        ctx.effect(lambda: background_work())
        ctx.effect(lambda: cleaned.append("third"))

        with pytest.raises(ComponentError, match="returned an awaitable or async generator"):
            ctx.dispose()

        assert cleaned == ["third", "first"]

    def test_cleanup_raises_exception_group_when_multiple_inverses_fail(self) -> None:
        async def background_work() -> None:
            pass

        def boom() -> None:
            raise RuntimeError("sync boom")

        ctx = Context()
        ctx.effect(boom)
        ctx.effect(lambda: background_work())

        with pytest.raises(BaseExceptionGroup) as exc_info:
            ctx.dispose()

        assert len(exc_info.value.exceptions) == 2
        assert any(isinstance(e, RuntimeError) for e in exc_info.value.exceptions)
        assert any(isinstance(e, ComponentError) for e in exc_info.value.exceptions)

    def test_coeffect_scope_add_rejects_async_apply_at_registration(self) -> None:
        class AsyncComponent:
            needs = ()
            provides = ()

            async def apply(self, _ctx: Context) -> None:
                pass

        scope = CoeffectScope(Context())
        with pytest.raises(ComponentError, match="must be synchronous"):
            scope.add(AsyncComponent())

    def test_coeffect_scope_activate_rejects_sync_apply_returning_awaitable(self) -> None:
        async def background_work() -> None:
            pass

        rolled_back: list[str] = []

        class SyncReturningAwaitableComponent:
            needs = ()
            provides = ("service",)

            def apply(self, ctx: Context) -> Any:
                ctx.provide("service", "val")
                ctx.effect(lambda: rolled_back.append("effect"))
                return background_work()

        ctx = Context()
        comp = SyncReturningAwaitableComponent()
        scope = CoeffectScope(ctx)
        with pytest.raises(ComponentError, match="returned an awaitable or async generator"):
            scope.add(comp)
        assert not ctx.has("service")
        assert rolled_back == ["effect"]

    def test_synchronous_generator_and_iterator_disposers_remain_accepted(self) -> None:
        order: list[str] = []

        def sync_gen_disposer() -> Any:
            order.append("gen")
            return (x for x in [1, 2])

        def sync_iter_disposer() -> Any:
            order.append("iter")
            return iter([1, 2, 3])

        def sync_gen_function() -> Any:
            yield "unused"

        ctx = Context()
        ctx.effect(sync_gen_disposer)
        ctx.effect(sync_iter_disposer)
        ctx.effect(sync_gen_function)
        ctx.dispose()
        assert order == ["iter", "gen"]

    @pytest.fixture
    def secret_sentinel(self) -> str:
        return "SENTINEL_SECRET_TOKEN_VALUE_42"

    def test_refusal_diagnostic_omits_bound_secret_at_registration(
        self, secret_sentinel: str
    ) -> None:
        async def async_secret_disposer(_token: str) -> None:
            pass

        bound = partial(async_secret_disposer, secret_sentinel)
        ctx = Context()
        with pytest.raises(ComponentError) as exc_info:
            ctx.effect(bound)

        msg = str(exc_info.value)
        assert "must be synchronous" in msg
        assert "async_secret_disposer" in msg
        assert "partial" in msg
        assert secret_sentinel not in msg

    def test_refusal_diagnostic_omits_bound_secret_at_runtime(self, secret_sentinel: str) -> None:
        async def background_task(_token: str) -> None:
            pass

        def sync_returning_awaitable_with_secret(_token: str) -> Any:
            return background_task(_token)

        bound = partial(sync_returning_awaitable_with_secret, secret_sentinel)
        ctx = Context()
        ctx.effect(bound)
        with pytest.raises(ComponentError) as exc_info:
            ctx.dispose()

        msg = str(exc_info.value)
        assert "returned an awaitable or async generator" in msg
        assert "sync_returning_awaitable_with_secret" in msg
        assert "partial" in msg
        assert secret_sentinel not in msg

    def test_refusal_diagnostic_omits_component_repr_secrets(self, secret_sentinel: str) -> None:
        class SecretComponent:
            needs = ()
            provides = ()

            def __init__(self, token: str) -> None:
                self.token = token

            def __repr__(self) -> str:
                return f"SecretComponent(token={self.token!r})"

            async def apply(self, _ctx: Context) -> None:
                pass

        scope = CoeffectScope(Context())
        with pytest.raises(ComponentError) as exc_info:
            scope.add(SecretComponent(secret_sentinel))

        msg = str(exc_info.value)
        assert "must be synchronous" in msg
        assert "SecretComponent" in msg
        assert secret_sentinel not in msg

    def test_registration_avoids_descriptor_invocation_on_call(self) -> None:
        invoked: list[str] = []

        class TrackingDescriptor:
            def __init__(self, fn: Any) -> None:
                self.fn = fn

            def __get__(self, _instance: Any, _owner: Any) -> Any:
                invoked.append("descriptor_get")
                return self.fn

        class DescribedSyncCallable:
            @staticmethod
            def _clean() -> None:
                pass

            __call__ = TrackingDescriptor(_clean)

        c = DescribedSyncCallable()
        ctx = Context()
        ctx.effect(c)
        assert invoked == []
        ctx.dispose()
        assert invoked == ["descriptor_get"]

    @pytest.mark.parametrize("metadata", ["__code__", "__name__"])
    @pytest.mark.parametrize("bound", [False, True])
    def test_native_detection_does_not_read_callable_metadata(
        self, metadata: str, bound: bool
    ) -> None:
        calls: list[str] = []

        class MetadataDescriptor:
            def __get__(self, _instance: Any, _owner: Any) -> Any:
                raise RuntimeError("metadata descriptor invoked")

        class BaseCallable:
            def __call__(self, *args: Any) -> None:
                calls.append("called")

            def __repr__(self) -> str:
                raise AssertionError("callable representation must not be inspected")

        callback: Any = type(
            "MetadataCallback", (BaseCallable,), {metadata: MetadataDescriptor()}
        )()
        if bound:
            callback = MethodType(callback, object())

        ctx = Context()
        ctx.effect(callback)
        ctx.dispose()
        assert calls == ["called"]

    def test_native_detection_does_not_unwrap_partial_subclass_or_ignore_its_override(
        self,
    ) -> None:
        calls: list[str] = []

        async def dummy_async() -> None:
            pass

        class GuardedPartial(partial[Any]):
            @property
            def func(self) -> Any:
                raise RuntimeError("partial subclass descriptor invoked")

            def __call__(self, *args: Any, **kwargs: Any) -> None:
                calls.append("override")

        callback = GuardedPartial(dummy_async)
        ctx = Context()
        ctx.effect(callback)
        ctx.dispose()
        assert calls == ["override"]

    def test_effect_rejects_staticmethod_and_classmethod_async_at_registration(self) -> None:
        async def async_worker() -> None:
            pass

        class MethodContainer:
            @staticmethod
            async def static_worker() -> None:
                pass

            @classmethod
            async def class_worker(cls) -> None:
                pass

        assert _is_coroutine_callable(staticmethod(async_worker)) is True
        assert _is_coroutine_callable(classmethod(async_worker)) is True

        ctx = Context()
        with pytest.raises(ComponentError, match="must be synchronous"):
            ctx.effect(MethodContainer.static_worker)

        with pytest.raises(ComponentError, match="must be synchronous"):
            ctx.effect(MethodContainer.class_worker)

        with pytest.raises(ComponentError, match="must be synchronous"):
            ctx.effect(staticmethod(async_worker))

    def test_effect_rejects_bound_async_method_at_registration(self) -> None:
        class AsyncWorker:
            async def cleanup(self) -> None:
                pass

        instance = AsyncWorker()
        ctx = Context()
        with pytest.raises(ComponentError, match="must be synchronous"):
            ctx.effect(instance.cleanup)

    def test_component_apply_does_not_invoke_apply_descriptor_on_registration(self) -> None:
        class ThrowingApplyDescriptor:
            def __get__(self, _instance: Any, _owner: Any) -> Any:
                raise RuntimeError("apply descriptor invoked during registration inspection")

        class DescribedComponent:
            needs = ("unmet_service",)
            provides = ()
            apply = ThrowingApplyDescriptor()

        # Registration must finish without touching ``apply``. A silent no-op
        # ``add`` would also "not raise"; providing the unmet need forces the
        # waiting entry to activate and proves the component was recorded.
        ctx = Context()
        CoeffectScope(ctx).add(DescribedComponent())
        with pytest.raises(RuntimeError, match="apply descriptor invoked"):
            ctx.provide("unmet_service", object())

    def test_component_apply_instance_async_override_refused_at_registration(self) -> None:
        async def async_apply(ctx: Any) -> None:
            pass

        class SyncClassWithAsyncInstance:
            needs = ("unmet_service",)
            provides = ()

            def apply(self, ctx: Any) -> None:
                pass

        scope = CoeffectScope(Context())
        comp = SyncClassWithAsyncInstance()
        comp.apply = async_apply  # type: ignore[method-assign]
        with pytest.raises(ComponentError, match="must be synchronous"):
            scope.add(comp)

    def test_component_apply_instance_sync_override_accepted_at_registration(self) -> None:
        class AsyncClassWithSyncInstance:
            needs = ("unmet_service",)
            provides = ()

            async def apply(self, ctx: Any) -> None:
                pass

        ctx = Context()
        scope = CoeffectScope(ctx)
        comp = AsyncClassWithSyncInstance()
        applied: list[str] = []
        comp.apply = lambda _ctx: applied.append("on")  # type: ignore[method-assign]
        scope.add(comp)
        assert applied == []
        ctx.provide("unmet_service", object())
        assert applied == ["on"]


class TestCleanupFailureContainment:
    def test_close_attempts_every_inverse_once(self) -> None:
        ctx = Context()
        scope = CoeffectScope(ctx)
        counters = {"comp_a": 0, "comp_b": 0, "comp_c": 0}

        class CompA:
            needs = ()
            provides = ("service_a",)

            def apply(self, c: Any) -> None:
                c.provide("service_a", 1)

                def undo() -> None:
                    counters["comp_a"] += 1

                c.effect(undo)

        class CompB:
            needs = ()
            provides = ("service_b",)

            def apply(self, c: Any) -> None:
                c.provide("service_b", 2)

                def undo() -> None:
                    counters["comp_b"] += 1
                    raise RuntimeError("comp_b cleanup failed")

                c.effect(undo)

        class CompC:
            needs = ()
            provides = ("service_c",)

            def apply(self, c: Any) -> None:
                c.provide("service_c", 3)

                def undo() -> None:
                    counters["comp_c"] += 1

                c.effect(undo)

        scope.add(CompA())
        scope.add(CompB())
        scope.add(CompC())

        # CompB's failure is raised after CompA's inverse still ran.
        with pytest.raises(RuntimeError, match="comp_b cleanup failed"):
            scope.close()

        assert counters == {"comp_a": 1, "comp_b": 1, "comp_c": 1}
        assert not any(ctx.has(key) for key in ("service_a", "service_b", "service_c"))

        # A second close and the context's disposal rerun nothing.
        scope.close()
        ctx.dispose()
        assert counters == {"comp_a": 1, "comp_b": 1, "comp_c": 1}

    def test_apply_failure_with_successful_rollback_leaves_scope_usable(self) -> None:
        ctx = Context()
        scope = CoeffectScope(ctx)
        rollback_called = False

        class FailingApplyComp:
            needs = ()
            provides = ("temp_service",)

            def apply(self, c: Any) -> None:
                c.provide("temp_service", "temp")

                def undo() -> None:
                    nonlocal rollback_called
                    rollback_called = True

                c.effect(undo)
                raise ValueError("mid-apply validation error")

        # Adding failing component raises apply error during classification
        with pytest.raises(ValueError, match="mid-apply validation error"):
            scope.add(FailingApplyComp())

        assert rollback_called
        assert not ctx.has("temp_service")

        # Scope remains fully usable for subsequent components
        class HealthyComp:
            needs = ()
            provides = ("healthy_service",)

            def apply(self, c: Any) -> None:
                c.provide("healthy_service", "healthy_value")

        scope.add(HealthyComp())
        assert ctx.resolve("healthy_service") == "healthy_value"

        scope.close()
        assert not ctx.has("healthy_service")

    def test_keyboard_interrupt_in_cleanup_propagates(self) -> None:
        ctx = Context()
        scope = CoeffectScope(ctx)

        class InterruptComp:
            needs = ()
            provides = ("worker",)

            def apply(self, c: Any) -> None:
                c.provide("worker", "active")

                def interrupt_disposer() -> None:
                    raise KeyboardInterrupt

                c.effect(interrupt_disposer)

        scope.add(InterruptComp())

        # KeyboardInterrupt is neither swallowed nor turned into ComponentError,
        # and the provision's inverse still runs.
        with pytest.raises(KeyboardInterrupt):
            scope.close()

        assert not ctx.has("worker")

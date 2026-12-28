"""app/plugin.py — component/context runtime for spatiotemporal composability.

Implements the composition discipline of Cordis (Shi, Zhang & Cui, "A
Programming Paradigm for Spatiotemporal Composability", arXiv:2608.25512) at
rebrew's composition points.  A unit of functionality is a *component*:

* it publishes services under stable keys in a :class:`Context` and reaches
  sibling services by key rather than importing an implementation;
* it declares the services it needs (its *coeffects*) in ``needs``:
  :class:`CoeffectScope` classifies every new provision against each waiting
  component's ``needs`` (Definition 22) and activates the component once all
  of them are provided, so activation order falls out of the declaration
  instead of a hand-maintained sequence; and
* every change it makes is an *effect* with an inverse the context holds, run
  in reverse when its scope closes or the context is disposed (Theorem 16), so
  teardown reverts exactly what each component added.

``provides`` declares the keys a component publishes; its activation must
provide exactly those. Python plugins are trusted: external mutations still
require correct, independent inverses, as CLI registrations have. The runtime
checks the context API rather than sandboxing arbitrary Python or proving the
paper's commutativity premises for user-supplied callbacks.

A service provision is itself such an effect: its inverse is the restriction of
the key (Definition 20). No call withdraws a single binding, and an active
component is never deactivated: a binding leaves the table only when the scope
or context that recorded it reverts (ADR 037).

The CLI is composed this way.  Built-in tools and third-party plugins are the
same kind of :class:`CliComponent`; the umbrella app in :mod:`rebrew.app.main` is
the ``"cli"`` service they mount onto.  The loader tier of the paper
(configuration reconciliation and hot module replacement) is deliberately not
built: a CLI process composes once and has no module to swap.
"""

from __future__ import annotations

import threading
from typing import Any, Protocol, dataclass_transform, override, runtime_checkable
lazy import inspect
lazy import os
lazy import sys
lazy from collections.abc import Callable, Iterable, Iterator
lazy from functools import partial
lazy from types import FunctionType, MethodType

lazy import typer
lazy from rich.console import Console
lazy from rich.markup import escape

lazy from rebrew.cli import EXIT_ERROR, error_exit, json_mode_active
lazy from rebrew.errors import ComponentError
lazy from rebrew.registry import Registration, RegistryError, import_registration
lazy from rebrew.utils import remove_identity

Disposer = Callable[[], None]


def _is_coroutine_callable(obj: Any) -> bool:
    """True if *obj* is a native coroutine or async generator function."""
    while type(obj) is partial:
        obj = obj.func
    for candidate in (obj, inspect.getattr_static(type(obj), "__call__", None)):
        if type(candidate) is staticmethod or type(candidate) is classmethod:
            function = candidate.__func__
        else:
            function = candidate
        while type(function) is partial:
            function = function.func
        if type(function) is MethodType:
            function = function.__func__
        if type(function) is FunctionType and function.__code__.co_flags & (
            inspect.CO_COROUTINE | inspect.CO_ASYNC_GENERATOR
        ):
            return True
    return False


def _callable_name(obj: Any) -> str:
    """Return the safe diagnostic name of *obj* without invoking descriptors."""
    while type(obj) is partial:
        obj = obj.func
    if type(obj) is staticmethod or type(obj) is classmethod:
        obj = obj.__func__
    while type(obj) is partial:
        obj = obj.func
    if type(obj) is MethodType:
        obj = obj.__func__
    if type(obj) is FunctionType:
        return obj.__qualname__ or obj.__name__
    return type(obj).__name__


# Strong refs to fire-and-forget aclose() tasks: asyncio holds only a
# weak ref to a task, so an unreferenced task may be collected before
# aclose() runs and the asyncgen's finally never executes (docs: "Save a
# strong reference to tasks"). The set is bounded by refusal count and
# each entry drops itself via done-callback on completion. The lock
# guards it because ``_schedule_asyncgen_close`` can run on any thread
# with a running loop while done-callbacks fire on their own loop's
# thread: a plain set's add/discard race under free-threading.
_PENDING_ACLOSE_TASKS: set[Any] = set()
_PENDING_ACLOSE_TASKS_LOCK = threading.Lock()


def _discard_pending_aclose_task(task: Any) -> None:
    with _PENDING_ACLOSE_TASKS_LOCK:
        _PENDING_ACLOSE_TASKS.discard(task)


def _schedule_asyncgen_close(result: Any) -> None:
    """Schedule ``result.aclose()`` keeping a strong ref until it completes."""
    import asyncio

    try:
        # get_running_loop avoids the deprecated get_event_loop on a
        # thread with no loop; without one there is nothing that could
        # ever run aclose(), so the asyncgen is left to its finalizer.
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return  # No loop could ever run aclose(); finalizer owns it.
    task = loop.create_task(result.aclose())
    with _PENDING_ACLOSE_TASKS_LOCK:
        _PENDING_ACLOSE_TASKS.add(task)
    task.add_done_callback(_discard_pending_aclose_task)


def _check_sync_result(result: Any, target: Any, operation: str) -> None:
    """Ensure a synchronous lifecycle call did not return an awaitable or async generator."""
    if inspect.isawaitable(result) or inspect.isasyncgen(result):
        if inspect.iscoroutine(result):
            result.close()
        if inspect.isasyncgen(result):
            # Refused here synchronously, so schedule its close instead of
            # abandoning it to GC: aclose() runs the generator's finally.
            _schedule_asyncgen_close(result)
        name = _callable_name(target)
        target_type = type(target).__name__
        raise ComponentError(
            f"{operation} '{name}' (type {target_type}) returned an awaitable or async generator; "
            "synchronous lifecycle requires synchronous completion"
        )


def _invoke_sync(
    action: Callable[..., object],
    *args: Any,
    operation: str,
    target: Any = None,
) -> None:
    """Invoke a lifecycle action through an invocation boundary and verify its return value."""
    result = action(*args)
    _check_sync_result(result, action if target is None else target, operation)


def _run_cleanup(disposers: Iterable[Disposer]) -> None:
    """Attempt every inverse, preserving failures after the remaining cleanup."""
    errors: list[BaseException] = []
    for dispose in disposers:
        try:
            _invoke_sync(dispose, operation="cleanup disposer")
        except BaseException as exc:
            # Cancellation must not strand the rest of an inverse accumulator.
            errors.append(exc)
    _raise_errors(errors)


def _raise_errors(errors: list[BaseException]) -> None:
    """Preserve one failure or report all failures from independent operations."""
    if len(errors) == 1:
        raise errors[0]
    if errors:
        raise BaseExceptionGroup("component cleanup failed", errors)


def _rollback(dispose: Disposer, failure: BaseException) -> None:
    """Keep the original failure when rollback also raises."""
    try:
        _invoke_sync(dispose, operation="rollback disposer")
    except BaseException as cleanup:
        raise BaseExceptionGroup(
            "component activation and rollback failed", [failure, cleanup]
        ) from None


COMMANDS_GROUP = "rebrew.commands"
MULTI_COMMANDS_GROUP = "rebrew.multicommands"

#: Service keys.  Components resolve these instead of importing the objects.
CLI_SERVICE = "cli"
CONSOLE_SERVICE = "console"


class Panel:
    """Rich help panels that group commands in ``--help``."""

    PROJECT_SETUP = "Project setup"
    DEVELOPMENT = "Development"
    ANALYSIS = "Analysis"
    MATCHING = "Matching"
    EXPORT_SYNC = "Export and sync"
    PLUGINS = "Plugins"

    ALL: tuple[str, ...] = (
        PROJECT_SETUP,
        DEVELOPMENT,
        ANALYSIS,
        MATCHING,
        EXPORT_SYNC,
        PLUGINS,
    )


class _Effect:
    """One tracked context transformation: its inverse, and the key it binds.

    ``key`` is set for a service provision, whose inverse is the restriction of
    that key (Definition 20: ``set(k, v)`` has inverse ``σ ↦ σ ∖ k``).
    ``armed`` is the once-guard: ``revert`` fires the inverse at most once, so
    overlapping teardown paths (context dispose and scope close) cannot run it
    twice.  The gate serializes the check-and-clear: without it, concurrent
    dispose/close (or free-threaded overlapping teardown) can both observe
    ``armed`` and run the inverse twice.
    """

    __slots__ = ("_gate", "armed", "dispose", "key")

    def __init__(self, dispose: Disposer, key: str | None = None, armed: bool = True) -> None:
        self.dispose = dispose
        self.key = key
        self.armed = armed
        self._gate = threading.Lock()

    def revert(self) -> None:
        with self._gate:
            if not self.armed:
                return
            self.armed = False
        # Inverse runs outside the gate so a disposer that closes another
        # scope (and re-enters revert on a different effect) cannot deadlock
        # on this lock; each effect has its own gate.
        _invoke_sync(self.dispose, operation="effect disposer")


class Context:
    """The unified effect and coeffect context (the context paradigm).

    One type carries both halves of the paradigm:

    * the *coeffect* half is the service table components resolve by key;
    * the *effect* half is the accumulator of inverses, drained in reverse
      registration order on :meth:`dispose`. Activations record on the same
      accumulator, so a consumer, activated after its provider, reverts first.

    ``_owners`` is an activation stack: each entry collects the effects one
    activation installs so its scope can revert them as a group. Table changes
    reach the attached scopes only while no activation runs, so another scope
    never sees a provider that has not finished activating.

    ``_lifecycle`` serializes provide/effect/dispose with scope close and
    classify: concurrent dispose/close (or free-threaded overlapping
    teardown) must not both drain ``_effects`` / swap ``_active``, and a
    provide must not land after dispose has claimed the context. RLock:
    dispose runs close as an effect, and classify runs apply which may
    provide or close, so the same thread re-enters.
    """

    def __init__(self) -> None:
        self._services: dict[str, Any] = {}
        self._effects: list[_Effect] = []
        self._owners: list[list[_Effect]] = []
        self._scopes: list[CoeffectScope] = []
        self._disposed = False
        self._lifecycle = threading.RLock()

    # -- coeffect half: the dependency table --------------------------------

    def provide(self, key: str, value: Any) -> None:
        """Bind *value* at *key*; the binding is an effect.

        The inverse is the restriction of the key, recorded on the
        accumulator, so disposal withdraws the binding.
        """
        with self._lifecycle:
            if self._disposed:
                raise ComponentError("context is disposed; cannot provide services")
            if key in self._services:
                raise ComponentError(f"service {key!r} is already provided")
            self._services[key] = value
            self._record(_Effect(dispose=self._restrict(key), key=key))
            self._changed()

    def _restrict(self, key: str) -> Disposer:
        """The inverse of binding *key*: drop it from the table."""

        def dispose() -> None:
            with self._lifecycle:
                self._services.pop(key, None)

        return dispose

    def resolve(self, key: str) -> Any:
        """Return the service under *key*."""
        with self._lifecycle:
            if key in self._services:
                return self._services[key]
        raise ComponentError(f"service {key!r} is not provided")

    def has(self, key: str) -> bool:
        """Whether *key* is bound."""
        with self._lifecycle:
            return key in self._services

    # -- effect half: the inverse accumulator --------------------------------

    def effect(self, dispose: Disposer) -> None:
        """Record a disposer; it runs, in reverse order, at ``dispose()``.

        *dispose* must be a synchronous callable; native coroutine functions and
        async generators are rejected at registration, and awaitables or async
        generators returned at runtime raise :class:`ComponentError`.
        """
        if not callable(dispose):
            raise ComponentError(f"effect disposer must be callable, got {type(dispose).__name__}")
        if _is_coroutine_callable(dispose):
            name = _callable_name(dispose)
            target_type = type(dispose).__name__
            raise ComponentError(
                f"effect disposer '{name}' (type {target_type}) must be synchronous; "
                "got coroutine function"
            )
        with self._lifecycle:
            self._record(_Effect(dispose=dispose))

    def _record(self, effect: _Effect) -> None:
        # Caller holds ``_lifecycle`` (provide/effect/scope attach).
        if self._disposed:
            raise ComponentError("context is disposed; cannot install effects")
        self._effects.append(effect)
        if self._owners:
            self._owners[-1].append(effect)

    @property
    def disposed(self) -> bool:
        """Whether :meth:`dispose` has run on this context."""
        with self._lifecycle:
            return self._disposed

    def dispose(self) -> None:
        """Drain every remaining inverse in reverse registration order."""
        with self._lifecycle:
            if self._disposed:
                return
            self._disposed = True

            def inverses() -> Iterator[Disposer]:
                while self._effects:
                    yield self._effects.pop().revert

            _run_cleanup(inverses())

    def _changed(self) -> None:
        """Offer a service table change to every attached scope.

        Deferred while an activation runs: its scope offers the change once
        the activation has committed.
        """
        # Caller holds ``_lifecycle`` (provide) or is same-thread reentrant
        # from classify; snapshot scopes under the lock so a concurrent close
        # cannot drop a scope mid-iteration.
        if self._owners:
            return
        scopes = list(self._scopes)
        _run_cleanup([scope._classify for scope in scopes])


@runtime_checkable
class Component(Protocol):
    """Anything the loader can activate.

    ``needs`` is the coeffect specification: the service keys that must be
    provided before ``apply`` runs (Definition 21). ``provides`` declares the
    keys ``apply`` publishes (Definition 48); activation must provide exactly
    those (Definition 76). ``apply`` receives the scope's context, and the
    scope records the effects it installs so closing the scope reverts them.
    """

    @property
    def needs(self) -> tuple[str, ...]:
        """Service keys that must be provided before ``apply`` runs."""
        ...

    @property
    def provides(self) -> tuple[str, ...]:
        """Service keys this component publishes."""
        ...

    def apply(self, ctx: Context) -> None:
        """Install this component's effects on *ctx*."""


class _Entry:
    """A registered component whose specification is not yet satisfied."""

    __slots__ = ("component", "needs", "provides")

    def __init__(
        self,
        component: Component,
        needs: tuple[str, ...],
        provides: tuple[str, ...],
    ) -> None:
        self.component = component
        self.needs = needs
        self.provides = provides

    def satisfied(self, services: dict[str, Any]) -> bool:
        """True when every declared dependency is bound in *services*."""
        return all(key in services for key in self.needs)


class CoeffectScope:
    """Coeffect resolution over one :class:`Context` (Definition 22).

    Each component's ``needs`` is a coeffect specification. Registration and
    every later provision are classified against the waiting
    specifications: a component activates once its dependencies are
    provided. An activation's effects run in reverse when the scope closes or
    the context is disposed (Theorem 16), newest activation first, and not
    before: the scope never deactivates a component (ADR 037).
    """

    def __init__(self, ctx: Context) -> None:
        self._ctx = ctx
        self._waiting: list[_Entry] = []
        #: The effects of each activation, in activation order.
        self._active: list[list[_Effect]] = []
        self._settling = False
        self._bulk = False
        self._closed = False
        # Attach under the lifecycle lock so dispose cannot drain mid-register.
        with ctx._lifecycle:
            if ctx._disposed:
                raise ComponentError("context is disposed; cannot attach a scope")
            # Disposing the context closes this scope.
            ctx._record(_Effect(dispose=self.close))
            self._lifetime = ctx._effects[-1]
            ctx._scopes.append(self)

    def add(self, component: Component) -> None:
        """Register *component*; it activates as soon as its needs are met.

        *component.apply* must be synchronous; native coroutine functions and
        async generators are rejected at registration, and awaitables or async
        generators returned at runtime raise :class:`ComponentError`.
        """
        for attr in ("needs", "provides"):
            keys = getattr(component, attr, None)
            if not isinstance(keys, tuple) or not all(isinstance(key, str) and key for key in keys):
                raise ComponentError(f"component {attr} must be a tuple of nonempty service keys")
            if len(set(keys)) != len(keys):
                raise ComponentError(f"component {attr} contains duplicate service keys")
        apply_target = inspect.getattr_static(component, "apply", None)
        if _is_coroutine_callable(apply_target):
            name = _callable_name(component)
            target_type = type(component).__name__
            raise ComponentError(
                f"component '{name}' (type {target_type}) apply must be synchronous; "
                "got coroutine function"
            )
        entry = _Entry(
            component=component, needs=tuple(component.needs), provides=tuple(component.provides)
        )
        with self._ctx._lifecycle:
            if self._closed:
                return
            for key in entry.provides:
                if key in self._ctx._services:
                    raise ComponentError(f"service {key!r} is already provided")
            self._waiting.append(entry)
            # Bulk registration classifies once: _classify's loop already resolves
            # activation cascades, so per-add passes are needlessly quadratic.
            if not self._bulk:
                self._classify()

    def close(self) -> None:
        """Revert every activation, newest first, and drop waiting registrations.

        Every inverse is attempted once and failures are raised after the rest
        ran; a second close does nothing.
        """
        with self._ctx._lifecycle:
            if self._closed:
                return
            self._closed = True
            remove_identity(self._ctx._scopes, self)
            remove_identity(self._ctx._effects, self._lifetime)
            self._waiting.clear()
            active, self._active = self._active, []
            _run_cleanup([partial(self._revert, owned) for owned in reversed(active)])

    def _classify(self) -> None:
        """Activate every waiting component whose specification is satisfied.

        Activating one component may provide a service another is waiting on,
        so the pass repeats until none activates. Reentrant calls (a change
        made while classifying) are absorbed into that loop. A failed
        activation is rolled back and dropped; the pass still activates its
        siblings and raises the failures at its end.

        Caller holds ``Context._lifecycle`` (from provide/_changed, add, or
        activate). Reentrant close/provide from apply re-enters the RLock.
        """
        if self._closed or self._settling:
            return
        self._settling = True
        errors: list[BaseException] = []
        try:
            changed = True
            while changed and not self._closed:
                changed = False
                for entry in list(self._waiting):
                    if self._closed:
                        break
                    if not entry.satisfied(self._ctx._services):
                        continue
                    remove_identity(self._waiting, entry)
                    changed = True
                    try:
                        owned = self._activate(entry)
                        if self._closed:
                            # apply closed its own scope; nothing else reverts these.
                            self._revert(owned)
                            break
                        self._active.append(owned)
                        self._ctx._changed()
                    except BaseException as exc:
                        errors.append(exc)
        finally:
            self._settling = False
        _raise_errors(errors)

    def _activate(self, entry: _Entry) -> list[_Effect]:
        """Run *entry*'s ``apply`` and return the effects it installed.

        A failure, including a provision other than the declared ones, reverts
        the installed effects before it propagates.
        """
        owned: list[_Effect] = []
        self._ctx._owners.append(owned)
        try:
            try:
                _invoke_sync(
                    entry.component.apply,
                    self._ctx,
                    operation="component apply",
                    target=entry.component,
                )
            finally:
                self._ctx._owners.pop()
            provided = sorted(key for effect in owned if (key := effect.key) is not None)
            if provided != sorted(entry.provides):
                raise ComponentError(
                    "component did not provide exactly its declared services: "
                    f"declared {', '.join(sorted(entry.provides))}, provided {', '.join(provided) or 'none'}"
                )
        except BaseException as exc:
            _rollback(partial(self._revert, owned), exc)
            raise
        return owned

    def _revert(self, effects: list[_Effect]) -> None:
        """Run one activation's inverses newest first and drop them from the context."""
        # Caller holds ``_lifecycle`` (close/classify) or is same-thread
        # rollback from a failed activate still under that lock.
        for effect in effects:
            remove_identity(self._ctx._effects, effect)
        _run_cleanup([effect.revert for effect in reversed(effects)])


def activate(components: Iterable[Component], ctx: Context) -> CoeffectScope:
    """Register *components* on a new scope and activate every satisfied one.

    Components whose declared services are missing wait; a later provision
    activates them. If a registration or an activation fails, the scope
    closes, reverting the components it activated, and the failure propagates.
    """
    scope = CoeffectScope(ctx)
    try:
        # ``_bulk`` is read under ``_lifecycle`` in ``add``; write it under
        # the same lock so a free-threaded peer that classifies this scope
        # (via ``provide`` → ``_changed`` while the scope is already on
        # ``ctx._scopes``) cannot tear the flag mid-registration.
        with ctx._lifecycle:
            scope._bulk = True
        try:
            for component in components:
                scope.add(component)
        finally:
            with ctx._lifecycle:
                scope._bulk = False
                scope._classify()
    except BaseException as exc:
        _rollback(scope.close, exc)
        raise
    return scope


def _track_registration(app: typer.Typer, *, is_group: bool, registered: Any, ctx: Context) -> None:
    """Record an effect that unregisters *registered* from *app*.

    Mounting a command or group is a reversible side effect: disposal removes
    exactly the entry this call added, so reverting a component leaves the
    registrations around it untouched.
    """

    def dispose() -> None:
        items = app.registered_groups if is_group else app.registered_commands
        remove_identity(items, registered)

    ctx.effect(dispose)


def make_stub_command(module: str, error: Exception, console: Console) -> Callable[[], None]:
    """A command callable that reports why its module could not be loaded."""

    def _stub() -> None:
        message = f"could not load '{module}': {error}"
        if json_mode_active():
            error_exit(message, json_mode=True)
        console.print(f"[red bold]error:[/red bold] {escape(message)}")
        raise typer.Exit(code=EXIT_ERROR)

    return _stub


def make_stub_app(module: str, error: Exception, console: Console) -> typer.Typer:
    """A Typer app that reports a component that could not be loaded."""
    stub = typer.Typer(help=f"[unavailable] {module}")
    stub.callback(invoke_without_command=True)(make_stub_command(module, error, console))
    return stub


def _app_help(app: typer.Typer, fallback: str) -> str:
    help_text = getattr(app.info, "help", None)
    return help_text or fallback


_CLI_COMPONENT_DEFAULTS: dict[str, Any] = {
    "is_group": False,
    "attr": "",
    "origin": "builtin",
    "needs": (CLI_SERVICE, CONSOLE_SERVICE),
    "provides": (),
    "epilog": None,
}
_CLI_COMPONENT_FIELDS: tuple[str, ...] = (
    "name",
    "module",
    "help",
    "panel",
    "is_group",
    "attr",
    "origin",
    "needs",
    "provides",
    "epilog",
)


@dataclass_transform(frozen_default=True)
def _frozen_cli_component[T](cls: type[T]) -> type[T]:
    """Attach a fast frozen ``__init__`` to ``CliComponent`` without importing ``dataclasses``."""
    defaults = _CLI_COMPONENT_DEFAULTS
    fields = _CLI_COMPONENT_FIELDS
    obj_setattr = object.__setattr__

    def _init(self: Any, *args: Any, **kwargs: Any) -> None:
        n_pos = len(args)
        if n_pos > 10:
            raise TypeError(f"CliComponent() takes at most 10 positional arguments ({n_pos} given)")
        for idx, val in enumerate(args):
            fname = fields[idx]
            if fname in kwargs:
                raise TypeError(f"CliComponent() got multiple values for argument {fname!r}")
            obj_setattr(self, fname, val)
        for idx in range(n_pos, 10):
            fname = fields[idx]
            if fname in kwargs:
                obj_setattr(self, fname, kwargs.pop(fname))
            elif fname in defaults:
                obj_setattr(self, fname, defaults[fname])
            else:
                raise TypeError(f"CliComponent() missing required argument: {fname!r}")
        if kwargs:
            bad = next(iter(kwargs))
            raise TypeError(f"CliComponent() got an unexpected keyword argument {bad!r}")

    def _setattr(self: Any, name: str, value: Any) -> None:
        del self, value
        raise AttributeError(f"cannot assign to field {name!r}")

    def _delattr(self: Any, name: str) -> None:
        del self
        raise AttributeError(f"cannot delete field {name!r}")

    target: Any = cls
    target.__init__ = _init
    target.__setattr__ = _setattr
    target.__delattr__ = _delattr
    return cls


@_frozen_cli_component
class CliComponent(Component):
    """One CLI tool, mounted as a Typer command or group.

    Built-ins and third-party entry points are both built as ``CliComponent``;
    ``module``/``attr`` name the target (``attr`` empty means "module form":
    the module's ``main`` callable, or its ``app`` for a group).
    """

    name: str
    module: str
    help: str
    panel: str
    is_group: bool = False
    attr: str = ""
    origin: str = "builtin"
    # Every apply() resolves CLI_SERVICE and CONSOLE_SERVICE; declaring them
    # keeps the component waiting until both are provided.
    needs: tuple[str, ...] = (CLI_SERVICE, CONSOLE_SERVICE)
    provides: tuple[str, ...] = ()
    epilog: str | None = None

    def _fields_tuple(self) -> tuple[Any, ...]:
        return (
            self.name,
            self.module,
            self.help,
            self.panel,
            self.is_group,
            self.attr,
            self.origin,
            self.needs,
            self.provides,
            self.epilog,
        )

    @override
    def __eq__(self, other: object) -> bool:
        if type(other) is not CliComponent:
            return NotImplemented
        return self._fields_tuple() == other._fields_tuple()

    @override
    def __hash__(self) -> int:
        return hash(self._fields_tuple())

    @override
    def __repr__(self) -> str:
        return (
            f"CliComponent(name={self.name!r}, module={self.module!r}, help={self.help!r}, "
            f"panel={self.panel!r}, is_group={self.is_group!r}, attr={self.attr!r}, "
            f"origin={self.origin!r}, needs={self.needs!r}, provides={self.provides!r}, "
            f"epilog={self.epilog!r})"
        )

    @property
    def group(self) -> str:
        """Registry group for this component: multi-command when ``is_group``."""
        return MULTI_COMMANDS_GROUP if self.is_group else COMMANDS_GROUP

    @override
    def apply(self, ctx: Context) -> None:
        """Import and mount the registered command or group on the root app."""
        app: typer.Typer = ctx.resolve(CLI_SERVICE)
        console: Console = ctx.resolve(CONSOLE_SERVICE)
        registration = Registration(
            name=self.name,
            module=self.module,
            attr=self.attr,
            group=self.group,
            origin=self.origin,
        )
        try:
            obj = import_registration(registration)
            if self.is_group:
                self._mount_group(app, console, obj, ctx)
            else:
                self._mount_command(app, console, obj, ctx)
        except RegistryError as exc:
            self._mount_unavailable(app, console, exc, ctx)

    def _bad_plugin(self, detail: str) -> RegistryError:
        return RegistryError(
            f"bad CLI plugin {self.name!r} from {self.origin} ({self.module}): {detail}",
            group=self.group,
            name=self.name,
            origin=self.origin,
        )

    def _plugin_attribute(self, obj: Any, name: str) -> Any:
        """Inspect an export before mounting, retaining the unavailable fallback."""
        try:
            return getattr(obj, name, None)
        except Exception as exc:
            raise self._bad_plugin(f"cannot read {name!r} ({type(exc).__name__}: {exc})") from exc

    def _mount_group(self, app: typer.Typer, console: Console, obj: Any, ctx: Context) -> None:
        group_app = obj if isinstance(obj, typer.Typer) else self._plugin_attribute(obj, "app")
        if not isinstance(group_app, typer.Typer):
            self._mount_unavailable(
                app,
                console,
                self._bad_plugin(f"expected a typer.Typer app, got {type(obj).__name__}"),
                ctx,
            )
            return
        app.add_typer(
            group_app,
            name=self.name,
            help=_app_help(group_app, self.help),
            rich_help_panel=self.panel,
        )
        registered_group = app.registered_groups[-1]
        _track_registration(app, is_group=True, registered=registered_group, ctx=ctx)

    def _mount_command(self, app: typer.Typer, console: Console, obj: Any, ctx: Context) -> None:
        if self.attr:
            command = obj
            doc = self._plugin_attribute(obj, "__doc__")
            help_text = (doc if isinstance(doc, str) and doc else self.help).strip()
            epilog = self.epilog
        else:
            command = self._plugin_attribute(obj, "main")
            module_app = self._plugin_attribute(obj, "app")
            if not callable(command) or not isinstance(module_app, typer.Typer):
                self._mount_unavailable(
                    app,
                    console,
                    self._bad_plugin("module exposes no callable 'main' and a typer app"),
                    ctx,
                )
                return
            help_text = _app_help(module_app, self.help)
            _epilog = getattr(module_app.info, "epilog", None)
            epilog = _epilog if isinstance(_epilog, str) else None
        if not callable(command):
            self._mount_unavailable(
                app,
                console,
                self._bad_plugin(f"expected a callable, got {type(command).__name__}"),
                ctx,
            )
            return
        app.command(
            name=self.name,
            help=help_text,
            epilog=epilog,
            rich_help_panel=self.panel,
        )(command)
        registered_command = app.registered_commands[-1]
        _track_registration(app, is_group=False, registered=registered_command, ctx=ctx)

    def _mount_unavailable(
        self, app: typer.Typer, console: Console, error: Exception, ctx: Context
    ) -> None:
        help_text = f"[unavailable] {self.help}"
        if self.is_group:
            app.add_typer(
                make_stub_app(self.module, error, console),
                name=self.name,
                help=help_text,
                rich_help_panel=self.panel,
            )
            registered_group = app.registered_groups[-1]
            _track_registration(app, is_group=True, registered=registered_group, ctx=ctx)
        else:
            app.command(name=self.name, help=help_text, rich_help_panel=self.panel)(
                make_stub_command(self.module, error, console)
            )
            registered_command = app.registered_commands[-1]
            _track_registration(app, is_group=False, registered=registered_command, ctx=ctx)


def _can_fast_scan_cli_entry_points() -> bool:
    """True when direct ``entry_points.txt`` scanning matches ``importlib.metadata``."""
    reg_mod = sys.modules.get("rebrew.registry")
    if reg_mod is not None:
        raw_ep = reg_mod.__dict__.get("entry_points")
        if raw_ep is not None and type(raw_ep).__name__ != "LazyImport":
            im_meta = sys.modules.get("importlib.metadata")
            if im_meta is None or raw_ep is not getattr(im_meta, "entry_points", None):
                return False
    for finder in sys.meta_path:
        if hasattr(finder, "find_distributions") and (
            getattr(finder, "__name__", None) != "PathFinder"
            or getattr(finder, "__module__", None) != "_frozen_importlib_external"
        ):
            return False
    return True


def _has_cli_entry_points_on_sys_path() -> bool:
    """Return True if any distribution on ``sys.path`` may declare CLI plugin entry points.

    Scans ``.dist-info``/``.egg-info`` directories for ``entry_points.txt`` files
    mentioning ``rebrew.commands`` or ``rebrew.multicommands`` without importing
    ``importlib.metadata`` or ``zipfile``. Falls back (returns True) when an
    archive file (``.zip``/``.egg``) appears on ``sys.path``.
    """
    seen_dirs: set[str] = set()
    ep_suffix = os.sep + "entry_points.txt"
    for entry in sys.path:
        path = entry or "."
        if path in seen_dirs:
            continue
        seen_dirs.add(path)
        try:
            with os.scandir(path) as entries:
                for item in entries:
                    name = item.name
                    if not (
                        name.endswith((".dist-info", ".egg-info"))
                        or (
                            name[-1:] in "Oo"
                            and (
                                name.lower().endswith((".dist-info", ".egg-info"))
                                or name.lower() == "egg-info"
                            )
                        )
                    ):
                        continue
                    try:
                        fd = os.open(item.path + ep_suffix, os.O_RDONLY)
                    except OSError:
                        continue
                    try:
                        tail = b""
                        while chunk := os.read(fd, 65536):
                            buf = tail + chunk if tail else chunk
                            if b"rebrew.commands" in buf or b"rebrew.multicommands" in buf:
                                return True
                            tail = chunk[-24:]
                    except OSError:
                        continue
                    finally:
                        os.close(fd)
        except NotADirectoryError:
            return True
        except OSError:
            continue
    return False


def entry_point_components(existing: set[str]) -> tuple[list[CliComponent], list[str]]:
    """Third-party CLI components from the plugin entry-point groups.

    Returns ``(components, warnings)``: duplicate names (a plugin must not
    shadow a built-in) come back as data — discovery runs before any context
    exists, so the caller prints them through CONSOLE_SERVICE. Malformed
    entry-point declarations are skipped with a registry warning; valid
    declarations that fail to load mount an ``[unavailable]`` stub on apply.
    """
    if _can_fast_scan_cli_entry_points() and not _has_cli_entry_points_on_sys_path():
        return [], []

    from rebrew.registry import entry_point_registrations

    components: list[CliComponent] = []
    warnings: list[str] = []
    for group, is_group in ((COMMANDS_GROUP, False), (MULTI_COMMANDS_GROUP, True)):
        for registration in entry_point_registrations(group):
            if registration.name in existing:
                warnings.append(
                    f"duplicate CLI command {registration.name!r} from "
                    f"{registration.origin} ignored (name already registered)"
                )
                continue
            components.append(
                CliComponent(
                    name=registration.name,
                    module=registration.module,
                    attr=registration.attr,
                    help=registration.name,
                    panel=Panel.PLUGINS,
                    is_group=is_group,
                    origin=registration.origin,
                )
            )
            existing.add(registration.name)
    return components, warnings


__all__ = [
    "CLI_SERVICE",
    "COMMANDS_GROUP",
    "CONSOLE_SERVICE",
    "MULTI_COMMANDS_GROUP",
    "CliComponent",
    "CoeffectScope",
    "Component",
    "ComponentError",
    "Context",
    "Disposer",
    "Panel",
    "activate",
    "entry_point_components",
    "make_stub_app",
    "make_stub_command",
]

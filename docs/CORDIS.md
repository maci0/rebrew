# Cordis composition in Rebrew

Concepts, contracts, and recipes for writing components, extending CLI
composition, and managing plugin lifetimes. The [tutorial](CORDIS_TUTORIAL.md)
covers activation, dependency withdrawal, replacement, and disposal;
[ADR 014](adr/014-component-composition.md) records why the CLI uses this design.

[`rebrew.app.plugin`](../src/rebrew/app/plugin.py) is a synchronous Python
composition runtime following
[A Programming Paradigm for Spatiotemporal Composability](https://arxiv.org/abs/2608.25512).
It shares DeepSeek Harness's context, dependency, and inverse discipline, with
its own API and lifetime boundaries.

First component: the [runnable tutorial](CORDIS_TUTORIAL.md#run-the-example).
CLI extension: [Add a CLI plugin](#add-a-cli-plugin).

- [Five concepts](#five-concepts)
- [Dependencies and provisions](#declare-dependencies-and-provisions)
- [Lifecycle and ownership](#lifecycle-and-ownership)
- [Failure behavior](#failure-behavior)
- [Public runtime API](#public-runtime-api)
- [Recipes](#recipes)
- [Troubleshooting](#troubleshooting)
- [Paper contracts and limits](#paper-contracts-and-limits)
- [Coming from DeepSeek Harness](#coming-from-deepseek-harness)

## Five concepts

| Concept | Meaning in Rebrew |
|---|---|
| Component | An object with `needs`, `provides`, and `apply(ctx)`. It installs one unit of functionality. Structural typing suffices; subclassing `Component` is optional. |
| Service | A capability bound to a string key, such as `cli` or `console`. Consumers resolve the key instead of importing its concrete implementation. |
| Coeffect | A required service named in `needs`. All required bindings must be available before activation runs. |
| Effect | A binding or another change owned by an activation, paired with an inverse. `provide()` tracks its own inverse; other acquisitions need `effect(disposer)`. |
| Scope | A `CoeffectScope` groups registrations and reacts to service changes. Each registration owns the effects of its current activation. |

The host provides ambient services and retains the context and scope. A
component declares what it uses and publishes, and installs its effects in
`apply()`. Service availability determines activation order.

## Declare dependencies and provisions

Both are tuples of nonempty, unique string keys: `needs = ()` for no
dependencies, `provides = ()` for no publications. A single key needs a
trailing comma: `("cli",)`.

`needs` gates activation. A missing key leaves the registration inactive;
`apply()` has not run, so it owns no activation effects. When the service
appears, the scope tries activation. Dependency cycles with no available
provider stay inactive; the runtime supplies no fallback binding.

`provides` reserves ownership at registration, even while inactive; a second
provider cannot claim a reserved key. Successful activation must install every
declared provision, and a partial provider stays unavailable to consumers until
activation succeeds. To change declarations, retire the registration and add a
replacement; mutating the object's fields does not revise registered
declarations.

The context passed to `apply()` is an activation view. It reads declared
dependencies, its own provisions, and dependencies committed by enclosing
component contexts. A child must declare a parent's own provision in `needs`;
this gates child activation until the parent commits and orders child teardown
before the binding is withdrawn. Nesting may add the child's own declared
dependencies. `has()` on an undeclared key also raises `ComponentError`; it is
no escape hatch for optional injection.

Dependency bindings are committed at activation as references to the original
service objects, not deep copies or immutable snapshots. Disposers can resolve
them throughout teardown; afterwards the view expires and its service reads and
effect installation fail. A reactivated component receives a new view.

Service values follow the contracts their producers and consumers agree. The
generic context returns `Any`; declaration checks establish neither the Python
type nor the commutativity of a custom service. Use a protocol or concrete type
in component code and validate external values at their boundary.

## Lifecycle and ownership

```mermaid
stateDiagram-v2
    [*] --> Waiting: register
    Waiting --> Applying: dependencies available
    Applying --> Active: all provisions installed
    Applying --> Removed: rollback succeeds after failure or retirement
    Applying --> Failed: rollback failure fences scope
    Active --> Unloading: dependency withdrawn or registration retired
    Unloading --> Waiting: dependency lost and cleanup succeeds
    Unloading --> Removed: registration retired and cleanup succeeds
    Unloading --> Failed: cleanup failure fences scope
    Waiting --> Removed: retire
    Removed --> [*]
```

The state names explain the public lifecycle; the Python API exposes no such
enum. `unresolved()` reports registrations without an active activation.

Withdrawing a dependency deactivates its consumers transitively, across scopes
and forks. Every consumer finishes teardown, with committed dependencies still
readable, before any provider inverse runs. A provider entering teardown makes
all its provisions unavailable to new activations immediately. Within an
activation, inverses run in reverse installation order, each at most once.

Dependency loss keeps a component's registration and provision reservations,
so it can reactivate when dependencies return. Successful retirement removes
the registration and releases its reservations after cleanup. Failed cleanup
keeps diagnostic entries and reservations and fences the scope (see
[Failure behavior](#failure-behavior)). Use `scope.remove(component)` for
replacement. Withdrawing any component-owned provision retires the whole
provider, including its other provisions; host-owned bindings are withdrawn
individually.

Forks and scopes created inside an activation are owned effects and end with
it. Successful scope close removes its registrations; disposing a host context
also closes its child contexts and scopes. Repeated successful cleanup is
idempotent; a failed scope reports its latched error. Host disposal drains
children and scopes before the remaining host inverses, even ordinary host effects recorded
later, so host resources stay available during child cleanup. Remaining host
inverses run in reverse order; no single LIFO order spans the context tree.
Inside `apply()`, record a resource's cleanup before creating children that use
it, so activation LIFO ends those children first.

A fork follows its parent for service lookup and notifications and cannot
shadow a binding in its ancestor chain. `fork()` does not implement the paper's
isolation or interception operations.

## Failure behavior

An activation that raises, including on cancellation, attempts its recorded
inverses. Successful rollback removes the registration, so an unrelated service
change cannot retry it; the current update still processes healthy siblings
before reporting the failure. Fix the cause and re-register explicitly. Failed
rollback follows the cleanup failure rules below.

The synchronous runtime finishes a teardown before reacting to table changes
its inverses make: providing a service from cleanup starts no activation until
the current consumer's cleanup finishes. Changes still settle before the outer
lifecycle operation returns, even when an inverse fails.

A cleanup callback must not synchronously retire its own registration, close
its enclosing scope or context, or withdraw a provider it still uses. Those
circular requests raise `ComponentError` before changing ownership; remaining
inverses still run. Request the enclosing operation after the current lifecycle
call returns. Closing a closing or closed scope is a no-op, as is disposing the
current unloading activation view. Cleanup can close its own nested scopes and
forks normally and retire independent siblings; those removals skip no
remaining registrations during scope close or dependency withdrawal, and their
inverses still run once, before provider cleanup. Likewise, retiring a provider
or disposing a host while a consumer's `apply()` runs cannot invalidate that
consumer's binding; the circular request raises `ComponentError`. Make host
lifecycle changes between synchronous activation calls.

`activate(components, ctx)` rolls back its startup group if registration or
activation fails; successful rollback closes the scope and tears down active
siblings, and a cleanup failure fences the scope. For incremental registration
in a long-lived host, retain a `CoeffectScope` and call `add()`.

Within the current activation, cleanup attempts remaining inverses even when
one raises. After a cleanup failure, scope traversal stops before later
registrations; the scope refuses further managed lifecycle changes and keeps
diagnostic entries and reservations. One failure is re-raised; several form a
`BaseExceptionGroup` (an `ExceptionGroup` when all are ordinary exceptions). If
activation and rollback both fail, both errors survive. A failing inverse is
consumed, so repeated disposal does not retry it. The runtime cannot guarantee
that an inverse that raised restored its external resource.

Register cleanup immediately after acquisition; work done before the inverse is
recorded is the component author's responsibility. Module import side effects
also lie outside the activation's tracked accumulator.

## Public runtime API

Implementation: [`app/plugin.py`](../src/rebrew/app/plugin.py). The tutorial
exercises the public API directly; [`test_plugin.py`](../tests/test_plugin.py)
covers lifecycle, committed views, confinement, and failure behavior.

| Entry | Result and contract |
|---|---|
| `Context()` | An empty host context. Use `fork()` to create a child with tracked lifetime. |
| `ctx.provide(key, value) -> None` | Bind and track automatic withdrawal. Reject duplicate or reserved keys. An activation can publish only its declared provisions. |
| `ctx.resolve(key) -> Any` | Return a binding or raise `ComponentError`. An activation reads its committed dependency object through teardown; undeclared and expired reads fail. |
| `ctx.has(key) -> bool` | Test presence. Undeclared or expired activation reads fail. Host presence is not a public activation-readiness predicate: bindings can remain readable during teardown. |
| `ctx.unprovide(key) -> None` | Withdraw a binding owned here. A component view can withdraw only its own provision, retiring its whole registration. A host context likewise retires a component-owned provider. |
| `ctx.effect(dispose: Callable[[], None]) -> None` | Record a synchronous cleanup callable. Passing a coroutine function or returning an awaitable/async generator raises `ComponentError`. It does not call the function now, acquire a resource, or return a disposer. |
| `ctx.fork() -> Context` | Create an owned child with inherited lookup and notifications. Forking a disposed or unloading activation fails. |
| `ctx.dispose() -> None` | End this context's lifetime and drain owned cleanup. On an activation view, retire that exact registration. |
| `ctx.disposed -> bool` | Report the disposal flag. A host sets it before cleanup; an activation view sets it after cleanup. It does not establish that cleanup succeeded. |
| `CoeffectScope(ctx)` | Attach a reactive scope and track its close on `ctx`. A disposed or unloading context rejects attachment. |
| `scope.add(component) -> None` | Reserve declared provisions and register the component; activate when satisfied. `component.apply` must be synchronous; async callables or awaitable returns raise `ComponentError`. Adding to a closed scope has no effect. |
| `scope.remove(component) -> None` | Retire the first registration with that exact component object. An absent registration has no effect. |
| `scope.unresolved() -> list[Component]` | Return registered components without active effects. A cleanup failure may leave an entry for diagnosis. |
| `scope.close() -> None` | Retire registrations and drain cleanup. Success is idempotent; cleanup failure fences the scope and repeated close reports `ComponentError` without retrying inverses. |
| `activate(components, ctx) -> CoeffectScope` | Register a startup group and settle dependencies. See [failure behavior](#failure-behavior) for rollback. |

Retain the component object when removal matters. Registering one object
twice creates two registrations; `remove()` retires one. An activation view's
`dispose()` targets its own registration.

### CLI composition helpers

For hosts and CLI adapters; ordinary service components need only the
runtime API above.

| Export | Contract |
|---|---|
| `ComponentError` | A `RebrewError` and `RuntimeError` for declaration, access, ownership, and lifecycle violations. User inverses and `apply()` can also raise their own exceptions. |
| `Disposer` | Alias for `Callable[[], None]`. Cleanup is synchronous; passing a coroutine function or returning an awaitable/async generator raises `ComponentError`. |
| `CLI_SERVICE`, `CONSOLE_SERVICE` | String keys `"cli"` and `"console"`, supplied by the CLI host. |
| `CliComponent` | Adapter with required `name`, `module`, `help`, `panel`; optional `is_group=False`, `attr=""`, `origin="builtin"`, `epilog=None`, `needs=("cli", "console")`, `provides=()`. Keep the adapter's dependency declarations: its implementation resolves both services. An empty `attr` selects module form; a nonempty one selects an exported attribute. |
| `Panel` | Help-panel names `PROJECT_SETUP`, `DEVELOPMENT`, `ANALYSIS`, `MATCHING`, `EXPORT_SYNC`, `PLUGINS`; `ALL` lists their display values. |
| `COMMANDS_GROUP`, `MULTI_COMMANDS_GROUP` | Entry-point groups `"rebrew.commands"` and `"rebrew.multicommands"`. `CliComponent.group` selects by `is_group`. |
| `entry_point_components(existing: set[str])` | Return `(components, warnings)`. Duplicate names are skipped, and accepted names are added to `existing`. Discovery does not mount anything; returned warnings are data for the host to print. Malformed entry-point declarations follow the registry's logging policy. |
| `make_stub_command(module, error, console)` | Return a callable reporting the load error and exiting with `EXIT_ERROR` (2). |
| `make_stub_app(module, error, console)` | Return a Typer group using that unavailable-command fallback. |

Import or shape errors in `CliComponent.apply()` mount an `[unavailable]`
stub: an active adapter owning a stub registration, not a failed service
activation awaiting repair. Restart after fixing the package; registry refresh
alone does not remount the CLI.

## Recipes

### Add a CLI plugin

Command authors use `CliComponent` through package entry points, with no
custom service component. A package publishes a callable named `hello`:

```toml
[project.entry-points."rebrew.commands"]
hello = "rebrew_hello:main"
```

The callable in `rebrew_hello.py` can use Typer options:

```python
"""A callable exported by the rebrew-hello CLI plugin package."""

import typer

from rebrew.utils import console


def main(name: str = typer.Option("world", "--name")) -> None:
    """Print a greeting."""
    console.print(f"Hello, {name}!")
```

Install the package in Rebrew's Python environment; on the next process start
its entry point becomes an umbrella-app command. `CliComponent` declares `cli`
and `console`, publishes no services, and tracks the exact Typer registration
it adds, so it can unmount without resetting other commands. Registration
shapes and conflict policy: [CLI plugins](CLI.md#component-registration-plugins);
internal contributor checklist: [Adding a command](ADDING_A_COMMAND.md).

### Own a resource

Create the example directory with `mkdir -p .scratch`.

After opening a file, creating a temporary directory, or acquiring a handle,
record its cleanup on the activation view before further work. For a temporary
report directory, save this as `.scratch/rebrew_cordis_resource.py` and, from a
contributor checkout ([setup](../CONTRIBUTING.md#bootstrap-clean-clone)), run:

```bash
uv run --frozen --managed-python --python 3.15.2 python .scratch/rebrew_cordis_resource.py
```

```python
"""Keep a temporary directory alive for its component's activation."""

import tempfile
from pathlib import Path

from rebrew.app.plugin import Context, activate


class ReportDirectory:
    needs: tuple[str, ...] = ()
    provides = ("report_dir",)

    def apply(self, ctx: Context) -> None:
        directory = tempfile.TemporaryDirectory()
        ctx.effect(directory.cleanup)
        ctx.provide("report_dir", Path(directory.name))


host = Context()
try:
    scope = activate([ReportDirectory()], host)
    path = host.resolve("report_dir")
    assert path.is_dir()
    scope.close()
    assert not host.has("report_dir")
    assert not path.exists()
finally:
    host.dispose()
```

It passes the assertions and exits silently. The binding is removed before
the directory's cleanup runs, and consumers drain before either provider
inverse. A `with` block inside `apply()` would instead end the resource before
consumers use the service. [`test_cordis_docs.py`](../tests/test_cordis_docs.py)
runs this recipe and the CLI recipe; verify with
`make test-one T=tests/test_cordis_docs.py`.

### Register on a shared service

An inverse removes exactly the contribution its activation added. The
tutorial's command book removes its `hello` entry by callable identity,
preserving other entries; for a list, remove the original object by identity.
Clearing the service or restoring an old snapshot would erase sibling
contributions installed later.

### Compose children or optional capabilities

Call `activate(children, ctx)` inside `apply()` to own a nested scope; use
`ctx.fork()` when the child lifetime needs a separate context. Children declare
their own dependencies and provisions. For behavior only when a service exists,
register a separate component whose `needs` names it; probing an undeclared
service in `apply()` violates declared access.

### Refresh a registry

Entry-point registries and `CoeffectScope` have different lifetimes. Registry
refresh republishes provider tables for future readers; it neither reloads
Python modules nor remounts the CLI. Snapshot ownership, generation
consistency, provider removal: [Registry snapshots](DEVELOPMENT.md#registry-snapshots).
Entry-point catalog: [CLI reference](CLI.md#component-registration-plugins).

## Troubleshooting

| Symptom | Check or action |
|---|---|
| `apply()` never runs | Inspect `scope.unresolved()` and each component's `needs`; supply missing providers and check for dependency cycles. |
| A key is reserved although no service is visible | An inactive registration owns it. Remove that component before adding another provider. |
| An undeclared-service error appears | Declare the dependency, or move conditional behavior into its own dependent component. |
| Activation reports missing declared provisions | Install every key in `provides` before returning; failure rolls back the partial activation. |
| A saved context rejects a callback | Its activation ended. Cancel callbacks during teardown; each later activation must use its new context. |
| Withdrawing one key removes several services | They share a component-owned provider; withdrawal retires that entire registration. |
| A failed component never retries | After successful rollback, repair the cause and call `add()` again. If rollback failed, see [failure behavior](#failure-behavior) for the fenced scope. |
| An installed CLI plugin is missing | Check the package is in Rebrew's environment, its entry-point shape is valid, and its command name does not collide. Restart the process. |
| Teardown raises several errors | Inspect the exception group's members. The current activation drains its inverses, then the scope halts; repair failed inverses rather than relying on repeated disposal. |
| A teardown request reports a circular lifecycle error | An inverse tried to retire its enclosing lifetime or a provider still in use. Move that request to the owner after the current lifecycle call returns. |

## Paper contracts and limits

| Paper contract | Implementation and evidence |
|---|---|
| Reversible effects and LIFO recovery (Theorem 16) | Context and activation accumulators own inverses, forks, and nested scopes. `TestCompositionLifecycle` checks rollback and cleanup in [`test_plugin.py`](../tests/test_plugin.py). `MutationLog` restores immutable source preimages; see [mutation tracking](GA_MUTATIONS.md#revertible-effect-tracking-inverse-machinery). |
| Declared access and total provision (Definitions 48, 55, 76) | Registration reserves `provides`; activation checks declared access and complete provision. `TestConfinedContext` checks committed bindings and expired views. |
| Ordering and resolution coherence (Theorems 70, 71) | Transitive consumers drain before provider inverses. Partial and unloading providers cannot start new consumers. Circular teardown requests are rejected and changes made by inverses settle after teardown. Tests cover reversed order, multiple scopes, forks, callback reentrancy, and equal-valued replacement. |
| Failure recovery (§4.4) | Recorded inverses roll back partial activation. See [failure behavior](#failure-behavior) for re-registration, sibling processing, and startup rollback. |
| Replacement at integration boundaries | Registry refresh removes retired contributions and restores packaged defaults. Discovery captures a provider generation. Cache identity includes its factory. Registry, discovery, cache, and client shutdown regression tests cover these contracts. |

These tests do not prove Theorem 80: confluence requires correct inverses and
independent or commutative operations on shared services. Python plugins are
trusted code; context checks constrain the public API, not arbitrary imports,
captured objects, or external mutations. Components must still honor service
types and ownership.

Lifecycle calls run synchronously on the host thread. Rejecting a native
coroutine closes it to suppress an unawaited-coroutine warning; rejecting a
foreign awaitable may leave already-started work running.

Inverse ordering and scope failure: [failure behavior](#failure-behavior).
Rollback covers registered inverses only; unmanaged resources, external tasks,
and state changed before an inverse was recorded may survive. Raw contexts, new
scopes, and out-of-band handles are trusted boundaries.

Isolation realms, service interception, typed event dispatch, asynchronous
fibers, YAML loaders, configuration reconciliation, and hot module replacement
are outside the API. The CLI composes on first access of `rebrew.app.main.app`
and keeps its context and scope in `_COMPOSED` for the process lifetime; a run
of one built-in command mounts only that command ([CLI composition](CLI.md)).
Incremental scope operations do not make the umbrella command surface
hot-reloadable.

Source and metadata edits, compiler artifacts, and network submissions are
command results (§6.1), not reversible component acquisitions, and keep their
explicit transaction and idempotence contracts. Shared compile caches and HTTP
clients are process-owned resources with shutdown cleanup; removing a CLI
component does not close them.

## Coming from DeepSeek Harness

DeepSeek Harness provides a [primer](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/cordis-primer.md),
a [hands-on tutorial](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/cordis-tutorial/index.md),
and a [framework API reference](https://github.com/deepseek-ai/deepseek-harness/blob/master/docs/cordis-api/inherited.md)
for the harness's TypeScript APIs. Rebrew equivalents:

| Harness concept | Rebrew API |
|---|---|
| `inject` | `Component.needs`; `provides` separately declares published keys. |
| Service/property lookup | `ctx.resolve(key)`; service values follow the producer/consumer Python contract. |
| Plugin mounting | `CoeffectScope.add()` or `activate()`; retain the group scope. `add()` returns `None`; there is no public Fiber object. |
| Tracked effect | Acquire first, then `ctx.effect(cleanup)`. This method records cleanup and returns `None`; do not pass an acquisition callback that returns an inverse. |
| Service provision | `ctx.provide(key, value)` tracks withdrawal and returns `None`; use retirement for explicit replacement. |
| Derived context | `ctx.fork()` tracks child lifetime; it supplies no isolation or interception API. |
| Events, loaders, HMR | No equivalent in the Rebrew runtime. |

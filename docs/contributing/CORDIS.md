# Cordis composition in Rebrew

Concepts, contracts, and recipes for writing components, extending CLI
composition, and managing plugin lifetimes. The [tutorial](CORDIS_TUTORIAL.md)
covers activation, nested composition, failure recovery, and teardown;
[ADR 037](../adr/037-no-service-withdrawal.md) records the current design, which
supersedes [ADR 014](../adr/014-component-composition.md).

[`rebrew.app.plugin`](../../src/rebrew/app/plugin.py) is a synchronous Python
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
| Coeffect | A required service named in `needs`. All required bindings must be provided before activation runs. |
| Effect | A binding or another change owned by an activation, paired with an inverse. `provide()` tracks its own inverse; other acquisitions need `effect(disposer)`. |
| Scope | A `CoeffectScope` groups registrations and activates each once its needs are provided. Each activation owns the effects it installed. |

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

`provides` names the keys `apply()` publishes. `add()` rejects a component
whose declared key is already bound, and activation must provide exactly the
declared keys: a missing or an extra provision rolls the activation back. Other
scopes see a provision only after the activation that made it succeeds. Nothing
reserves a key while its component waits, so another provider can bind it
first; the waiting component then fails when it activates. Registration copies
the declarations, so mutating the object's fields afterwards changes nothing.

`apply()` receives the scope's context itself, not a restricted view: it can
resolve any bound key, so name every dependency in `needs` to gate activation
on it. Effects recorded while `apply()` runs belong to that activation.
Resolved services are references to the original objects, not copies.

Service values follow the contracts their producers and consumers agree. The
generic context returns `Any`; declaration checks establish neither the Python
type nor the commutativity of a custom service. Use a protocol or concrete type
in component code and validate external values at their boundary.

## Lifecycle and ownership

```mermaid
stateDiagram-v2
    [*] --> Waiting: register
    Waiting --> Applying: needs provided
    Applying --> Active: exactly the declared provisions installed
    Applying --> Removed: failure rolled back
    Active --> Removed: scope closed or context disposed
    Waiting --> Removed: scope closed or context disposed
    Removed --> [*]
```

The state names explain the public lifecycle; the Python API exposes no such
enum and no query for waiting registrations.

An active component stays active until its scope closes or its context is
disposed: no call withdraws a single binding or deactivates a component
([ADR 037](../adr/037-no-service-withdrawal.md)). Closing a scope drops its
waiting registrations and reverts its activations, newest first. Disposing the
context drains every remaining inverse, host and component alike, in reverse
registration order, so a consumer activated after its provider reverts while
the provider's bindings are still readable. Within an activation, inverses run
in reverse installation order, each at most once.

Closing a provider's scope before a consumer's in another scope removes the
provider's bindings while the consumer stays active; close consumer scopes
first, or dispose the context. A scope created inside an activation is an
effect of that activation and closes with it. Inside `apply()`, record a
resource's cleanup before creating nested scopes that use it, so activation LIFO
ends those scopes first. Closing a closed scope and disposing a disposed context
do nothing; adding to a closed scope has no effect.

## Failure behavior

An activation that raises, including on cancellation, attempts its recorded
inverses. The failed registration is dropped, so a later provision cannot retry
it; the current pass still activates healthy siblings before reporting the
failure. Fix the cause and register again with `add()`.

Scopes react to a provision at once, including one an inverse makes during
`scope.close()`. During `ctx.dispose()` the context refuses new provisions and
effects with `ComponentError`.

`apply()` may close its own scope; the activation's effects then revert as soon
as `apply()` returns, after the declared-provision check.

`activate(components, ctx)` rolls back its startup group if registration or
activation fails: it closes the scope, reverting the siblings it activated, and
re-raises. For incremental registration, retain a `CoeffectScope` and call
`add()`.

Cleanup attempts every remaining inverse even when one raises, then re-raises:
one failure as itself, several as a `BaseExceptionGroup` (an `ExceptionGroup`
when all are ordinary exceptions). If activation and rollback both fail, both
errors survive in one group. A failing inverse is consumed, so a repeated close
or dispose does not retry it. The runtime cannot guarantee that an inverse that
raised restored its external resource.

Register cleanup immediately after acquisition; work done before the inverse is
recorded is the component author's responsibility. Module import side effects
also lie outside the activation's tracked accumulator.

## Public runtime API

Implementation: [`app/plugin.py`](../../src/rebrew/app/plugin.py). The tutorial
exercises the public API directly; [`test_plugin.py`](../../tests/test_plugin.py)
covers activation, teardown order, declared provisions, and failure behavior.

| Entry | Result and contract |
|---|---|
| `Context()` | An empty host context. |
| `ctx.provide(key, value) -> None` | Bind and record the key's removal as the inverse. Reject a bound key or a disposed context. An activation must provide exactly its declared provisions, checked when `apply()` returns. |
| `ctx.resolve(key) -> Any` | Return a binding or raise `ComponentError`. |
| `ctx.has(key) -> bool` | Test presence. |
| `ctx.effect(dispose: Callable[[], None]) -> None` | Record a synchronous cleanup callable. Passing a coroutine function or returning an awaitable/async generator raises `ComponentError`. It does not call the function now, acquire a resource, or return a disposer. |
| `ctx.dispose() -> None` | Drain every remaining inverse in reverse registration order, closing attached scopes on the way. A second call does nothing. |
| `ctx.disposed -> bool` | Report the disposal flag. It is set before cleanup runs and does not establish that cleanup succeeded. |
| `CoeffectScope(ctx)` | Attach a scope and record its close on `ctx`. A disposed context rejects attachment. |
| `scope.add(component) -> None` | Validate the declarations, reject a declared provision that is already bound, and register the component; it activates when its needs are provided. `component.apply` must be synchronous; async callables or awaitable returns raise `ComponentError`. Adding to a closed scope has no effect. |
| `scope.close() -> None` | Drop waiting registrations and revert every activation, newest first. A second close does nothing. |
| `activate(components, ctx) -> CoeffectScope` | Register a startup group and settle dependencies. See [failure behavior](#failure-behavior) for rollback. |

Registering one object twice creates two registrations.

### CLI composition helpers

For hosts and CLI adapters; ordinary service components need only the
runtime API above.

| Export | Contract |
|---|---|
| `ComponentError` | A `RebrewError` and `RuntimeError` for declaration, provision, and lifecycle violations. User inverses and `apply()` can also raise their own exceptions. |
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
shapes and conflict policy: [CLI plugins](../CLI.md#component-registration-plugins);
internal contributor checklist: [Adding a command](ADDING_A_COMMAND.md).

### Own a resource

Create the example directory with `mkdir -p .scratch`.

After opening a file, creating a temporary directory, or acquiring a handle,
record its cleanup with `ctx.effect()` before further work. For a temporary
report directory, save this as `.scratch/rebrew_cordis_resource.py` and, from a
contributor checkout ([setup](../../CONTRIBUTING.md#bootstrap-clean-clone)), run:

```bash
uv run --frozen --managed-python --python 3.15.3 python .scratch/rebrew_cordis_resource.py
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
consumers use the service. [`test_cordis_docs.py`](../../tests/test_cordis_docs.py)
runs this recipe and the CLI recipe; verify with
`make test-one T=tests/test_cordis_docs.py`.

### Register on a shared service

An inverse removes exactly the contribution its activation added. The
tutorial's command book removes its `hello` entry by callable identity,
preserving other entries; for a list, remove the original object by identity.
Clearing the service or restoring an old snapshot would erase sibling
contributions installed later.

### Compose children or optional capabilities

Call `activate(children, ctx)` inside `apply()` to own a nested scope that
closes with the parent activation. Children declare their own dependencies and
provisions. For behavior only when a service exists, register a separate
component whose `needs` names it; `has()` in `apply()` reads the table once and
does not wait for the service.

### Refresh a registry

Entry-point registries and `CoeffectScope` have different lifetimes. Registry
refresh republishes provider tables for future readers; it neither reloads
Python modules nor remounts the CLI. Snapshot ownership, generation
consistency, provider removal: [Registry snapshots](DEVELOPMENT.md#registry-snapshots).
Entry-point catalog: [CLI reference](../CLI.md#component-registration-plugins).

## Troubleshooting

| Symptom | Check or action |
|---|---|
| `apply()` never runs | Check each key in the component's `needs` with `ctx.has(key)`; supply missing providers and check for dependency cycles. |
| Activation reports `did not provide exactly its declared services` | Provide every key in `provides`, and no other, before returning; failure rolls back the partial activation. |
| `add()` reports a service is already provided | Another provider bound the key first. Close that provider's scope, or declare a different key. |
| A failed component never retries | Repair the cause and call `add()` again. |
| A consumer still runs after its provider's scope closed | Scopes never deactivate a component ([ADR 037](../adr/037-no-service-withdrawal.md)). Close consumer scopes before provider scopes, or dispose the context. |
| An installed CLI plugin is missing | Check the package is in Rebrew's environment, its entry-point shape is valid, and its command name does not collide. Restart the process. |
| Teardown raises several errors | Inspect the exception group's members. Every inverse was attempted; repair the failing ones rather than relying on repeated disposal. |

## Paper contracts and limits

| Paper contract | Implementation and evidence |
|---|---|
| Reversible effects and LIFO recovery (Theorem 16) | Context and activation accumulators own inverses and nested scopes. `TestCompositionLifecycle` checks rollback and cleanup in [`test_plugin.py`](../../tests/test_plugin.py). `MutationLog` restores immutable source preimages; see [mutation tracking](../GA_MUTATIONS.md#revertible-effect-tracking-inverse-machinery). |
| Total provision (Definitions 48, 76) | `add()` rejects a declared key that is already bound; activation must provide exactly `provides`. `TestCompositionLifecycle` checks both. Definition 55's declared-access view is not built: `apply()` can resolve any bound key. |
| Ordering and resolution coherence (Theorems 70, 71) | Teardown is LIFO over one accumulator, so a consumer activated after its provider reverts first, and other scopes see a provider only after its activation succeeds. Tests cover reversed registration order, multiple scopes, and a failed provider. No call withdraws a binding alone and no consumer deactivates, so there is no withdrawal order to keep; closing a provider's scope before a consumer's leaves the consumer active ([ADR 037](../adr/037-no-service-withdrawal.md)). |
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

Inverse ordering and cleanup failures: [failure behavior](#failure-behavior).
Rollback covers registered inverses only; unmanaged resources, external tasks,
and state changed before an inverse was recorded may survive. Raw contexts, new
scopes, and out-of-band handles are trusted boundaries.

Service withdrawal, derived contexts, isolation realms, service interception,
typed event dispatch, asynchronous fibers, YAML loaders, configuration
reconciliation, and hot module replacement are outside the API. The CLI composes on first access of `rebrew.app.main.app`
and keeps its context and scope in `_COMPOSED` for the process lifetime; a run
of one built-in command mounts only that command ([CLI composition](../CLI.md)).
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
| Service provision | `ctx.provide(key, value)` records the key's removal as an inverse and returns `None`. A binding cannot be withdrawn alone; replacing a provider means closing the scopes involved and registering again. |
| Derived contexts, events, loaders, HMR | No equivalent in the Rebrew runtime. |

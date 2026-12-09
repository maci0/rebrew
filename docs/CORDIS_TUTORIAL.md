# Cordis component tutorial

Build a service provider and a command registration, replace the provider,
then tear down their contributions, using only the public `rebrew.app.plugin`
API and an in-memory command book. Runs offline: no binary, project config, or
Docker image.

Concepts and exact API behavior: [Cordis guide](CORDIS.md). The real CLI uses
Typer registrations through `CliComponent` under the same ownership rule.

- [Run the example](#run-the-example)
- [Follow the lifetime](#follow-the-lifetime)
- [Try dependency loss](#try-dependency-loss-instead-of-retirement)
- [Compose an owned child](#compose-an-owned-child)
- [Recover from activation failure](#recover-from-activation-failure)
- [Check the examples in CI](#check-the-examples-in-ci)

## Run the example

Create the example directory with `mkdir -p .scratch`.

From an installed contributor checkout ([setup](../CONTRIBUTING.md#bootstrap-clean-clone)),
save this block as `.scratch/rebrew_cordis_demo.py` and run:

```bash
uv run --frozen --managed-python --python 3.15.2 python .scratch/rebrew_cordis_demo.py
```

```python
"""Demonstrate owned component lifetimes without external services."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import cast

from rebrew.app.plugin import Context, activate


@dataclass
class CommandBook:
    commands: dict[str, Callable[[], str]] = field(default_factory=dict)


@dataclass
class GreetingProvider:
    message: str
    needs: tuple[str, ...] = ()
    provides: tuple[str, ...] = ("greeting",)

    def apply(self, ctx: Context) -> None:
        ctx.provide("greeting", self.message)


@dataclass
class GreetingCommand:
    events: list[str]
    needs: tuple[str, ...] = ("commands", "greeting")
    provides: tuple[str, ...] = ()

    def apply(self, ctx: Context) -> None:
        book = cast(CommandBook, ctx.resolve("commands"))
        message = cast(str, ctx.resolve("greeting"))
        if "hello" in book.commands:
            raise ValueError("hello is already registered")

        def hello() -> str:
            return f"{message}, Rebrew!"

        book.commands["hello"] = hello

        def undo() -> None:
            if book.commands.get("hello") is hello:
                del book.commands["hello"]
            # Committed dependencies remain readable during cleanup.
            self.events.append(f"unmounted:{ctx.resolve('greeting')}")

        ctx.effect(undo)
        self.events.append(f"mounted:{message}")


def main() -> None:
    host = Context()
    book = CommandBook()

    def unrelated() -> str:
        return "another owner's command"

    book.commands["other"] = unrelated
    events: list[str] = []
    command = GreetingCommand(events)
    host.provide("commands", book)

    try:
        scope = activate([command], host)
        assert scope.unresolved() == [command]
        assert "hello" not in book.commands
        print(f"waiting: {len(scope.unresolved())}")

        original = GreetingProvider("Hello")
        scope.add(original)
        assert scope.unresolved() == []
        print(book.commands["hello"]())

        scope.remove(original)
        assert scope.unresolved() == [command]
        assert "hello" not in book.commands
        print(f"after removal: {len(scope.unresolved())} waiting")

        replacement = GreetingProvider("Welcome back")
        scope.add(replacement)
        assert scope.unresolved() == []
        print(book.commands["hello"]())

        scope.close()
        scope.close()  # Teardown is idempotent.
        assert "hello" not in book.commands
        assert not host.has("greeting")
        assert book.commands["other"] is unrelated
        print(f"remaining: {','.join(book.commands)}")
        print("events: " + " -> ".join(events))
    finally:
        host.dispose()

    host.dispose()
    assert host.disposed and not host.has("commands")


if __name__ == "__main__":
    main()
```

Expected stdout:

```text
waiting: 1
Hello, Rebrew!
after removal: 1 waiting
Welcome back, Rebrew!
remaining: other
events: mounted:Hello -> unmounted:Hello -> mounted:Welcome back -> unmounted:Welcome back
```

## Follow the lifetime

1. The host supplies `commands`. `GreetingCommand` also needs `greeting`, so
   registration leaves it waiting, with no command-book mutation.
2. `GreetingProvider` reserves and installs `greeting`; its successful
   activation publishes the binding and the command mounts.
3. Removing the provider first unmounts the dependent command, whose inverse
   can still resolve the original greeting. Provider retirement then removes
   the binding and releases its reservation.
4. The replacement creates a new provider binding and command activation; the
   waiting command uses the replacement's message.
5. Closing the scope drains the new command and provider. The unrelated
   registration survives because the inverse removes only its own callable.
   Host disposal then withdraws the host-owned command-book service.

The declarations express the dependency graph; the host never calls the
command's `apply()` by hand when a provider changes. Capturing only `message`
in the command callable avoids using an expired activation context after
unmounting.

## Try dependency loss instead of retirement

Insert `host.unprovide("commands")` and `host.provide("commands", book)` just
before `scope.remove(original)` and rerun. The command unmounts and remounts
while the same greeting provider stays active; the event sequence gains an
unmount and a mount.

`greeting` is component-owned, so `host.unprovide("greeting")` retires its
whole provider; restoring it requires registering a provider again. See [lifecycle and ownership](CORDIS.md#lifecycle-and-ownership).

## Compose an owned child

Save this standalone example as `.scratch/rebrew_cordis_child.py` and run:

```bash
uv run --frozen --managed-python --python 3.15.2 python .scratch/rebrew_cordis_child.py
```

The parent declares `prefix`; the child inherits that committed dependency
and declares its own `suffix`. The fork and nested scope belong to the parent
activation. Recording the parent's cleanup before the child acquisition gives
the LIFO order shown.

```python
"""Demonstrate inherited dependencies and owned nested composition."""

from rebrew.app.plugin import Context, activate


class Child:
    needs = ("suffix",)
    provides: tuple[str, ...] = ()

    def apply(self, ctx: Context) -> None:
        message = ctx.resolve("prefix") + ctx.resolve("suffix")
        print(f"child on: {message}")
        ctx.effect(lambda: print(f"child off: {ctx.resolve('prefix')}{ctx.resolve('suffix')}"))


class Parent:
    needs = ("prefix",)
    provides: tuple[str, ...] = ()

    def apply(self, ctx: Context) -> None:
        ctx.effect(lambda: print(f"parent off: {ctx.resolve('prefix')}"))
        activate([Child()], ctx.fork())


host = Context()
host.provide("prefix", "hello")
host.provide("suffix", "!")
try:
    parent = Parent()
    scope = activate([parent], host)
    host.unprovide("prefix")
    assert scope.unresolved() == [parent]
finally:
    host.dispose()
```

Expected stdout:

```text
child on: hello!
child off: hello!
parent off: hello
```

Inherited access covers the parent's declared dependencies. For a service the
parent publishes, the child names it in its own `needs` and waits for the
parent to commit that provision. See
[dependency declarations](CORDIS.md#declare-dependencies-and-provisions).

## Recover from activation failure

Save this standalone example as `.scratch/rebrew_cordis_failure.py` and run:

```bash
uv run --frozen --managed-python --python 3.15.2 python .scratch/rebrew_cordis_failure.py
```

Providing `ready` starts the waiting component, whose first activation fails
after installing a binding and recording cleanup. The partial binding rolls
back, the failed registration is removed, and an unrelated change cannot retry
it. Repairing the object and re-registering starts a new attempt.

```python
"""Demonstrate rollback and explicit registration after activation failure."""

from rebrew.app.plugin import CoeffectScope, Context


class Provider:
    needs = ("ready",)
    provides = ("service",)

    def __init__(self) -> None:
        self.fail = True
        self.attempts = 0
        self.cleaned: list[str] = []

    def apply(self, ctx: Context) -> None:
        self.attempts += 1
        ctx.provide("service", "recovered")
        ctx.effect(lambda: self.cleaned.append(ctx.resolve("ready")))
        if self.fail:
            raise ValueError("deliberate failure")


host = Context()
provider = Provider()
try:
    scope = CoeffectScope(host)
    scope.add(provider)
    try:
        host.provide("ready", "ready")
    except ValueError as error:
        print(f"activation: {error}")
    assert not host.has("service") and scope.unresolved() == []
    print(f"after failure: service={host.has('service')}, waiting={len(scope.unresolved())}")
    host.provide("unrelated", 1)
    print(f"after unrelated change: attempts={provider.attempts}")
    provider.fail = False
    scope.add(provider)
    print(f"after explicit registration: {host.resolve('service')}")
    scope.close()
    assert provider.cleaned == ["ready", "ready"]
    print(f"cleanup: {len(provider.cleaned)}")
finally:
    host.dispose()
```

Expected stdout:

```text
activation: deliberate failure
after failure: service=False, waiting=0
after unrelated change: attempts=1
after explicit registration: recovered
cleanup: 2
```

`waiting=0` confirms the failed registration was removed. `cleanup: 2` counts
the failed attempt's rollback and the successful attempt's teardown.

Failing cleanup callbacks, cancellation, circular teardown requests, startup
rollback: [failure behavior](CORDIS.md#failure-behavior).

## Check the examples in CI

[`test_cordis_docs.py`](../tests/test_cordis_docs.py) runs every Python block
on this page and compares stdout with its transcript:

```bash
make test-one T=tests/test_cordis_docs.py
```

Next: [recipes and API reference](CORDIS.md#public-runtime-api) or the
[command contributor checklist](ADDING_A_COMMAND.md).

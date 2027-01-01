# Cordis component tutorial

Build a service provider and a command registration, tear down their
contributions, then compose them again with a replacement provider, using only
the public `rebrew.app.plugin` API and an in-memory command book. Runs offline:
no binary, project config, or Docker image.

Concepts and exact API behavior: [Cordis guide](CORDIS.md). The real CLI uses
Typer registrations through `CliComponent` under the same ownership rule.

- [Run the example](#run-the-example)
- [Follow the lifetime](#follow-the-lifetime)
- [Compose an owned child](#compose-an-owned-child)
- [Recover from activation failure](#recover-from-activation-failure)
- [Check the examples in CI](#check-the-examples-in-ci)

## Run the example

Create the example directory with `mkdir -p .scratch`.

From an installed contributor checkout ([setup](../../CONTRIBUTING.md#bootstrap-clean-clone)),
save this block as `.scratch/rebrew_cordis_demo.py` and run:

```bash
uv run --frozen --managed-python --python 3.15.3 python .scratch/rebrew_cordis_demo.py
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
            # The provider activated first, so it reverts after this inverse.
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
        assert events == []
        print(f"hello mounted: {'hello' in book.commands}")

        scope.add(GreetingProvider("Hello"))
        print(book.commands["hello"]())

        scope.close()
        scope.close()  # Teardown is idempotent.
        assert "hello" not in book.commands
        assert not host.has("greeting")
        assert book.commands["other"] is unrelated
        print(f"remaining: {','.join(book.commands)}")

        replacement = activate([command, GreetingProvider("Welcome back")], host)
        print(book.commands["hello"]())
        replacement.close()
        assert "hello" not in book.commands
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
hello mounted: False
Hello, Rebrew!
remaining: other
Welcome back, Rebrew!
events: mounted:Hello -> unmounted:Hello -> mounted:Welcome back -> unmounted:Welcome back
```

## Follow the lifetime

1. The host supplies `commands`. `GreetingCommand` also needs `greeting`, so
   registration leaves it waiting, with no command-book mutation.
2. `GreetingProvider` installs `greeting`; once its activation succeeds, the
   scope activates the waiting command and it mounts.
3. Closing the scope reverts the newest activation first: the command unmounts
   while its inverse can still resolve the greeting, then the provider's
   binding goes. The unrelated registration survives because the inverse
   removes only its own callable. A second close does nothing.
4. The replacement is a new scope. The command is listed before its provider,
   but the declarations decide activation order, so it mounts with the new
   message. Closing that scope unmounts it again.
5. Host disposal then removes the host-owned command-book service.

The declarations express the dependency graph; the host never calls the
command's `apply()` by hand. A scope never deactivates the command when its
provider goes away ([ADR 037](../adr/037-no-service-withdrawal.md)), so replacing
a provider means closing the scopes involved and registering again. See
[lifecycle and ownership](CORDIS.md#lifecycle-and-ownership).

## Compose an owned child

Save this standalone example as `.scratch/rebrew_cordis_child.py` and run:

```bash
uv run --frozen --managed-python --python 3.15.3 python .scratch/rebrew_cordis_child.py
```

The parent needs `prefix`; the child declares both keys it reads. The nested
scope belongs to the parent activation, so closing the parent's scope closes
the child's first. Recording the parent's cleanup before creating the nested
scope gives the LIFO order shown.

```python
"""Demonstrate a nested scope owned by its parent's activation."""

from rebrew.app.plugin import Context, activate


class Child:
    needs = ("prefix", "suffix")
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
        activate([Child()], ctx)


host = Context()
host.provide("prefix", "hello")
host.provide("suffix", "!")
try:
    scope = activate([Parent()], host)
    scope.close()
    assert host.has("prefix") and host.has("suffix")
finally:
    host.dispose()
```

Expected stdout:

```text
child on: hello!
child off: hello!
parent off: hello
```

For a service the parent publishes, the child names it in its own `needs`; the
nested scope activates the child once the parent's activation succeeds. See
[dependency declarations](CORDIS.md#declare-dependencies-and-provisions).

## Recover from activation failure

Save this standalone example as `.scratch/rebrew_cordis_failure.py` and run:

```bash
uv run --frozen --managed-python --python 3.15.3 python .scratch/rebrew_cordis_failure.py
```

Providing `ready` starts the waiting component, whose first activation fails
after installing a binding and recording cleanup. The partial binding rolls
back, the failed registration is dropped, and an unrelated change cannot retry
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
    assert provider.attempts == 1 and provider.cleaned == ["ready"]
    print(f"after failure: service={host.has('service')}")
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
after failure: service=False
after unrelated change: attempts=1
after explicit registration: recovered
cleanup: 2
```

`attempts=1` after the unrelated change confirms the failed registration was
dropped. `cleanup: 2` counts the failed attempt's rollback and the successful
attempt's teardown.

Failing cleanup callbacks, cancellation, startup rollback:
[failure behavior](CORDIS.md#failure-behavior).

## Check the examples in CI

[`test_cordis_docs.py`](../../tests/test_cordis_docs.py) runs every Python block
on this page and compares stdout with its transcript:

```bash
make test-one T=tests/test_cordis_docs.py
```

Next: [recipes and API reference](CORDIS.md#public-runtime-api) or the
[command contributor checklist](ADDING_A_COMMAND.md).

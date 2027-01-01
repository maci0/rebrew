# ADR-014: The CLI is a component graph

- **Status**: Superseded by [ADR-037](037-no-service-withdrawal.md)
  (the withdrawal, fork and scoped-context machinery below was removed;
  read the Decision as history, not as the current rule)
- **Date**: 2026-09

> [ADR-037](037-no-service-withdrawal.md) removed `Context.unprovide`,
> `Context.fork`, `CoeffectScope.remove` and `CoeffectScope.unresolved`,
> the component-scoped contexts and deactivation on withdrawal. For
> current contracts see the [Cordis guide](../contributing/CORDIS.md).

## Context

The umbrella CLI's `main.py` held the Typer app, a help-panel table keyed by command name, command registrations, and third-party plugin discovery. Built-ins took a different path from plugins, and the panel table was a second name-keyed structure kept in sync with the command list by hand.

## Decision

Compose the CLI from components, following the composition discipline of Cordis (Shi, Zhang & Cui, "A Programming Paradigm for Spatiotemporal Composability", arXiv:2608.25512):

- `rebrew.app.plugin` provides the runtime: one `Context` type carrying both halves of the paradigm (service table = coeffect half, inverse accumulator = effect half), the `Component` protocol (`needs` is the coeffect specification, `provides` declares provision ownership), `CoeffectScope` (reactive resolution), `activate()` (startup registration onto a `CoeffectScope`), and `CliComponent`. A missing declared service leaves the component inactive; it does not raise.
- A service provision is an effect whose inverse is the key's restriction: disposal (and, at the time, `unprovide`) withdrew it, and the binding reverts with the rest of the accumulator. Each inverse is armed: `_Effect.revert` fires it at most once, so overlapping `Context.dispose` and `CoeffectScope.close` cannot run it twice.
- `CoeffectScope` owns a group of component registrations on its context. Each activation then had its own scoped context and inverse accumulator (a fiber), since removed. Disposing the enclosing context closes the scope; `close` is idempotent.
- `CoeffectScope` classifies every service-table change against each component's specification: a component activates when its dependencies appear, and (at the time) deactivated, reverting exactly the effects that activation installed, when a needed service was withdrawn. ADR-037 removed deactivation: a scope never deactivates a component.
- `rebrew.app.builtins` is the packaged manifest: each listed tool is one `CliComponent` (name, module, help, panel, group flag), so the help panel lives on the tool's own row, not a separate name-keyed table. `import-splat` is a row in the `source` domain beside the other `source` commands; it originally loaded `rebrew.splat_config` and now loads `rebrew.buildsys.splat_config`.
- `rebrew.app.main` builds the app, publishes it as the `cli` service, and activates the packaged components plus third-party components from the `rebrew.commands` / `rebrew.multicommands` entry-point groups.
- Mounting a command or group is a reversible effect: its disposer removes exactly the registration it added.

## Consequences

- Built-ins and third-party plugins follow one path. A plugin name colliding with a built-in is skipped with a warning, not shadowing it.
- A component that cannot be imported degrades to an `[unavailable]` stub under its declared panel; one broken plugin never takes the CLI down.
- The help panel lives next to the tool, so section and command cannot drift as the name-keyed table allowed.
- Coeffects are reactive on the way in: a service published by one component (or a later-loaded plugin) activates its dependents without a hand-maintained order. Withdrawal no longer deactivates them (ADR-037). `activate()` does not fail on unmet `needs`; those components stay inactive until a later provision. The CLI process provides `cli` and `console` before activation, so packaged tools mount immediately. Three refinements landed after the initial composition: every scope on the chain classifies every change (not just the nearest), provision was single-source across forks (no shadowing; forks are gone), and `unprovide` deactivated dependents newest-first before running the inverse (Theorem 70 order; `unprovide` is gone). Current declaration, failure, and cleanup contracts are in the [Cordis guide](../contributing/CORDIS.md), with executable examples in the [tutorial](../contributing/CORDIS_TUTORIAL.md).
- The paper's loader tier (configuration reconciliation and hot module replacement) is deliberately not built: a CLI process composes once and has no module to swap. ADR-037 adds: a long-lived host that must withdraw or replace services while consumers run needs a new ADR before the runtime grows that layer again.
- Tests that regex-parsed `main.py` for the command list now read `BUILTIN_COMPONENTS`.

# ADR-037: No service withdrawal in the component runtime

- **Status**: Accepted. Supersedes [ADR-014](014-component-composition.md).
- **Date**: 2026-12-10

## Context

[ADR-014](014-component-composition.md) composed the CLI from components on
`rebrew.app.plugin` and made coeffects reactive in both directions: a component
activated when its needed services appeared and deactivated, reverting its
effects, when one was withdrawn. Supporting withdrawal took most of
`plugin.py`, which was 1,320 lines and is about 800 without it: `Context.unprovide`,
`Context.fork`, `CoeffectScope.remove`, `CoeffectScope.unresolved`,
component-scoped contexts with committed dependency views, provision
reservations, ownership-checked withdrawal, and teardown guards.

Nothing in production called any of it. Every CLI component needs the same
two services, `cli` and `console`, which `rebrew.app.main.compose()` and
`rebrew.app.builtins` provide once before `activate()` and never withdraw. A
CLI process composes once and has no module to swap. Only
`tests/test_plugin.py` reached the withdrawal layer, and every CLI start still
ran it before any command (finding D-engines10-1016).

## Decision

Remove the withdrawal layer from `rebrew.app.plugin`:

- `Context.unprovide`, `Context.fork`, `CoeffectScope.remove` and
  `CoeffectScope.unresolved` are gone, with the component-scoped contexts,
  reservations, ownership checks and deactivation behind them.
- A component still activates once every key in `needs` is provided, in
  whatever order the provisions arrive, and must provide exactly its
  `provides` (a mismatch rolls the activation back).
- Effects still revert newest first, each at most once, when the scope closes
  or the context is disposed. A service provision is an effect whose inverse is
  the key's removal.
- A scope never deactivates a component. A binding leaves the table only when
  the scope or context that recorded it reverts.

Built-ins and third-party plugins still mount through one `CliComponent` path,
and mounting stays a reversible effect that removes exactly the registration it
added.

## Consequences

- The removed methods are a public API break, noted in the CHANGELOG.
  Callers close the scope or dispose the context instead; there is no
  replacement for withdrawing one binding or listing waiting registrations.
- `apply()` receives the scope's context, not a restricted view, so it can
  resolve any bound key; declaring a dependency in `needs` is what gates
  activation on it.
- Closing a provider's scope before a consumer's in another scope leaves the
  consumer active on a removed binding. Hosts close consumer scopes first or
  dispose the context, which reverts in reverse registration order.
- A long-lived host that must withdraw or replace services while consumers
  run (a hot-reloading dashboard, for example) needs a new ADR before the
  runtime grows that layer again.
- The [Cordis guide](../contributing/CORDIS.md) and [tutorial](../contributing/CORDIS_TUTORIAL.md)
  document the remaining contracts.

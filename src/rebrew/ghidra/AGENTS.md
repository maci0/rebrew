# AGENTS.md: ghidra/

Sync Rebrew's annotations with Ghidra. Field-level sync (names, comments, prototypes, structs, globals) is BinSync-primary (`rebrew.binsync`); the ReVa MCP surface here covers structural ops BinSync cannot express: function creation, bookmarks, data pulls.

Modules: see `ls` (roles in docstrings).

Externals (the only allowed imports from other Rebrew packages): `binsync.export`, `binsync.importer`, `binsync.serial`, `binsync.state`, `catalog`, `cli`, `config`, `errors`, `formats.binary_loader`, `metadata.document`, `status_style`, `telemetry`, `utils`. Enforced in `tools/check_layering.py`.

## Public surface

- Import the public surface from `rebrew.ghidra`; its
  `DEFAULT_MCP_ENDPOINT` and `MCP_REQUEST_TIMEOUT_S` supply endpoint defaults
  and request budgets. Injected transports use `McpHttpClient` and `McpResponse`.
- The facade resolves attributes lazily, uncached: reading the endpoint
  alone loads no transport or command module, deferred callers (skeleton,
  decompiler) import the package and read attributes when needed, and test
  module stand-ins are visible.
- Lazy exports include every name in `client.py`'s `__all__`;
  `tests/test_sdk_surface.py` checks that and agreement with the
  facade's `__all__` and `TYPE_CHECKING` imports.

## Contracts

- **Function creation and bookmarks share operation lists.** `commands.py`
  builds standalone lists for `client.py` (MCP) or `cli_backend.py`
  (`ghidra-cli`); new operations add a builder there.
  Data-label pulls use ReVa MCP directly.
- **`cli.py` is the only Typer surface.** Library modules stay Typer-free so non-CLI hosts can drive the sync.
- **`models.py` holds the wire types.** Add response fields there, never re-declare them at the call site.
- **`client=` is typed `McpHttpClient`,** a `runtime_checkable` Protocol (`post` / `delete` / `stream`, replies carrying `status_code`, `headers`, `text`, `json()`, `raise_for_status()`, `iter_bytes()`; `tools/call` reads only through `stream`). New HTTP calls here take the protocol, not `httpx.Client`, so consumer stand-ins stay type-checked without a live Ghidra.

# AGENTS.md: ghidra/

Sync Rebrew's annotations with Ghidra. Field-level sync (names, comments, prototypes, structs, globals) is BinSync-primary and lives in `rebrew.binsync`; the ReVa MCP surface here covers the structural ops BinSync cannot express: function creation, bookmarks, and data pulls.

## Modules

| Module | Role |
|--------|------|
| `models.py` | `JsonRpcResponse`, `McpToolResult`: the wire shapes |
| `client.py` | ReVa MCP HTTP client: session init, JSON-RPC tool invocation, `McpError` / `McpApplyAborted` |
| `commands.py` | MCP command builders (`build_new_function_commands`, `build_bookmark_commands`) + apply orchestration |
| `cli_backend.py` | `ghidra-cli` subprocess backend, the alternative transport to MCP |
| `cli.py` | the `rebrew sync` group (`push`, `pull`, `summary`, `watch`, `create-functions`, `bookmarks`, `pull-data`) |

Externals (the only allowed imports from other Rebrew packages): `binsync.export`, `binsync.importer`, `binsync.serial`, `binsync.state`, `catalog`, `cli`, `config`, `errors`, `formats.binary_loader`, `metadata.document`, `status_style`, `telemetry`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Public surface

- Import the public surface from `rebrew.ghidra`. Use its
  `DEFAULT_MCP_ENDPOINT` and `MCP_REQUEST_TIMEOUT_S` for endpoint defaults
  and request budgets. Injected transports use `McpHttpClient` and `McpResponse`.
- The facade resolves attributes lazily without caching. Reading the endpoint
  alone leaves the transport and command modules unloaded. Deferred callers
  such as skeleton and decompiler import the package and read its attributes
  when needed. The facade sees module stand-ins used by tests.
- The lazy exports include every name in `client.py`'s `__all__`.
  `tests/test_sdk_surface.py` checks that coverage and agreement with the
  facade's `__all__` and `TYPE_CHECKING` imports.

## Contracts

- **Function creation and bookmarks share operation lists.** `commands.py`
  builds standalone lists for `client.py` (MCP) or `cli_backend.py`
  (`ghidra-cli`). Add a builder for a new operation in this shared path.
  Data-label pulls use ReVa MCP directly.
- **`cli.py` is the only Typer surface here.** Library modules stay Typer-free so a host other than the CLI can drive the sync.
- **`models.py` holds the wire types.** A response field is added there, never re-declared at the call site.
- **`client=` is typed `McpHttpClient`,** a `runtime_checkable` Protocol (`post` / `delete`, replies carrying `status_code`, `headers`, `text`, `json()`, `raise_for_status()`). A new HTTP call in this package takes the protocol, not `httpx.Client`, so a consumer's stand-in stays type-checked and needs no live Ghidra.

# Rebrew Development Notes

Contributor conventions and layout: [`AGENTS.md`](../../AGENTS.md); command
surface: [`CLI.md`](../CLI.md).

## Python and dependency baseline

Python 3.15.3 (`.python-version`); the package requires 3.15+. Ruff targets
3.15, including deferred annotations and unparenthesized exception lists. Byte
comparisons deliberately use `zip(..., strict=False)` when only the shared
prefix contributes matches.

Refresh the lockfile with `uv lock --upgrade` (latest stable versions upstream
requirements permit), then `make setup` to sync. These older transitives are
intentional: `cle` pins `arpy==1.1.1`; `pyvex` requires `bitstring<5`, whose
4.4.0 requires `tibs<0.6`; `angr` requires `pycparser~=3.11.0`,
`pypcode==4.1.0`, `z3-solver==5.4.1.0` and `cachetools<9` (Rebrew requires
`cachetools<8`); the pinned m2c Git HEAD requires `graphviz<0.21.0`. Update
those owners before changing their transitives. The unrelated PyPI package
`m2c` must never replace the Git dependency.

## Test conventions

- Fixtures, shared helpers, naming: [test patterns](../../AGENTS.md#test-patterns).
- `tests/bin_util.py` has hand-rolled COFF/PE builders (`make_coff_obj`,
  `make_lib_archive`, `make_pe`) for controlled binary fixtures. Import as
  `from bin_util import ...` (pytest puts the test directory on `sys.path`).

## Typer behavior in tests

1. **Options after positionals are fine.** The composed app accepts
   `["binary", "asm", "show", "0x401000", "--json"]`
   (`tests/test_asm_extended.py`).
2. **Test CLI parsing with `CliRunner().invoke(app, [...])`.** A direct Python
   call uses function defaults verbatim: an omitted `typer.Option(...)`
   parameter receives a truthy `OptionInfo`, breaking presence checks and path
   conversion.
   - Callbacks unit tests invoke directly must guard every new option with
     `option_default(x, None)` from `rebrew.cli` (see `init.py`).
   - Closures that re-enter a callback (for example the watch-mode `_retest`
     nested in `matching/cli.py`) must forward every CLI param explicitly; a
     missing one leaks as a truthy `OptionInfo`.
3. **Console capture follows the selected stream.** The shared `rebrew.utils`
   console resolves the current stderr at write time, so `capsys` and
   `CliRunner` capture it; an explicit `file=` fixes another destination.
   Inspect `result.stdout` for JSON results, `result.stderr` for structured
   errors; `result.output` combines streams.
4. **`typer.Exit` carries no message.** When testing `error_exit`, assert on
   the diagnostic in `result.stderr` or `result.output`.

## Metadata / tomlkit gotchas

- `rebrew-functions.toml` keys are quoted strings: `["SERVER.0x01006364"]`.
- **tomlkit copies plain lists on assignment**: mutating a list after
  `tbl[key] = my_list` is invisible to the document. Re-assign after mutation.
- **STATUS writes/deletes are gated.** `update_field`/`remove_field` refuse
  STATUS; use `update_source_status`. Inline state in a `.c` file is not a
  source: lint reports the tag (E024); every writer goes to the store.
- Canonical metadata and report VA keys use `0x%08x`; diagnostics and some
  JSON outputs use minimal-width `0x%x`. Assert the format each command emits.
- Pass `metadata_dir=cfg.metadata_dir` to `set_binding_field`,
  `remove_binding_field`, and `_parse_annotations` in `matching/batch.py`. All
  three default to `filepath.parent`, so readers can miss the real store and
  writers can create a stray store beside a library header.
- **Compile paths search the source file's directory first.**
  `compile_to_obj` adds `source.parent`, so relative includes such as
  `#include "../../Units/..."` resolve for the real file. For a staged or
  temporary copy, pass `extra_include_dirs=[original_source_parent]`.

## Import patterns

Follow the lazy-import and layering rules in [AGENTS.md](../../AGENTS.md).

- A function-local import (`from rebrew.compiler.compile import
  compile_and_compare` inside `verify_entry`) keeps a dependency out of the
  static module graph; the cycle detector reads only module-scope imports.
  Monkeypatch the **source module** (`rebrew.compiler.compile.compile_and_compare`),
  not the importer: `monkeypatch.setattr("rebrew.verify.cli.compile_and_compare",
  ...)` fails because `rebrew.verify.cli` lacks the attribute.
- `tools/detect_cycles.py` (pre-commit hook) rejects module-scope import
  cycles; a PEP 810 `lazy import` still counts. It skips function bodies and
  `if TYPE_CHECKING:` guards.
- `tools/check_layering.py` enforces import direction. E.g. `errors` imports
  `ComponentError` under `TYPE_CHECKING` and loads it at runtime through
  `__getattr__`.
- `tools/public_surface.py` reads the public import surface from the AST (no
  package import, so no optional extra) and diffs it against a ref:
  `uv run --frozen --managed-python --python 3.15.3 --no-default-groups python tools/public_surface.py --diff <last-release-tag>`
  prints what a consumer's `from rebrew.x import y` loses. A removed or
  reshaped name needs a `**Breaking:**` entry naming it; see "Versioning and
  releases" in [`CONTRIBUTING.md`](../../CONTRIBUTING.md) and
  `tests/test_public_surface.py`.

## Registry snapshots

Every component registry (`rebrew.registry` entry-point groups: toolchains,
decompiler backends, GA mutations, flag sets, library presets, metadata
backends, detection tables, MSVC version tables, binary loaders, cache
backends, discoverers) is discovered at import (metadata backends at first
use) and republished **as a whole** by its `refresh_*` function. A reader
needing two tables from one refresh must take them from the same generation:

- `rebrew.compiler.toolchain.registry_snapshot()`: the registry and its origins
- `rebrew.toolchain_detect.detection_tables()`: the four detection tables
- `rebrew.decompiler.fetch_decompilation`: reads both under `_BACKEND_REFRESH_LOCK`

- A module-level `from rebrew.compiler.toolchain import TOOLCHAINS` keeps the
  imported generation for the importer's life; a function-local import, for
  that call.
- Use a snapshot accessor when one refresh publishes several tables.
  `cmake-toolchain` reads the linker-era and Rich-build tables from one
  generation; a refresh between separate reads could write `12.00` for a
  profile whose build number was in the other generation.
- Build every value before rebinding, then publish under the module's lock.
  Rebind published maps so concurrent readers see one generation.

Refresh builds from packaged definitions, never the previous merged table:
removing a plugin removes its contributions and restores overridden defaults.
Public refresh results and snapshots copy mutable containers, including nested
tuning data; neither provider-owned dictionaries nor returned snapshots may
mutate a published generation. Discovery captures its provider map once per
strategy run, so a refresh cannot swap providers mid-run.

`registry.refresh_all()` re-runs every group under one lock and returns
`{group: count}`, keyed without the `rebrew.` prefix. CLI command groups
(`rebrew.commands`, `rebrew.multicommands`) are not refreshed: the umbrella
app mounts them once, and a second mount could not restore that generation.
The composite lock serializes refresh calls; reads across groups can observe
different generations. Group snapshots guarantee consistency only within their
owning group.

A test installing a fake entry point must use the refresh as its inverse:
re-register without the entry point and assert the contribution left
(`TestDetectionTablesSnapshot`). The autouse `_isolate_registry_state` fixture
in `tests/test_registry.py` restores published globals around every test in
that module.

## Toolchain-dependent tests

- Matching helper and CLI tests can stub compile dependencies. Toolchain
  round-trip tests run the real compile and comparison when the required image
  is available and skip otherwise.
- `make setup` (`uv sync --locked --group dev --all-extras --group similarity --group m2c`)
  installs `rebrew[prove]` for real angr tests and the m2c decompiler CI's test
  job uses. Keep ordinary discovery, matching and decompilation independent of
  this extra; gate angr tests on its availability. Proof tests can inject
  states through `_run_simulation` to exercise `_compare_state_pairs` without
  executing a binary.
- The FLIRT pipeline (`src/rebrew/library/flirt.py`,
  `src/rebrew/library/gen_flirt_pat.py`) needs real `.sig`/`.pat` files and
  COFF `.lib` archives; `tests/bin_util.py` covers COFF parsing without MSVC,
  and `tests/test_property_parsers.py` fuzzes the round-trip `.obj` extraction
  helpers (`_extract_string_symbols`, `_extract_local_labels`) with valid and
  malformed objects.

## Validation commands

Prerequisites (nasm, bun, cc/pkg-config/json-c, sibling `../resembl` at tag
`v9.0.0`, and the rest) and each gate's behavior without them:
[CONTRIBUTING.md](../../CONTRIBUTING.md#bootstrap-clean-clone). `make doctor`
reports them; `make help` lists contributor targets. Notes found only here:

```bash
make setup  # installs pre-push hooks for make test-all and make idempotency-check
make test-one T=tests/test_annotation_roundtrip.py  # edit-test loop: one file/nodeid (T=, FLAGS="-k ..." to narrow; quotes required)
make test-failed  # rerun only the failures recorded by the last make test/test-one run
make lint   # ruff check . + ruff format --check (make format for the formatter, make fix for auto-fixable findings incl. biome-format)
make biome-check  # biome check on dashboard JS (make biome-format writes; make biome installs the pin)
make types   # runs ty check over the [tool.ty.src] include paths in pyproject.toml; a ty warning fails it
make check  # pre-commit hooks with consistent terminal settings
make all    # lint, types, audit, coverage floor (full test suite under slipcover), generated-surface and layering checks, shipped-C gates, cli-contract; make pr-check adds hooks, platforms, package gates (clean tree only; uncommitted: make all)
```

## Performance notes (GA scoring hot loop)

The `score_candidate` profile, target precomputation contract
(`TestPrecomputedTarget`) and rejected vectorization experiment:
[performance notes](../PERFORMANCE.md#ga-scoring-hot-loop-score_candidate).

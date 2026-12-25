"""Packaged CLI components and their static domain membership.

Domain apps use the same CliComponent activation as the umbrella. Each domain
is composed on first access of its ``<domain>_app`` attribute and then holds
its context and scope for the app lifetime; retiring the umbrella mount
removes the whole domain without changing another component's registrations.
"""

from __future__ import annotations

import threading
lazy import importlib
lazy import typing

lazy import typer

from rebrew.app.plugin import CliComponent, Panel
lazy from rebrew.app.plugin import (
    CLI_SERVICE,
    CONSOLE_SERVICE,
    CoeffectScope,
    Context,
    activate,
)
lazy from rebrew.cli import console

DOMAIN_COMPONENTS: dict[str, tuple[CliComponent, ...]] = {
    "source": (
        CliComponent(
            name="consolidate",
            module="rebrew.source.consolidate",
            help="Fold source evidence into the format-3 function metadata store.",
            panel="",
        ),
        CliComponent(
            name="organize",
            module="rebrew.source.organize",
            is_group=True,
            help="Review target providers, TU contexts and native orders before reorganizing source.",
            panel="",
        ),
        CliComponent(
            name="units",
            module="rebrew.source.units",
            help="Inventory native source-path strings and bounded direct references.",
            panel="",
        ),
        CliComponent(
            name="findings",
            module="rebrew.findings",
            help="Find prior documented findings mentioning a native address or address range.",
            panel="",
        ),
        CliComponent(
            name="binding",
            module="rebrew.source.binding",
            is_group=True,
            help="Review and change source bindings while retaining native inventory and evidence.",
            panel="",
        ),
        CliComponent(
            name="anchors",
            module="rebrew.source.anchors",
            help="Materialize ADDRESS anchors for existing canonical function bindings.",
            panel="",
        ),
        CliComponent(
            name="register",
            module="rebrew.source.register",
            help="Register address-only source bindings, or a support file purpose, in metadata.",
            panel="",
        ),
        CliComponent(
            name="rename",
            module="rebrew.source.rename",
            help="Rename a function, global, type or struct member and update every reference.",
            panel="",
        ),
        CliComponent(
            name="rename-batch",
            module="rebrew.source.rename_batch",
            help="Run a list of renames in one process, each line one `rebrew source rename`.",
            panel="",
        ),
        CliComponent(
            name="fix",
            module="rebrew.c_syntax.fixup",
            help="Make raw decompiler output compilable (DecBench-style fixup).",
            panel="",
        ),
        CliComponent(
            name="inline-strings",
            module="rebrew.source.inline_strings",
            help='Inline string-literal globals from the reference binary: s_<hint>_<ADDR> placeholders and g_<hex> externs bound to storage_kind = "literal" data rows.',
            panel="",
        ),
        CliComponent(
            name="document-unmatched",
            module="rebrew.document_unmatched",
            help="Document unmatched functions as STUB skeletons + blockers.",
            panel="",
        ),
        CliComponent(
            name="graph",
            module="rebrew.depgraph",
            help="Generate function dependency graph from reversed .c files.",
            panel="",
        ),
        CliComponent(
            name="security",
            module="rebrew.security_scan",
            help="Scan C sources for unsafe API use (unbounded copies, format strings, command execution).",
            panel="",
        ),
        CliComponent(
            name="split",
            module="rebrew.source.split",
            help="Split multi-function C files into single-function files.",
            panel="",
        ),
        CliComponent(
            name="merge",
            module="rebrew.source.merge",
            help="Merge single-function C files into one multi-function file.",
            panel="",
        ),
        CliComponent(
            name="import-related",
            module="rebrew.cross_import.cli",
            help="Import matched functions from another target (same code, different VAs).",
            panel="",
        ),
        CliComponent(
            name="import-splat",
            module="rebrew.buildsys.splat_config",
            help="Seed a Rebrew project from splat YAML: names, layout, and metadata.",
            panel="",
        ),
        CliComponent(
            name="rehome",
            module="rebrew.source.rehome",
            help="Point function and data rows at the source file that now defines them.",
            panel="",
        ),
        CliComponent(
            name="symbolize",
            module="rebrew.c_syntax.symbolize_cli",
            help="Rewrite raw (T *) 0xVA casts to the data symbols the reference relocates.",
            panel="",
        ),
        CliComponent(
            name="document-assembly",
            module="rebrew.document_assembly",
            help="Record target-scoped original assembly evidence for a named C definition.",
            panel="",
        ),
        CliComponent(
            name="clear-cflags",
            module="rebrew.source.cflags",
            help="Clear a saved per-function compiler flag override.",
            panel="",
        ),
        CliComponent(
            name="drop-dead-casts",
            module="rebrew.source.dead_casts",
            help="Review redundant C casts across configured targets.",
            panel="",
        ),
        CliComponent(
            name="check-symbol-rewrites",
            module="rebrew.source.check_symbol_rewrites",
            attr="main",
            help="Check new symbol uses against an actual base and current compile for each target.",
            panel="",
            epilog=(
                "[bold]Examples:[/bold]\n\n"
                "  rebrew source check-symbol-rewrites --base HEAD --file src/unit.c --json\n\n"
                "  rebrew source check-symbol-rewrites --offset 20 --limit 10 --json"
            ),
        ),
        CliComponent(
            name="check-readability",
            module="rebrew.source.readability_cli",
            help="Check changed C lines for duplicate declarations and evidenced raw addresses.",
            panel="",
        ),
        CliComponent(
            name="review-fixes",
            module="rebrew.source.review_fixes",
            help="Review external fixes and require native verification to apply them.",
            panel="",
        ),
        CliComponent(
            name="simplify",
            module="rebrew.source.dead_casts",
            attr="simplify",
            help="Simplify typed C expressions with native verification on apply.",
            panel="",
            epilog="[bold]Examples:[/bold]\n\n  rebrew source simplify src/unit.c --dry-run --json",
        ),
    ),
    "types": (
        CliComponent(
            name="recover",
            module="rebrew.c_syntax.struct_recover",
            help="Recover struct definitions from decompiler output.",
            panel="",
        ),
    ),
    "build": (
        CliComponent(
            name="anchors",
            module="rebrew.buildsys.link_anchors",
            help="Generate VA-ordered native function anchors and explicitly selected data anchors.",
            panel="",
        ),
        CliComponent(
            name="delphi",
            module="rebrew.buildsys.delphi",
            help="Compile a complete Delphi 1.0 Pascal program through its Docker image.",
            panel="",
        ),
        CliComponent(
            name="postlink",
            module="rebrew.buildsys.postlink",
            help="Normalize a built binary's layout onto a reference (post-link fixes).",
            panel="",
        ),
        CliComponent(
            name="layout",
            module="rebrew.buildsys.gen_layout",
            help="Generate linker-script scaffolding (def, layout manifest, IAT seed, data restore).",
            panel="",
        ),
        CliComponent(
            name="cmake-toolchain",
            module="rebrew.buildsys.cmake_tc",
            help="Write a CMake toolchain file that drives a docker toolchain via rebrew.",
            panel="",
        ),
        CliComponent(
            name="driver",
            module="rebrew.buildsys.cmake_tc",
            attr="driver_main",
            help="Run a CMake tool: rebrew build driver <cl|link|lib|rc> -- <arguments>.",
            panel="",
            epilog=(
                "[bold]Examples:[/bold]\n\n"
                "  rebrew build driver cl -- /c src/f.c /Fooutput/f.obj\n\n"
                "Arguments after -- go unchanged to the selected build tool."
            ),
        ),
        CliComponent(
            name="warm-sessions",
            module="rebrew.buildsys.cmake_tc",
            attr="warm_sessions_main",
            help="Run a build command with warm Wine sessions for its unshare tool runs.",
            panel="",
            epilog=(
                "[bold]Examples:[/bold]\n\n"
                "  rebrew build warm-sessions -- cmake --build build --parallel 8\n\n"
                "  rebrew build warm-sessions --workers 4 -- make -C build -j4\n\n"
                "Exits with the command's status. Without this wrapper each tool run boots its own session."
            ),
        ),
        CliComponent(
            name="objdiff-driver",
            module="rebrew.buildsys.objdiff",
            attr="build_main",
            help="Rebuild an objdiff base object using its source's toolchain and flags.",
            panel="",
            epilog=(
                "[bold]Examples:[/bold]\n\n"
                "  rebrew build objdiff-driver server src/SERVER/f.obj\n\n"
                "  rebrew build objdiff-driver server src/SERVER/f.obj --json\n\n"
                "Invoked by generated objdiff configuration; rebuilds the base object."
            ),
        ),
        CliComponent(
            name="cmake-flags",
            module="rebrew.buildsys.cmake_flags",
            help="Emit the per-file CFLAGS a CMake build must compile with.",
            panel="",
        ),
        CliComponent(
            name="cmake-sources",
            module="rebrew.buildsys.cmake_sources",
            help="Emit the per-target source list a CMake build must compile.",
            panel="",
        ),
        CliComponent(
            name="check",
            module="rebrew.buildsys.check",
            help="Check that build/ still holds what CMake generated (hand-edit drift).",
            panel="",
        ),
        CliComponent(
            name="order-sources",
            module="rebrew.source.order",
            help="Order source files by their first function's original VA (position-aligned .text).",
            panel="",
        ),
        CliComponent(
            name="calibrate-bss",
            module="rebrew.data.calibrate_bss",
            help="Calibrate a BSS tail pad so the raw link's .data VirtualSize matches the reference.",
            panel="",
        ),
        CliComponent(
            name="link-stubs",
            module="rebrew.buildsys.gen_link_stubs",
            help="Generate a link_stubs.c-style BSS placeholder TU from the data metadata.",
            panel="",
        ),
        CliComponent(
            name="symbol-stubs",
            module="rebrew.buildsys.gen_stubs",
            help="Generate a stub TU for unresolved linker symbols (LNK2001/LNK2019, TLINK32).",
            panel="",
        ),
        CliComponent(
            name="check-data-placement",
            module="rebrew.verify.placement",
            help="Compare .data symbol VAs of the current build against the data metadata.",
            panel="",
        ),
        CliComponent(
            name="check-text-placement",
            module="rebrew.text_audit",
            help="Compare .text function VAs of the current build against metadata addresses.",
            panel="",
        ),
        CliComponent(
            name="sweep-link-flags",
            module="rebrew.buildsys.link_sweep",
            help="Sweep LINK options to reproduce the reference PE header.",
            panel="",
        ),
        CliComponent(
            name="link-order",
            module="rebrew.buildsys.link_order",
            help="Enforce VA-ordered sources into CMakeLists.txt SOURCES (drift gate).",
            panel="",
        ),
        CliComponent(
            name="check-exports",
            module="rebrew.verify.exports",
            help="Verify the recompiled binary's export table matches the original target.",
            panel="",
        ),
        CliComponent(
            name="round-trip",
            module="rebrew.matching.round_trip",
            help="Splice every matched function back into the target PE and verify byte equality.",
            panel="",
        ),
        CliComponent(
            name="residue",
            module="rebrew.buildsys.residue",
            help="Compare input and postlink image bytes with the reference.",
            panel="",
        ),
        CliComponent(
            name="layout-map",
            module="rebrew.buildsys.layout_map",
            help="Dump reference-side layout measurements (sections, gaps, IAT, exports).",
            panel="",
        ),
        CliComponent(
            name="check-tu-data",
            module="rebrew.data.tu_check",
            help="Flag linked objects whose .data/.rdata breaks the MSVC6 one-TU shape.",
            panel="",
        ),
        CliComponent(
            name="wine-load",
            module="rebrew.buildsys.artifact_checks",
            attr="wine_load",
            help="Load a trusted PE DLL under Wine and resolve named exports.",
            panel="",
            epilog="[bold]Examples:[/bold]\n\n  rebrew build wine-load build/server.dll Init Exit",
        ),
        CliComponent(
            name="link-providers",
            module="rebrew.buildsys.artifact_checks",
            attr="link_providers",
            help="Report providers named in an MSVC link map.",
            panel="",
            epilog="[bold]Examples:[/bold]\n\n  rebrew build link-providers build/server.map --symbol _Init --json",
        ),
        CliComponent(
            name="compare-objects",
            module="rebrew.buildsys.artifact_checks",
            attr="compare_objects",
            help="Compare COFF objects at the same relative path across two build directories.",
            panel="",
            epilog="[bold]Examples:[/bold]\n\n  rebrew build compare-objects build/old build/new --json",
        ),
    ),
    "diagnose": (
        CliComponent(
            name="stack",
            module="rebrew.compare.stack_cmp",
            help="Compare the stack frame of a compiled function against the target binary.",
            panel="",
        ),
        CliComponent(
            name="drift",
            module="rebrew.compare.drift_cli",
            help="Localize where compiled bytes drift from the reference, from branch targets.",
            panel="",
        ),
        CliComponent(
            name="config",
            module="rebrew.diagnose",
            help="Explain why a function compiles with its toolchain+flags (resolution trace).",
            panel="",
        ),
        CliComponent(
            name="probe",
            module="rebrew.matching.probe",
            help="Measure one function against the reference without writing metadata.",
            panel="",
        ),
        CliComponent(
            name="near",
            module="rebrew.compare.near_diag",
            help="Classify why a NEAR_MATCHING function does not byte-match.",
            panel="",
        ),
        CliComponent(
            name="gap",
            module="rebrew.compare.gap_trace",
            help="Trace length-gap drift between object and reference instruction streams.",
            panel="",
        ),
    ),
    "binary": (
        CliComponent(
            name="score",
            module="rebrew.binary.score",
            help="Report same-offset byte agreement between the reference and a built image.",
            panel="",
        ),
        CliComponent(
            name="ne-compare",
            module="rebrew.binary.ne_compare",
            help="Compare NE file/segment bytes and report separate content overlap.",
            panel="",
        ),
        CliComponent(
            name="forms",
            module="rebrew.binary.forms",
            help="Decode Delphi 1 form streams and verify lossless re-encoding.",
            panel="",
        ),
        CliComponent(
            name="asm",
            module="rebrew.binary.asm",
            help="Inspect function assembly and export single or batch reconstruction artifacts.",
            panel="",
            is_group=True,
        ),
        CliComponent(
            name="switches",
            module="rebrew.binary.switch",
            help="Decode jump-table switch dispatches in a function (case → handler map).",
            panel="",
        ),
        CliComponent(
            name="pdb",
            module="rebrew.binary.pdb_info",
            help="Extract compiler version, flags, and function names from a PDB.",
            panel="",
            is_group=True,
        ),
        CliComponent(
            name="elf-cpp",
            module="rebrew.binary.elf_cpp",
            help="Extract C++ RTTI, vtables, Qt 4 QMetaObject, STT_FILE TUs, and DWARF metadata from ELF binaries.",
            panel="",
            is_group=True,
        ),
        CliComponent(
            name="repair-extents",
            module="rebrew.binary.inventory_repair",
            help="Repair native inventory extents or explicitly admit reviewed missing entries.",
            panel="",
        ),
        CliComponent(
            name="functions",
            module="rebrew.binary.discover",
            help="Enumerate functions: rizin aaa/aap + capstone sweep, sizes validated.",
            panel="",
        ),
        CliComponent(
            name="unpack-lzexe",
            module="rebrew.binary.lzexe",
            help="Unpack an LZEXE 0.90/0.91 compressed DOS executable.",
            panel="",
        ),
        CliComponent(
            name="imports",
            module="rebrew.binary.imports",
            help="List import-table symbols (PE IAT, ELF dynamic imports, or 16-bit NE modules) and detect import stubs.",
            panel="",
            is_group=True,
        ),
        CliComponent(
            name="fingerprints",
            module="rebrew.binary.fingerprints",
            help="Fingerprint a binary: file hashes, imphash, export hash, Rich-header hash, section entropy.",
            panel="",
        ),
        CliComponent(
            name="pe",
            module="rebrew.binary.pe_info",
            help="Dump PE metadata: identity, sections, security flags, loader directories, version info, debug, Rich header.",
            panel="",
        ),
        CliComponent(
            name="crypto",
            module="rebrew.binary.crypto_scan",
            help="Detect crypto in a binary: constant tables, crypto imports, and function names.",
            panel="",
        ),
        CliComponent(
            name="strings",
            module="rebrew.binary.strings",
            help="Extract strings from a binary, optionally with cross-references.",
            panel="",
        ),
        CliComponent(
            name="xrefs",
            module="rebrew.binary.xrefs",
            help="Show cross-references to a target address.",
            panel="",
        ),
        CliComponent(
            name="function",
            module="rebrew.binary.describe",
            help="Per-function recon dossier: callers, callees, strings, globals, imports.",
            panel="",
        ),
        CliComponent(
            name="analyze",
            module="rebrew.binary.analyze",
            help="One-shot intelligence dossier for a target binary.",
            panel="",
        ),
        CliComponent(
            name="extract",
            module="rebrew.binary.extract",
            help="Extract and disassemble functions from the target binary.",
            panel="",
            is_group=True,
        ),
        CliComponent(
            name="resource",
            module="rebrew.binary.resource",
            help="Compare / extract PE resource (.rsrc) sections.",
            panel="",
            is_group=True,
        ),
        CliComponent(
            name="relocs",
            module="rebrew.compare.reloc_diff",
            help="Compare PE base relocation sites of the reference and a built image.",
            panel="",
        ),
        CliComponent(
            name="preview-extents",
            module="rebrew.binary.inventory_repair",
            attr="preview_extents",
            help="Preview native inventory differences backed by stored byte verdicts.",
            panel="",
            epilog=(
                "[bold]Examples:[/bold]\n\n"
                "  rebrew binary preview-extents --json\n\n"
                "  rebrew binary preview-extents --offset 20 --limit 10 --json"
            ),
        ),
    ),
    "library": (
        CliComponent(
            name="crt-match",
            module="rebrew.library.crt_match",
            help="CRT source cross-reference matcher.",
            panel="",
            epilog=(
                "[bold]Examples:[/bold]\n\n"
                "  rebrew library crt-match 0x10006c00\n\n"
                "  rebrew library crt-match --all\n\n"
                "  rebrew library crt-match --index --offset 20 --limit 10 --json"
            ),
        ),
        CliComponent(
            name="presence",
            module="rebrew.library.presence",
            help="Locate one COFF object's function bodies in the reference binary and report present/absent per symbol.",
            panel="",
        ),
        CliComponent(
            name="match",
            module="rebrew.library.match",
            help="Byte-compare reversed functions against linked static libraries (.lib/.a). Flags code the linker supplies, so it is not worth reversing.",
            panel="",
        ),
        CliComponent(
            name="scan-signatures",
            module="rebrew.library.flirt",
            help="FLIRT signature scanner for binaries.",
            panel="",
        ),
        CliComponent(
            name="init-signatures",
            module="rebrew.library.flirt",
            attr="init_signatures",
            help="Copy shared signatures into flirt_sigs/ and replace withdrawn stock copies.",
            panel="",
            epilog=(
                "[bold]Examples:[/bold]\n\n"
                "  rebrew library init-signatures\n\n"
                "  rebrew library init-signatures --matched-only --json\n\n"
                "Requires a shared signature directory; existing project files are retained."
            ),
        ),
        CliComponent(
            name="identify",
            module="rebrew.library.identify",
            help="Identify library functions (FLIRT + imports + CRT) into library_*.h.",
            panel="",
        ),
        CliComponent(
            name="signatures",
            module="rebrew.library.gen_flirt_pat",
            help="Generate FLIRT .pat files from COFF .lib and ELF .a archives.",
            panel="",
        ),
        CliComponent(
            name="inspect",
            module="rebrew.library.inspect",
            help="List OMF modules or COFF archive members: sections (size, alignment, COMDAT), defined, COMMON, and undefined symbols, and short import members.",
            panel="",
        ),
        CliComponent(
            name="vendor",
            module="rebrew.library.vendor",
            help="Check or regenerate vendored sources from pristine files plus ordered patches.",
            panel="",
        ),
    ),
    "coverage": (
        CliComponent(
            name="import-history",
            module="rebrew.coverage.history",
            help="Import status history from portable snapshots without changing verdicts.",
            panel="",
        ),
        CliComponent(
            name="report",
            module="rebrew.coverage.report",
            help="Generate a static HTML documentation site for a decomp project.",
            panel="",
        ),
        CliComponent(
            name="export",
            module="rebrew.coverage.build_db",
            help="Export portable coverage snapshots for offline viewing.",
            panel="",
        ),
        CliComponent(
            name="serve",
            module="rebrew.coverage.dashboard",
            help="Serve a read-only dashboard from live project metadata or portable snapshots.",
            panel="",
        ),
        CliComponent(
            name="catalog",
            module="rebrew.catalog.cli",
            help="Validate source bindings and summarize function catalog and coverage data.",
            panel="",
        ),
        CliComponent(
            name="progress-svg",
            module="rebrew.coverage.progress_svg",
            attr="main",
            help="Render an SVG from canonical status JSON.",
            panel="",
            epilog="[bold]Examples:[/bold]\n\n  rebrew coverage progress-svg status.json --mode map --output map.svg",
        ),
    ),
    "match": (
        CliComponent(
            name="solutions",
            module="rebrew.matching.solutions_db",
            help="Query the GA solutions database (winning fingerprints + run history).",
            panel="",
        ),
        CliComponent(
            name="partitions",
            module="rebrew.source.merge_sweep",
            help="Deterministic TU-partition search over cu-map clusters.",
            panel="",
        ),
        CliComponent(
            name="climb",
            module="rebrew.matching.climb",
            help="Deterministic single-statement hill-climb for one function.",
            panel="",
        ),
        CliComponent(
            name="qualifiers",
            module="rebrew.matching.qual_sweep",
            help="Sweep declaration qualifiers over one function, keeping winners.",
            panel="",
        ),
    ),
    "binsync": (
        CliComponent(
            name="export",
            module="rebrew.binsync.export",
            help="Export Rebrew symbols and types to a BinSync state directory.",
            panel="",
        ),
        CliComponent(
            name="import",
            module="rebrew.binsync.importer",
            help="Import a BinSync state directory into rebrew metadata.",
            panel="",
        ),
    ),
    "similarity": (
        CliComponent(
            name="function",
            module="rebrew.compare.similar",
            help="Find structurally similar functions in the target binary.",
            panel="",
        ),
        CliComponent(
            name="binary",
            module="rebrew.binary.similarity",
            help="Whole-binary structural similarity between the target and another binary.",
            panel="",
        ),
    ),
    "dev": (
        CliComponent(
            name="refactor",
            module="rebrew.source.refactor",
            help="Analyze the rebrew source tree and suggest refactoring opportunities.",
            panel="",
        ),
    ),
    "export": (
        CliComponent(
            name="symbols",
            module="rebrew.symbol_addrs",
            help="Export metadata symbols as a splat-style symbol_addrs file.",
            panel="",
        ),
        CliComponent(
            name="pdb",
            module="rebrew.binary.pdb_export",
            help="Write a synthetic PDB for the target binary from rebrew's symbols.",
            panel="",
        ),
        CliComponent(
            name="context",
            module="rebrew.context",
            help="Emit a universal C context file (types + signatures) for decompiler backends.",
            panel="",
        ),
        CliComponent(
            name="objdiff",
            module="rebrew.buildsys.objdiff",
            help="Generate an objdiff project (target objects + objdiff.json) for GUI diffing.",
            panel="",
        ),
        CliComponent(
            name="decompme",
            module="rebrew.decompme",
            help="Upload a function to decomp.me as a collaborative scratch.",
            panel="",
        ),
    ),
}

_DOMAIN_SCOPES: dict[str, tuple[Context, CoeffectScope]] = {}

#: Serializes first composition of each ``<domain>_app``; otherwise two
#: threads racing first access compose separate apps/scopes and the later
#: store replaces the earlier scope while a caller holds the orphaned app.
#: Held across check, compose, and publish. RLock: composition imports
#: command modules, and one asking for another domain app on the same
#: thread would self-deadlock.
_DOMAIN_APP_LOCK = threading.RLock()

_DOMAIN_GUIDANCE = {
    "source": (
        "Organize, import, and inspect C sources.",
        "rebrew source rename 0x401000 UpdatePlayer --dry-run",
    ),
    "build": (
        "Generate build inputs and inspect linked artifacts.",
        "rebrew build cmake-toolchain --toolchain msvc-6.0 --output cmake/",
    ),
    "diagnose": (
        "Explain compiler configuration and locate byte mismatches.",
        "rebrew diagnose config src/game/f.c --json",
    ),
    "binary": (
        "Inspect binaries and extract functions or resources.",
        "rebrew binary pe original/game.exe --json",
    ),
    "coverage": (
        "View live project coverage, export portable snapshots, and serve reports.",
        "rebrew coverage serve",
    ),
    "similarity": (
        "Compare function structure within or between binaries.",
        "rebrew similarity function 0x401000 --limit 10 --json",
    ),
    "export": (
        "Generate exchange artifacts or upload a decomp.me scratch.",
        "rebrew export symbols --csv --output symbols.csv",
    ),
    "dev": (
        "Inspect the Python repository for contributor maintenance.",
        "rebrew dev refactor --repository . --json",
    ),
}


def _domain_app(name: str, *, base: typer.Typer | None = None) -> typer.Typer:
    """Compose one declared domain through the ordinary component loader.

    The scope publish runs under ``_DOMAIN_APP_LOCK``: check, compose, and
    publish are one section, so a concurrent direct call cannot race a first
    access, overwrite ``_DOMAIN_SCOPES``, and orphan the earlier fiber.
    """
    guidance = _DOMAIN_GUIDANCE.get(
        name, (f"{name.capitalize()} operations.", f"rebrew {name} --help")
    )
    # RLock: __getattr__ already holds it across this call, so a direct
    # call composes under the same lock instead of publishing unlocked.
    with _DOMAIN_APP_LOCK:
        existing = _DOMAIN_SCOPES.get(name)
        if existing is not None:
            return existing[0].resolve(CLI_SERVICE)
        app = (
            base
            if base is not None
            else typer.Typer(
                help=guidance[0],
                rich_markup_mode="rich",
                epilog=(
                    f"[bold]Examples:[/bold]\n\n  {guidance[1]}\n\n"
                    f"Use rebrew {name} <operation> --help for inputs and examples."
                ),
            )
        )
        ctx = Context()
        ctx.provide(CLI_SERVICE, app)
        ctx.provide(CONSOLE_SERVICE, console)
        _DOMAIN_SCOPES[name] = (ctx, activate(DOMAIN_COMPONENTS[name], ctx))
        return app


#: Domains whose app starts from a module's own Typer app instead of a fresh one.
_DOMAIN_BASES = {
    "types": "rebrew.c_syntax.types_cli",
    "library": "rebrew.library.cli",
    "match": "rebrew.matching.cli",
    "binsync": "rebrew.binsync.cli",
}


_DOMAIN_SUBCOMMAND_INDEX: dict[str, dict[str, CliComponent]] | None = None


def _domain_subcommand_map(domain: str) -> dict[str, CliComponent] | None:
    global _DOMAIN_SUBCOMMAND_INDEX
    idx = _DOMAIN_SUBCOMMAND_INDEX
    if idx is None:
        with _DOMAIN_APP_LOCK:
            idx = _DOMAIN_SUBCOMMAND_INDEX
            if idx is None:
                idx = {
                    dom: {comp.name: comp for comp in comps}
                    for dom, comps in DOMAIN_COMPONENTS.items()
                }
                _DOMAIN_SUBCOMMAND_INDEX = idx
    return idx.get(domain)


def domain_subcommand(domain: str, name: str) -> CliComponent | None:
    """Return subcommand *name* for pure domain *domain*, or ``None`` if not single-mountable."""
    if domain in _DOMAIN_BASES:
        return None
    submap = _domain_subcommand_map(domain)
    return submap.get(name) if submap is not None else None


def is_domain_subcommand(domain: str, name: str) -> bool:
    """Whether *name* is a declared subcommand of *domain*."""
    submap = _domain_subcommand_map(domain)
    return name in submap if submap is not None else False


def single_domain_app(
    name: str, subcommand: CliComponent
) -> tuple[typer.Typer, tuple[Context, CoeffectScope]]:
    """Compose pure domain *name* with only *subcommand* activated."""
    guidance = _DOMAIN_GUIDANCE.get(
        name, (f"{name.capitalize()} operations.", f"rebrew {name} --help")
    )
    domain_app = typer.Typer(
        help=guidance[0],
        rich_markup_mode="rich",
        epilog=f"[bold]Examples:[/bold]\n\n  {guidance[1]}\n\nUse rebrew {name} <operation> --help for inputs and examples.",
    )
    ctx = Context()
    ctx.provide(CLI_SERVICE, domain_app)
    ctx.provide(CONSOLE_SERVICE, console)
    return domain_app, (ctx, activate([subcommand], ctx))


def __getattr__(name: str) -> typer.Typer:
    """``<domain>_app``, composed on first access and kept for the process.

    The umbrella mounts each domain through ``attr="<domain>_app"``; composing
    on access means a run that mounts one command imports no other domain.
    """
    domain = name.removesuffix("_app")
    if domain == name or domain not in DOMAIN_COMPONENTS:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    with _DOMAIN_APP_LOCK:
        cached = globals().get(name)
        if cached is not None:
            return typing.cast("typer.Typer", cached)
        base = _DOMAIN_BASES.get(domain)
        app = _domain_app(domain, base=importlib.import_module(base).app if base else None)
        globals()[name] = app
        return app


BUILTIN_COMPONENTS: tuple[CliComponent, ...] = (
    CliComponent(
        name="test",
        module="rebrew.verify.test",
        help="Compile-and-compare for reversed functions (auto-updates STATUS by default).",
        panel=Panel.DEVELOPMENT,
    ),
    CliComponent(
        name="verify",
        module="rebrew.verify.cli",
        help="Rebrew verification pipeline: compile each .c and verify bytes match.",
        panel=Panel.DEVELOPMENT,
    ),
    CliComponent(
        name="skeleton",
        module="rebrew.skeleton",
        help="Generate .c skeleton files for uncovered functions in the target binary.",
        panel=Panel.DEVELOPMENT,
    ),
    CliComponent(
        name="sync",
        module="rebrew.ghidra.cli",
        help="Exchange metadata with Ghidra through BinSync and perform structural operations.",
        panel=Panel.EXPORT_SYNC,
        is_group=True,
    ),
    CliComponent(
        name="lint",
        module="rebrew.lint",
        help="Check C source bindings, metadata, and project conventions.",
        panel=Panel.DEVELOPMENT,
    ),
    CliComponent(
        name="decompile",
        module="rebrew.c_syntax.name_decomp",
        help="Decompile a function, optionally applying known struct names.",
        panel=Panel.DEVELOPMENT,
    ),
    CliComponent(
        name="diff",
        module="rebrew.compare.diff",
        help="Compile and diff a reversed function against the target binary.",
        panel=Panel.MATCHING,
    ),
    CliComponent(
        name="init",
        module="rebrew.init",
        help="Initialize a new rebrew project directory.",
        panel=Panel.PROJECT_SETUP,
    ),
    CliComponent(
        name="intake",
        module="rebrew.intake",
        help="One-shot binary onboarding: init + detect + functions + document.",
        panel=Panel.PROJECT_SETUP,
    ),
    CliComponent(
        name="data",
        module="rebrew.data.cli",
        help="Inspect global data, edit metadata, and generate declarations and layout repairs.",
        panel=Panel.ANALYSIS,
        is_group=True,
    ),
    CliComponent(
        name="status",
        module="rebrew.status.cli",
        help="At-a-glance reversing progress overview.",
        panel=Panel.ANALYSIS,
    ),
    CliComponent(
        name="todo",
        module="rebrew.todo.cli",
        help="Prioritized actions by overall impact, then estimated effort.",
        panel=Panel.ANALYSIS,
    ),
    CliComponent(
        name="doctor",
        module="rebrew.doctor",
        help="Diagnostic checks for rebrew project health.",
        panel=Panel.PROJECT_SETUP,
    ),
    CliComponent(
        name="schema",
        module="rebrew.schema_cmd",
        help="Print the clispec 0.3 JSON document for this CLI.",
        panel=Panel.PROJECT_SETUP,
    ),
    CliComponent(
        name="ops",
        module="rebrew.ops",
        help="Serve Rebrew operations over stdin/stdout or HTTP.",
        panel=Panel.EXPORT_SYNC,
        is_group=True,
    ),
    CliComponent(
        name="prove",
        module="rebrew.matching.prove",
        help="Prove semantic equivalence of eligible functions via symbolic execution.",
        panel=Panel.MATCHING,
    ),
    CliComponent(
        name="recommend",
        module="rebrew.recommend",
        help="Deterministic project advice: TU layout, hygiene, next steps.",
        panel=Panel.ANALYSIS,
    ),
    CliComponent(
        name="blocker",
        module="rebrew.blocker",
        help="Record, inspect, and clear function blockers in dedicated metadata.",
        panel=Panel.ANALYSIS,
        is_group=True,
    ),
    CliComponent(
        name="orphans",
        module="rebrew.orphans",
        help="List or prune metadata rows without a live source binding.",
        panel=Panel.PROJECT_SETUP,
        is_group=True,
    ),
    CliComponent(
        name="types",
        module="rebrew.app.builtins",
        help="Manage types, audit contracts, reconcile headers, and check layouts.",
        panel=Panel.ANALYSIS,
        is_group=True,
        attr="types_app",
    ),
    CliComponent(
        name="metadata",
        module="rebrew.metadata_cli",
        help="Manage metadata storage and preview backend transfers.",
        panel=Panel.PROJECT_SETUP,
        is_group=True,
    ),
    CliComponent(
        name="cfg",
        module="rebrew.binary.cfg",
        help="Read and edit rebrew-project.toml programmatically.",
        panel=Panel.PROJECT_SETUP,
        is_group=True,
    ),
    CliComponent(
        name="cache",
        module="rebrew.cache_cli",
        help="Manage the compile result cache (.rebrew/compile_cache/).",
        panel=Panel.PROJECT_SETUP,
        is_group=True,
    ),
    CliComponent(
        name="skills",
        module="rebrew.skills",
        help="Discover and display agent skills bundled with rebrew.",
        panel=Panel.PROJECT_SETUP,
        is_group=True,
    ),
    CliComponent(
        name="layout",
        module="rebrew.layout.cli",
        is_group=True,
        help="Predict where the linker places code and data, and list what differs from the target.",
        panel=Panel.ANALYSIS,
    ),
    CliComponent(
        name="library",
        module="rebrew.app.builtins",
        help="Identify libraries, compare code, and manage source providers and compiler settings.",
        panel=Panel.PROJECT_SETUP,
        is_group=True,
        attr="library_app",
    ),
    CliComponent(
        name="toolchain",
        module="rebrew.toolchain_cli",
        help="Manage compiler profiles and Docker images for shipped toolchains.",
        panel=Panel.PROJECT_SETUP,
        is_group=True,
    ),
    CliComponent(
        name="binsync",
        module="rebrew.app.builtins",
        help="Synchronize Git-backed state or exchange raw BinSync artifacts.",
        panel=Panel.EXPORT_SYNC,
        is_group=True,
        attr="binsync_app",
    ),
    CliComponent(
        name="source",
        module="rebrew.app.builtins",
        attr="source_app",
        help="Organize, import, and inspect C sources.",
        panel=Panel.DEVELOPMENT,
        is_group=True,
    ),
    CliComponent(
        name="build",
        module="rebrew.app.builtins",
        attr="build_app",
        help="Generate build inputs and inspect linked artifacts.",
        panel=Panel.DEVELOPMENT,
        is_group=True,
    ),
    CliComponent(
        name="diagnose",
        module="rebrew.app.builtins",
        attr="diagnose_app",
        help="Explain compiler configuration and locate byte mismatches.",
        panel=Panel.ANALYSIS,
        is_group=True,
    ),
    CliComponent(
        name="binary",
        module="rebrew.app.builtins",
        attr="binary_app",
        help="Inspect binaries and extract functions or resources.",
        panel=Panel.ANALYSIS,
        is_group=True,
    ),
    CliComponent(
        name="coverage",
        module="rebrew.app.builtins",
        attr="coverage_app",
        help="View live project coverage, export portable snapshots, and serve reports.",
        panel=Panel.DEVELOPMENT,
        is_group=True,
    ),
    CliComponent(
        name="match",
        module="rebrew.app.builtins",
        attr="match_app",
        help="Search source mutations, compiler flags, and toolchains for byte matches.",
        panel=Panel.MATCHING,
        is_group=True,
    ),
    CliComponent(
        name="match-lib",
        module="rebrew.match_lib",
        help="Match prebuilt archives, objects, or library sources against the target binary.",
        panel=Panel.MATCHING,
    ),
    CliComponent(
        name="sync-twins",
        module="rebrew.twins",
        attr="sync_twins_main",
        help="Find 1:1 exact/reloc function twins between two targets in this project.",
        panel=Panel.MATCHING,
        epilog=(
            "[bold]Examples:[/bold]\n\n"
            "  rebrew sync-twins --from mainboard --to eboard --dry-run\n\n"
            "  rebrew sync-twins --from mainboard --to eboard --json\n\n"
            "  rebrew sync-twins --from mainboard --to eboard --apply\n"
        ),
    ),
    CliComponent(
        name="sig-build",
        module="rebrew.twins",
        attr="sig_build_main",
        help="Build a JSON signature pack of relocation-normalized hashes from archives.",
        panel=Panel.MATCHING,
        epilog=(
            "[bold]Examples:[/bold]\n\n"
            "  rebrew sig-build --archive libc_nano.a --output libc_nano.sig.json\n\n"
            "  rebrew sig-build -a libc_nano.a -a libgcc.a -o mcu.sig.json --json\n"
        ),
    ),
    CliComponent(
        name="sig-scan",
        module="rebrew.twins",
        attr="sig_scan_main",
        help="Scan a target binary against signature packs to identify LIBRARY functions.",
        panel=Panel.MATCHING,
        epilog=(
            "[bold]Examples:[/bold]\n\n"
            "  rebrew sig-scan --pack libc_nano.sig.json --dry-run\n\n"
            "  rebrew sig-scan --pack libc_nano.sig.json --apply --json\n"
        ),
    ),
    CliComponent(
        name="similarity",
        module="rebrew.app.builtins",
        attr="similarity_app",
        help="Compare function structure within or between binaries.",
        panel=Panel.ANALYSIS,
        is_group=True,
    ),
    CliComponent(
        name="dev",
        module="rebrew.app.builtins",
        attr="dev_app",
        help="Inspect the Python repository for contributor maintenance.",
        panel=Panel.DEVELOPMENT,
        is_group=True,
    ),
    CliComponent(
        name="export",
        module="rebrew.app.builtins",
        attr="export_app",
        help="Generate exchange artifacts or upload a decomp.me scratch.",
        panel=Panel.EXPORT_SYNC,
        is_group=True,
    ),
)

"""qual_sweep.py — sweep declaration qualifiers for one function.

``rebrew match climb`` moves whole statements.  Functions that converge there do
so because their residue is register *naming* rather than order: the target
keeps a loop counter in ``ebx`` where we keep it in ``edi``, the same
instruction kinds in the same sequence.  The allocator is driven by live
ranges, so the cheap way to perturb it without changing what the code does
is to add ``volatile`` to a local declaration.

This runs that idea over every declaration in a function, one at a time,
keeping only moves that improve the score.  It complements the GA's random
``mut_toggle_volatile`` (``rebrew match run``): this is the exhaustive,
deterministic, one-variable-at-a-time sweep for when the GA stalls on an
allocator wall. The candidate set is :data:`QUALIFIERS` (only
``volatile``); declarations already qualified are skipped.

Generalized from guild-rebrew's ``scripts/qualsweep.py`` (MSVC6/x86-32
campaign).  Scoring goes through ``rebrew.compiler.compile.compile_and_compare``
so flags, toolchain, and reloc masking resolve per project.
"""

from __future__ import annotations

import contextlib
import threading
lazy import re
lazy import tempfile
lazy from collections.abc import Generator
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    JOBS_HELP,
    SOURCE_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    option_default,
    require_config,
    select_annotation,
)
lazy from rebrew.c_syntax.parser import mask_msvc_syntax, parse_c_source
lazy from rebrew.compiler.compile import compile_and_compare, matched_byte_count
lazy from rebrew.compiler.overrides import resolve_compile_overrides
lazy from rebrew.compiler.temp_dirs import sweep_stale_temp_dirs
lazy from rebrew.compiler.toolchain import batch_image_admission, warm_session_scope
lazy from rebrew.matching.climb import function_span as climb_function_span
lazy from rebrew.utils import (
    SOURCE_BACKUP_DIRNAME,
    atomic_write_text,
    byte_size,
    counted,
    filename_component,
    interruptible_pool,
    read_source_text,
    source_backup,
    split_source_lines,
    truncate_text,
    try_parse_int,
    untrusted_ident,
)

app = typer.Typer(
    help="Try const, volatile and other qualifiers in one function and keep what helps.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew match qualifiers src/f.c  # Try volatile, keep winners\n\n"
        "  # Re-sweep until the result stops changing\n"
        "  rebrew match qualifiers src/f.c --rounds 5\n\n"
        "  # List declaration candidates without compiling\n"
        "  rebrew match qualifiers src/f.c --dry-run\n\n"
        "  rebrew match qualifiers src/f.c --json\n\n"
        "Exit codes: 0 sweep completed; 2 usage, config or build error; 130 interrupted; 141 output pipe closed."
    ),
)

#: (label, compiled pattern, replacement); each must keep the declaration legal and
#: the function semantically identical. Compiled once: `variants` runs per
#: declaration per round, and string patterns re-look-up the re cache each call.
QUALIFIERS: list[tuple[str, re.Pattern[str], str]] = [
    ("volatile", re.compile(r"\A(\s*)(?!(?:.*\bvolatile\b))(?=\S)", re.MULTILINE), r"\1volatile ")
]


def _strip_literals(text: str) -> str:
    """Replace string/char literal bodies with empty quotes via tree-sitter-c."""
    if '"' not in text and "'" not in text:
        return text
    tree, data = parse_c_source(text)
    spans: list[tuple[int, int, bytes]] = []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "string_literal":
            spans.append((int(node.start_byte), int(node.end_byte), b'""'))
            continue
        if node.type == "char_literal":
            spans.append((int(node.start_byte), int(node.end_byte), b"''"))
            continue
        stack.extend(node.children)
    if not spans:
        return text
    parts: list[bytes] = []
    pos = 0
    for s, e, repl in sorted(spans):
        if s < pos:
            continue
        parts.append(data[pos:s])
        parts.append(repl)
        pos = e
    parts.append(data[pos:])
    return b"".join(parts).decode("utf-8", errors="surrogateescape")


#: Bounds the per-declaration ``variants`` memo: a sweep re-derives the same
#: declaration text every round (only the accepted unit changes), and each
#: derivation re-parses it twice through tree-sitter. Keyed by the exact
#: declaration text, so a hit is the identical rewrite list.
_VARIANTS_CACHE_MAX = 512
_variants_cache: dict[str, list[tuple[str, str]]] = {}
# Guards check-then-act + eviction in ``variants``: parallel sweeps (another
# target sharing this root, or a caller pool) race the unlocked get/pop/set,
# which can pop a drained cache (KeyError), exceed the cap, or publish one
# caller's list object to every caller. Derivation stays outside the lock.
_variants_cache_lock = threading.Lock()


def variants(decl: str) -> list[tuple[str, str]]:
    """Candidate rewrites of one declaration, as (label, text).

    Pure in *decl*; memoized because a multi-round sweep re-asks for every
    unchanged declaration each round. Returns a copy: the cached list is
    shared across concurrent sweeps, so handing it out would let one
    caller's mutation corrupt every other caller's view.
    """
    with _variants_cache_lock:
        hit = _variants_cache.get(decl)
        if hit is not None:
            return list(hit)
    body = _strip_literals(decl).strip()
    out = []
    for label, pat, repl in QUALIFIERS:
        new = pat.sub(repl, decl, count=1)
        # Already qualified (or pattern miss): sub is a no-op. Skip the second
        # tree-sitter strip that would re-parse the same declaration.
        if new == decl:
            continue
        if _strip_literals(new).strip() != body:
            out.append((label, new))
    with _variants_cache_lock:
        # A peer may have published this key while we derived; keep one.
        hit = _variants_cache.get(decl)
        if hit is not None:
            return list(hit)
        while len(_variants_cache) >= _VARIANTS_CACHE_MAX:
            _variants_cache.pop(next(iter(_variants_cache)), None)
        _variants_cache[decl] = out
    return list(out)


def function_span(lines: list[str], symbol: str) -> tuple[int, int]:
    """Half-open line range of *symbol*'s definition, closing brace included.

    No definition or no matching closing brace propagates as an error.
    """
    lo, last = climb_function_span(lines, symbol)
    return lo, last + 1


def _is_decl(unit: str) -> bool:
    """True when *unit* parses as a local C variable declaration via tree-sitter-c."""
    stripped = unit.strip()
    if not stripped or not stripped.endswith(";"):
        return False
    probe = f"void __rebrew_probe(void) {{\n{mask_msvc_syntax(stripped)}\n}}"
    tree, _ = parse_c_source(probe)
    root = tree.root_node
    if root.has_error:
        return False
    fn = next((c for c in root.named_children if c.type == "function_definition"), None)
    if fn is None:
        return False
    body = fn.child_by_field_name("body")
    if body is None:
        return False
    stmts = [c for c in body.named_children if c.type != "comment"]
    return len(stmts) == 1 and stmts[0].type == "declaration"


@contextlib.contextmanager
def _restore_source_on_error(path: Path, original: str, encoding: str) -> Generator[None]:
    """Restore *path* to *original* if the body unwinds.

    The sweep writes each round's best-so-far candidate straight to the
    project ``.c``, so a ``KeyboardInterrupt`` or a toolchain failure partway
    through would otherwise leave a partially swept declaration on disk with
    no record of how it got there.
    """
    try:
        yield
    except BaseException:
        atomic_write_text(path, original, encoding=encoding)
        raise


#: Reference bytes for the function being swept, extracted once per sweep:
#: ``score_fn`` runs per candidate per round against the same target, and
#: re-extracting re-parses the binary each time. Keyed by the extraction
#: inputs plus the binary's full stat identity (``stat_identity``: mtime,
#: ctime, size, ino), so a rebuilt reference in a long-lived process misses
#: instead of serving the old bytes — a same-size rebuild that restores
#: mtime (``touch -d``/preserved timestamps) still changes ctime/ino.
#: Bounded by the cap, and a different key miss replaces the oldest.
_TARGET_BYTES_CACHE_MAX = 4
_target_bytes_cache: dict[tuple[Any, Any, int, int], bytes] = {}
# Guards check-then-act + eviction in _target_bytes_for: score_fn runs on
# pool workers, so unlocked get/pop/set races eviction and can raise
# KeyError or exceed the cap under free threading. Extraction stays outside.
_target_bytes_cache_lock = threading.Lock()


def _target_bytes_for(cfg: Any, va: int, size: int) -> bytes:
    """Reference bytes for ``(cfg.target_binary, va, size)``, extracted once."""
    binary = getattr(cfg, "target_binary", None)
    file_key: Any = None
    if binary is not None:
        # Full stat identity (mtime, ctime, size, ino), not (mtime, size)
        # alone: a same-size rebuild that restores mtime must miss, or the
        # sweep scores candidates against the previous reference bytes.
        # Unreadable binaries key on None (uncached-ish: first publish wins
        # per key, extraction re-runs on any readable identity change).
        try:
            from rebrew.utils import stat_identity

            file_key = stat_identity(Path(binary))
            if file_key == (0, 0, 0, 0):
                file_key = None
        except OSError, TypeError, ValueError:
            file_key = None
    key: tuple[Any, Any, int, int] = (binary, file_key, va, size)
    with _target_bytes_cache_lock:
        hit = _target_bytes_cache.get(key)
    if hit is not None:
        return hit
    from rebrew.formats.binary_loader import extract_raw_bytes

    data = extract_raw_bytes(cfg.target_binary, va, size)
    with _target_bytes_cache_lock:
        # A peer may have published this key while we extracted; keep one.
        if key not in _target_bytes_cache:
            while len(_target_bytes_cache) >= _TARGET_BYTES_CACHE_MAX:
                _target_bytes_cache.pop(next(iter(_target_bytes_cache)), None)
            _target_bytes_cache[key] = data
        else:
            data = _target_bytes_cache[key]
    return data


def score_fn(
    cfg: Any,
    path: Path,
    va: int,
    size: int,
    symbol: str,
    toolchain: str | None,
    cflags: str,
    source_dir: Path | None = None,
) -> tuple[float, int]:
    """(matched_bytes, obj_len) via the project's compile-and-compare path.

    *toolchain*/*cflags* are the function's resolved overrides
    (:func:`rebrew.compiler.overrides.resolve_compile_overrides`), so the sweep
    scores with the compiler ``rebrew test``/``verify`` use.

    Score with the integer matched-byte count, not ``match_percent``: climb
    already documents that the floored percent invents/drops a byte on
    multi-KiB functions, and two consecutive byte counts floor to the same
    6dp percent once ``size > 1e8``. A one-byte qualifier win must still win.
    """
    target_bytes = _target_bytes_for(cfg, va, size)
    res = compile_and_compare(
        cfg,
        path,
        symbol,
        target_bytes,
        cflags,
        toolchain=toolchain,
        extra_include_dirs=[str(source_dir)] if source_dir is not None else None,
    )
    obj_bytes = res.obj_bytes or b""
    full_size = getattr(res, "full_obj_size", None)
    obj_len = full_size if full_size is not None else (len(obj_bytes) or -1)
    compared = len(obj_bytes)
    total = max(size, compared) if (obj_bytes or size) else 0
    matched = matched_byte_count(
        getattr(res, "match_percent", None),
        matched=bool(getattr(res, "matched", False)),
        compared_len=compared,
        total=total,
        match_count=getattr(res, "match_count", None),
    )
    return float(matched), obj_len


def _shown(score: tuple[float, int], size: int) -> str:
    """A candidate's matched bytes, and its size when that is not the target's."""
    matched, built = score
    text = f"{matched:g} matched bytes"
    return text if built == size else f"{text}, {byte_size(built)} compiled for {byte_size(size)}"


@app.callback(invoke_without_command=True)
def main(
    source: str = typer.Argument(..., help=SOURCE_HELP),
    va: str | None = typer.Option(None, "--va", help="Target VA in hex (default: from metadata)"),
    symbol: str | None = typer.Option(
        None, "--symbol", help="COFF symbol (default: from metadata)"
    ),
    rounds: int = typer.Option(
        4, "--rounds", min=1, help="Sweep rounds (stops early on convergence)"
    ),
    jobs: int | None = typer.Option(None, "--jobs", "-j", help=JOBS_HELP),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Sweep one qualifier at a time over every declaration; keep winners."""
    # Direct main() calls (tests) bypass Typer's min=1, and range(rounds)
    # with rounds<=0 would silently skip the whole sweep.
    rounds = option_default(rounds, 4)
    if rounds < 1:
        error_exit(
            f"--rounds must be at least 1, got {rounds}", json_mode=json_output, kind="usage"
        )
    cfg = require_config(target=target, json_mode=json_output)
    jobs = option_default(jobs, None)
    if jobs is None:
        parsed_jobs = try_parse_int(getattr(cfg, "default_jobs", 4))
        jobs = parsed_jobs if parsed_jobs is not None and parsed_jobs > 0 else 4
    path, sel, va_int = select_annotation(cfg, source, va, json_mode=json_output)
    sym = symbol or sel.symbol
    size = sel.size
    # The symbol is annotation text, not a vetted identifier: it names a
    # candidate file below and is a mkdtemp prefix, so it cannot go into a path
    # unsanitized.
    sym_file = filename_component(sym or "")
    if va_int is None or not sym or not size:
        error_exit(
            "Need symbol, VA and SIZE (from the annotation or --va/--symbol)", json_mode=json_output
        )

    original, encoding = read_source_text(path)
    lines = split_source_lines(original, keepends=True)
    try:
        lo, hi = function_span(lines, sym)
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)
    head, body_lines, tail = lines[:lo], lines[lo:hi], lines[hi:]
    # Split the definition into units at the function body's top level
    # (brace depth 1): the signature through its `{`, each `;`-terminated
    # statement, each nested block through its `}`, then the closing brace.
    units: list[str] = []
    depth = 0
    cur: list[str] = []
    for ln in body_lines:
        cur.append(ln)
        prev = depth
        depth += ln.count("{") - ln.count("}")
        if depth == 1 and (prev != 1 or ";" in ln):
            units.append("".join(cur))
            cur = []
    if cur:
        units.append("".join(cur))
    decls = [k for k, u in enumerate(units) if _is_decl(u)]
    console.print(
        f"{untrusted_ident(sym)}: {counted(len(units), 'statement')}, "
        f"{counted(len(decls), 'declaration')}"
    )

    if dry_run:
        candidates = [
            (k, lab, _strip_literals(new).strip()) for k in decls for lab, new in variants(units[k])
        ]
        if json_output:
            json_print(
                {
                    "source": str(path),
                    "symbol": sym,
                    "va": hex(va_int),
                    "candidates": [
                        {"index": k, "qualifier": lab, "text": text} for k, lab, text in candidates
                    ],
                }
            )
            return
        for k, lab, text in candidates:
            console.print(f"  [{k:3d}] {lab}: {untrusted_ident(truncate_text(text, 70, mark='…'))}")
        return

    # Resolved from the real source dir: candidates compile from a scratch
    # dir whose walk-up would miss the function's rebrew-libraries.toml.
    # ``source_dir`` is a frame constant for the whole sweep; the reference
    # bytes are likewise extracted once by ``_target_bytes_for`` inside
    # ``score_fn`` rather than re-read per candidate compile.
    source_dir = path.resolve().parent
    toolchain, cflags = resolve_compile_overrides(
        cfg,
        source_dir,
        getattr(sel, "toolchain", None),
        getattr(sel, "cflags", None),
        getattr(sel, "module", ""),
    )
    with batch_image_admission(), warm_session_scope(workers=max(1, jobs)):
        base = score_fn(cfg, path, va_int, size, sym, toolchain, cflags, source_dir)
        baseline = base
        console.print(f"Baseline: {_shown(base, size)}")
        moves: list[dict[str, Any]] = []

        sweep_root = Path(cfg.root) / ".rebrew" / "qualsweep"
        sweep_root.mkdir(parents=True, exist_ok=True)
        # A hard-killed run strands its round dir here, and the compile-base sweep
        # never walks this tree, so the leftovers are reclaimed by age on the way in
        # instead of one dir per lost run.
        sweep_stale_temp_dirs(sweep_root, prefixes=(f"{sym_file}-",))
        # The restore below needs Python to run; a SIGKILL, an OOM kill, a power
        # cut, or a stopped container can leave the last accepted round in the
        # source. The pre-run backup holds the original bytes.
        with (
            source_backup(
                path,
                original,
                encoding,
                Path(cfg.root) / ".rebrew" / SOURCE_BACKUP_DIRNAME,
                label=sym,
            ) as backup_path,
            _restore_source_on_error(path, original, encoding),
        ):
            if backup_path is not None:
                console.print(f"[dim]Copy of the source: {untrusted_ident(backup_path)}[/dim]")
            else:
                console.print(
                    "[yellow]warning:[/yellow] no copy of the source could be written. If the run is"
                    " killed, the file keeps the last candidate."
                )
            for rnd in range(rounds):
                cands = [(k, lab, new) for k in decls for lab, new in variants(units[k])]

                def submit(
                    c: tuple[int, str, str], _tmpdir: Path
                ) -> tuple[tuple[int, str, str], tuple[float, int]]:
                    k, lab, new = c
                    alt = units[:]
                    alt[k] = new
                    # Compile a copy: parallel candidates must not share one path.
                    tmp = _tmpdir / f"{sym_file}_{k}_{lab}.c"
                    tmp.write_text(
                        "".join(head) + "".join(alt) + "".join(tail),
                        encoding=encoding,
                        newline="",
                    )
                    return (k, lab, new), score_fn(
                        cfg, tmp, va_int, size, sym, toolchain, cflags, source_dir
                    )

                # Private dir per round: a concurrent sweep of the same symbol (another
                # target sharing this root) would otherwise overwrite a candidate
                # between its write and its compile, scoring the wrong source.
                # -j 0 (or negative) bypasses config's positive_int validation, so
                # clamp before the pool: max_workers=0 raises ValueError.
                # The cleanup does not raise on a failed remove: the pool below
                # deliberately leaves its in-flight workers running when the round
                # is interrupted, so one of them can still be writing a candidate
                # as this dir goes away.  That raced the removal into an OSError
                # that replaced the Ctrl+C the user pressed; the round dir this
                # strands is reclaimed by the age sweep above on the next run.
                with (
                    tempfile.TemporaryDirectory(
                        dir=sweep_root, prefix=f"{sym_file}-", ignore_cleanup_errors=True
                    ) as rnd_dir,
                    interruptible_pool(max(1, jobs)) as ex,
                ):
                    # Handle failures per candidate. Read results in submission order
                    # so the first candidate at a tied score wins regardless of scheduling.
                    futures = {ex.submit(submit, c, Path(rnd_dir)): c for c in cands}
                    results = []
                    for fut, cand in futures.items():
                        try:
                            results.append(fut.result())
                        except Exception as exc:
                            console.print(
                                f"  candidate {cand[0]} ({cand[1]}) failed, "
                                f"scoring it as no improvement: {untrusted_ident(exc)}"
                            )
                            results.append((cand, (0.0, 0)))

                best, best_c = base, None
                for (_k, _lab, _new), sc in results:
                    if sc[0] > best[0] and sc[1] >= size:
                        best, best_c = sc, (_k, _lab, _new)
                if best_c is None:
                    console.print(
                        f"Round {rnd + 1}: none of {counted(len(cands), 'candidate')} matches more bytes"
                        if cands
                        else f"Round {rnd + 1}: no candidates"
                    )
                    break
                k, lab, new = best_c
                units[k] = new
                base = best
                atomic_write_text(
                    path, "".join(head) + "".join(units) + "".join(tail), encoding=encoding
                )
                moves.append({"round": rnd, "index": k, "qualifier": lab, "matched": base[0]})
                console.print(f"Round {rnd + 1}: {lab} on statement {k}: {_shown(base, size)}")

    payload = {
        "source": str(path),
        "symbol": sym,
        "va": hex(va_int),
        "baseline_matched": baseline[0],
        "best_matched": base[0],
        "moves": moves,
    }
    if json_output:
        json_print(payload)
        return
    console.print(
        f"{untrusted_ident(sym)}: {_shown(base, size)} after {counted(len(moves), 'move')}"
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()

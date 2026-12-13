"""check_idempotency.py: verify re-execution safety across runs.

Phase 1 (read-only sweep): runs read-only ``rebrew`` commands twice and
compares exit codes and parsed JSON (``timestamp`` keys removed; key order and
formatting ignored); non-JSON output verbatim. A difference is run-to-run
nondeterminism, which breaks scripting and CI diffs.

Phase 2 (write sweep): runs each *mutating* command twice on its own fresh
fixture project and compares the tree digests after runs 1 and 2. Identical
output does not prove rerun safety: a command appending a marker, stub,
metadata row or history entry each run corrupts the project the second time.
Repeated identical bytes pass; growth or drift fails.

The default sweep uses offline ``--json``/``--dry-run`` commands that can
succeed on the fixture; ``tests/test_json_purity.py`` covers JSON error paths.
Append commands as arguments::

    python tools/check_idempotency.py                     # defaults
    python tools/check_idempotency.py "diff --json 0x1000" "test --dry-run --json 0x1000"

The write sweep mutates a scratch project, so it runs only with
``--fixture-dir``; each command gets a freshly assembled copy. A command
PASSes only if its first run mutates: exit 0 twice with an unchanged tree is
also what a command that stopped mutating looks like.

The ``verify`` report's ``timestamp`` is intentional wall-clock metadata,
normalized away before comparison.

Run from a rebrew project root (``rebrew-project.toml``) or pass
``--cwd <dir>``. ``--fixture-dir <dir>`` (the CI entry point; no real project
needed) assembles the checked-in fixture project (tests/fixtures/mini_pe.exe)
at *dir* and sweeps there. Importable for tests::

    from tools.check_idempotency import outputs_identical
    assert outputs_identical("rebrew status --json", cwd=project_root)
"""

from __future__ import annotations

lazy import contextlib
lazy import json
lazy import shutil
lazy import subprocess
lazy import sys
lazy from pathlib import Path
lazy from typing import Any

lazy from rebrew.config import FUNCTION_STRUCTURE_JSON
lazy from rebrew.utils import run_process_group

_PROJECT_TOML = """\
[project]
name = "idemprobe"
default_target = "SERVER"
jobs = 1

[targets."SERVER"]
binary = "original/mini_pe.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/SERVER"
bin_dir = "bin/SERVER"
source_ext = ".c"
module = "SERVER"

[compiler]
profile = "mingw-16.2.0"
runner = ""
command = "i686-w64-mingw32-gcc"
includes = ""
libs = ""
cflags = "-O2"
base_cflags = ""
timeout = 60
"""


_SCRATCH_MARKER = ".rebrew-idempotency-fixture"
_SCRATCH_MARKER_CONTENT = b"rebrew idempotency scratch v1\n"


def _is_scratch_project(path: Path) -> bool:
    """True only for a real directory carrying this tool's exact ownership marker."""
    marker = path / _SCRATCH_MARKER
    try:
        return (
            path.is_dir()
            and not path.is_symlink()
            and marker.is_file()
            and not marker.is_symlink()
            and marker.read_bytes() == _SCRATCH_MARKER_CONTENT
        )
    except OSError:
        return False


def _clear_scratch(path: Path) -> None:
    """Delete a scratch tree this module owns, refusing anything else."""
    if not path.exists():
        return
    if not _is_scratch_project(path):
        raise SystemExit(
            f"refusing to remove {path}: it lacks this tool's idempotency fixture marker"
        )
    for p in path.rglob("*"):
        if not p.is_symlink() and p.is_file():
            with contextlib.suppress(OSError):
                p.chmod(0o600)
    shutil.rmtree(path, ignore_errors=True)


def _clear_sweep_base(base: Path) -> None:
    """Remove an owned sweep base only when every child is also an owned fixture."""
    if not base.exists():
        return
    if not _is_scratch_project(base) or not all(
        child.name == _SCRATCH_MARKER or _is_scratch_project(child) for child in base.iterdir()
    ):
        raise SystemExit(f"refusing to clear {base}: it is not an owned idempotency scratch base")
    _clear_scratch(base)


def write_fixture_project(project_dir: Path) -> Path:
    """Assemble the minimal fixture project at *project_dir*; return it.

    Copies the checked-in fixture PE (tests/fixtures/mini_pe.exe) and writes
    a rebrew-project.toml, a function inventory, and one STUB source.

    Leave one function uncovered so ``document-unmatched`` and ``skeleton``
    have work. Require a first-run change so identical no-op runs cannot pass.
    """
    _clear_scratch(project_dir)
    project_dir.mkdir(parents=True, exist_ok=True)
    (project_dir / _SCRATCH_MARKER).write_bytes(_SCRATCH_MARKER_CONTENT)
    (project_dir / "original").mkdir(exist_ok=True)
    (project_dir / "src" / "SERVER").mkdir(parents=True, exist_ok=True)
    (project_dir / "bin" / "SERVER").mkdir(parents=True, exist_ok=True)
    fixture = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "mini_pe.exe"
    shutil.copy(fixture, project_dir / "original" / "mini_pe.exe")
    (project_dir / "rebrew-project.toml").write_text(_PROJECT_TOML, encoding="utf-8")
    (project_dir / "src" / "SERVER" / FUNCTION_STRUCTURE_JSON).write_text(
        json.dumps(
            [
                {"va": "0x00401000", "size": 11, "name": "_func1", "tool_name": "_func1"},
                {"va": "0x00401010", "size": 10, "name": "_func2", "tool_name": "_func2"},
            ]
        ),
        encoding="utf-8",
    )
    (project_dir / "src" / "SERVER" / "fcn.c").write_text(
        "/* ADDRESS: SERVER 0x00401000 */\nint __cdecl _func1(void) { return 0; }\n",
        encoding="utf-8",
    )
    # Keep signature inputs local: an actively updated sibling repository is
    # a different input between scans, not an idempotency failure.
    (project_dir / "flirt_sigs").mkdir()
    (project_dir / "flirt_sigs" / "fixture.pat").write_text(
        "90" * 31 + "C3 00 0000 0020 :0000 fixture_signature\n---\n", encoding="utf-8"
    )
    return project_dir


def _normalize(obj: Any) -> Any:
    """Recursively drop by-design volatile keys (e.g. report timestamps)."""
    if isinstance(obj, dict):
        return {k: _normalize(v) for k, v in obj.items() if k != "timestamp"}
    if isinstance(obj, list):
        return [_normalize(v) for v in obj]
    return obj


#: Derived read caches live here. A first run may create them without touching
#: project content, so they are outside the idempotency digest.
_RUNTIME_CACHE_DIR = ".rebrew"


def tree_digest(root: Path) -> dict[str, str]:
    """``relative path -> sha256`` for every project file under *root*.

    Content only, not mode or mtime: a command that rewrites a file with the
    same bytes is as safe as one that skips it, and a re-run that only touches
    mtimes must not read as a change. Files under the runtime cache directory
    are excluded for the same reason they are gitignored: they are derived.
    ``__pycache__`` is pruned during the walk: bytecode is not project content
    and would otherwise force a full descend-and-hash of every cache tree.
    """
    import hashlib
    import os

    out: dict[str, str] = {}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", _RUNTIME_CACHE_DIR))
        for name in sorted(files):
            path = Path(dirpath) / name
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(root)
            # Stream so a large fixture tree never pins every file's bytes
            # in memory only to digest them for the before/after compare.
            with path.open("rb") as stream:
                out[relative.as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    return out


def _tree_diff(before: dict[str, str], after: dict[str, str]) -> str:
    """Human-readable summary of the paths whose content differs."""
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(p for p in set(before) & set(after) if before[p] != after[p])
    parts: list[str] = []
    for label, paths in (("added", added), ("removed", removed), ("changed", changed)):
        if paths:
            parts.append(f"{label}: " + ", ".join(paths[:10]) + (" ..." if len(paths) > 10 else ""))
    return "; ".join(parts) or "(no path differs)"


def _run(cmd: str, cwd: Path) -> tuple[int, str]:
    """Run *cmd* via `rebrew` in *cwd*; return (exit_code, stdout).

    A timed-out or crashed invocation is reported as a non-zero exit so the
    checker marks it FAIL rather than aborting with a traceback.
    """
    full = ["rebrew", *cmd.split()]
    try:
        # run_process_group, not subprocess.run: the 600s timeout must take
        # the child's whole process group with it, or a `rebrew` that spawned
        # a compiler leaves that compiler orphaned.
        proc = run_process_group(
            full,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
    except subprocess.TimeoutExpired:
        return 2, ""
    except OSError as e:
        return 2, f"<cannot run: {e}>"
    return proc.returncode, proc.stdout


def check_command_idempotency(cmd: str, cwd: Path) -> tuple[bool, str]:
    """Run *cmd* twice and return (identical, diff_explanation).

    Exit 1 is a mismatch outcome, not an error (the JSON contract), so a
    read-only command may legitimately exit 1 with identical output on
    both runs.  Any other nonzero exit identical on both runs is a broken
    command, not determinism: it earns no PASS, or a gate goes green on a
    command that never worked.
    """
    code1, out1 = _run(cmd, cwd)
    code2, out2 = _run(cmd, cwd)
    if code1 not in (0, 1) or code2 not in (0, 1):
        return (
            False,
            (
                f"command failed on both runs (exit {code1}, then {code2}): "
                "identical failure output proves no determinism"
            ),
        )
    if code1 != code2:
        return (
            False,
            f"exit code mismatch: first run exited {code1}, second run exited {code2}",
        )
    try:
        norm1 = _normalize(json.loads(out1))
        norm2 = _normalize(json.loads(out2))
        if norm1 != norm2:
            import difflib

            dump1 = json.dumps(norm1, indent=2, sort_keys=True).splitlines()
            dump2 = json.dumps(norm2, indent=2, sort_keys=True).splitlines()
            diff = list(
                difflib.unified_diff(dump1, dump2, fromfile="run1", tofile="run2", lineterm="")
            )
            diff_text = "\n".join(diff[:20])
            if len(diff) > 20:
                diff_text += f"\n... ({len(diff) - 20} more diff lines)"
            return False, f"JSON output mismatch:\n{diff_text}"
        return True, ""
    except json.JSONDecodeError:
        if out1 != out2:
            import difflib

            diff = list(
                difflib.unified_diff(
                    out1.splitlines(),
                    out2.splitlines(),
                    fromfile="run1",
                    tofile="run2",
                    lineterm="",
                )
            )
            diff_text = "\n".join(diff[:20])
            return False, f"output mismatch:\n{diff_text}"
        return True, ""


def outputs_identical(cmd: str, cwd: Path) -> bool:
    """Run *cmd* twice and return True when the JSON outputs match.

    The ``verify`` report's timestamp is normalized away.  Exit codes are
    compared too, so a mismatch-outcome exit (1) identical on both runs
    still counts; an error exit (2+) never does.
    """
    ok, _ = check_command_idempotency(cmd, cwd)
    return ok


def check_write_idempotency(cmd: str, project_dir: Path) -> tuple[bool, str]:
    """Run the mutating *cmd* twice on one project; return (same_state, why).

    The project is assembled fresh, so the first run starts from a known
    state.  Both runs execute the same command: an exit-code difference means
    the command is not even repeatable, and a content difference in the tree
    means the second execution left something behind.

    A command that fails identically on every run proves nothing (a missing
    reference binary, a bad flag) yet passes every comparison below, so a
    first run that did not succeed is a failure in its own right.  Neither
    does a command that succeeds without doing anything: "ran twice, same
    result" is trivially true of a no-op, and a no-op is how a mutating
    command silently rots — a guard that starts refusing, a renamed flag, an
    inventory key that no longer resolves.  Run 1 must therefore mutate.
    """
    before = tree_digest(project_dir)
    code1, _ = _run(cmd, project_dir)
    after_first = tree_digest(project_dir)
    code2, _ = _run(cmd, project_dir)
    after_second = tree_digest(project_dir)
    if code1 != 0:
        return (
            False,
            f"first run exited {code1} (second {code2}): nothing was proved",
        )
    if code1 != code2:
        return (
            False,
            f"exit code mismatch: first run exited {code1}, second run exited {code2}",
        )
    if before == after_first:
        return (
            False,
            (
                "first run left the project unchanged, so the second run's "
                "identical result proves nothing"
            ),
        )
    if after_first != after_second:
        return (
            False,
            f"second run changed the project ({_tree_diff(after_first, after_second)})",
        )
    return True, ""


DEFAULT_COMMANDS = [
    "status --json",
    "todo --json",
    "verify --json --dry-run",
    "binary strings --json",
    "binary imports list --json",
    "binary asm show --json 0x401000",
    "binary function --json 0x401000",
    "binary xrefs original/mini_pe.exe 0x401000 --json",
    "binary analyze --json",
    "library identify --json",
    "lint --json",
    "data list --json",
    "cache stats --json",
    "cfg show --json",
    "library scan-signatures flirt_sigs --binary original/mini_pe.exe --json",
    # Reports the catalog and writes nothing: the coverage document is
    # ``coverage export``'s (the write sweep).
    "coverage catalog --json",
]


#: Commands that mutate the project. Each runs twice against its own fresh
#: fixture; the tree must be identical after both runs. Offline only: no
#: command here compiles anything or needs a toolchain image.
WRITE_COMMANDS = [
    # ``verify`` is absent: it compiles (a toolchain round trip) and its
    # report carries a by-design wall-clock ``timestamp``, so a byte-exact
    # tree compare cannot pass. Its property (a re-run does not re-serialize
    # an unchanged verdict) is pinned by tests/test_verify_incremental.py
    # ::TestIncrementalVerify::test_cache_hit_reports_the_same_row_bytes_as_a_fresh_run.
    #
    # Validates address anchors against dedicated function metadata (ADR 030).
    "source register",
    # Writes a STUB .c + BLOCKER + STATUS for every undocumented function.
    "source document-unmatched",
    # Regenerates the link_stubs.c BSS placeholder TU from rebrew-data.toml.
    "build link-stubs",
    # Writes one skeleton .c + metadata row for the inventory's uncovered VA.
    # The single-VA form must refuse a second run rather than cover the
    # function twice (``--force`` and ``--append`` opt in). ``--batch N`` is
    # absent: it is a work queue that advances to the next N functions per
    # run, so "unchanged after a re-run" does not apply.
    "skeleton 0x00401010",
    # ``--append`` splices into an existing source and ``--force`` waives the
    # "this VA is already here" refusal, so this is the one skeleton form
    # where a retry used to write a second copy of the block. The uncovered
    # VA lands in the fixture's own ``fcn.c`` so the sweep catches a repeated
    # append to that file.
    "skeleton --append fcn.c --force 0x00401010",
    # Scans the tree and writes snapshots/coverage-<target>.toml.
    "coverage export --output snapshots/",
    # Imports portable history into function metadata without changing verdicts.
    # The fixture setup in _write_sweep_dir seeds one history row, so a second
    # import that appended a duplicate would change the tree on the re-run.
    "coverage import-history --snapshots snapshots/",
    # Rewrites the splat-style symbol_addrs file from source bindings.
    "export symbols",
    # The CL/LINK/LIB bridge needs MSVC; this fixture defaults to MinGW.
    "build cmake-toolchain --toolchain msvc-6.0",
    # Sanitizes raw decompiler output into <file>.fixed.c beside the source.
    "source fix src/SERVER/fcn.c",
    # Emits the universal decompilation context file into the source tree.
    "export context",
    # Writes BLOCKER text, then BLOCKER + BLOCKER_DELTA: the two writers
    # differ in that the second is numeric, so a re-run that appended rather
    # than replaced would show up as text and as a digit run.
    "blocker set 0x00401000 probe",
    "blocker set 0x00401000 probe --delta 3",
    # Per-library override store: a plain field write, and a preset merge that
    # fills fields the command did not pass.  Both go through the in-place
    # tomlkit edit under the metadata write lock, so neither may append a
    # duplicate key or leave a second header on a re-run.
    "library set . --toolchain msvc-6.0 --cflags /O2",
    "library set . --preset msvcrt-static",
    # Renders the static HTML site.  Every page carries the run's coverage
    # summary, so a second run that recomputed one field differently (a
    # generation stamp, a page count) would rewrite the whole site and show up
    # as a changed tree.
    "coverage report",
    # Renders rebrew_globals.h from dedicated data metadata. The header
    # carries a "Generated:" line, so a re-run that rewrote it unconditionally
    # would churn every file it produces without changing a declaration.
    "data header",
    # Field writers into rebrew-data.toml: a plain set, and one run after the
    # other on the same address.  A writer that appended a second key or
    # duplicated the section header on a re-run would show up as a changed
    # tree on the second pass.
    "data set --type 0x00403000=int",
    "data set --section 0x00403000=.data",
    # Binds the named row's ``file`` to its declaration; the bind is the
    # mutation, and a second run must not re-bind, duplicate, or rewrite it.
    "data annotate",
    # Removes BLOCKER/BLOCKER_DELTA; clearing an already-clear row must stay
    # a no-op rather than rewriting the metadata or resurrecting a field.
    "blocker clear 0x00401000",
    # The ``cfg`` writers into rebrew-project.toml, one per shape the file can
    # take: a scalar assignment, a whole-table write (``cfg target set-compiler``
    # rewrites the [compiler] block), an append to a list (``cfg module add``
    # pushes onto ``origins``), a nested table insert (``cfg module set-cflags``),
    # and a new top-level section (``cfg target add``).  Every one is a second
    # write of the same value on a re-run, and a writer that appended a second
    # key, a repeated header, or a duplicate list entry instead would show up as
    # a changed tree.
    "cfg set project.name idem",
    "cfg target set-compiler SERVER msvc-6.0",
    "cfg module add GAME -t SERVER",
    # ``--`` keeps the leading-dash flags out of typer's option parser: a cflags
    # value is almost always ``-O2`` or ``/O2``, so without it the command
    # cannot be written the way it is documented.
    "cfg module set-cflags -t SERVER -- GAME -O2",
    "cfg target add CLIENT --binary original/mini_pe.exe",
    # Switches the metadata backend once: the second run migrates an
    # already-SQLite store, which must converge rather than re-seed rows,
    # drop documents, or rewrite the replica.
    "metadata migrate sqlite",
    # Prunes stale auto-stub rows the prior inventory recorded: a doc sweep
    # that appended a stub each run would grow the tree, and a prune that
    # rewrote rows on a second pass would churn the metadata.
    "orphans prune",
    # Re-renames the same symbol: the second run reports ``already_named``
    # and must not rewrite the source or the metadata row again.
    "source rename 0x00401000 _func1x",
    # Re-retargets the same file: the ``moved_from`` stamp is the dedup
    # token, so the second run converges on the rows at the destination
    # instead of refusing (no row names the old file any more) or writing
    # again. Seeded by ``_write_sweep_dir`` (register + destination file).
    "source rehome --from src/SERVER/fcn.c --to src/SERVER/other.c",
    # Re-applies the same extent repair: the second run finds the size
    # already in place and must not append a second extent-history row.
    "binary repair-extents --reason probe 0x00401000=12",
    # Re-moves the same row: the ``moved_from`` stamp is the dedup token, so
    # the second run converges on the destination row instead of refusing
    # or moving it again. The row is seeded by ``_DATA_METADATA_COMMANDS``
    # at the project root (``data annotate``'s spelling).
    "data move 0x00403000 0x00404000",
    # Drops the row ``source document-unmatched`` seeded (see
    # ``_write_sweep_dir``): the second run reports ``dropped: 0`` and must
    # not rewrite the store.
    "orphans drop 0x00401010",
    # Removes the override ``library set`` wrote (seeded by
    # ``_write_sweep_dir``): the second run reports ``removed: false`` and
    # must not recreate the file.
    "library remove .",
    # ``inline-strings`` is deliberately absent: it reads the layout package
    # that ``rebrew build layout`` writes, and that needs a reference binary the
    # read-only fixture does not ship.  It exited 2 on every run, which the
    # comparisons below could not tell from a pass.
]

#: One ``.data`` symbol, so the gen-link-stubs sweep has metadata to generate
#: from (the read-only fixture ships no data markers).
_DATA_TOML = (
    'format = 2\n["SERVER.0x00403000"]\nsection = ".data"\nname = "g_player"\nsize = 0x40\n'
)

#: Commands in :data:`WRITE_COMMANDS` that need a ``rebrew-data.toml`` with one
#: declared symbol to write against.
_DATA_METADATA_COMMANDS = (
    "build link-stubs",
    "data set --type",
    "data set --section",
    "data annotate",
    "blocker clear",
    "data move",
)


def _write_sweep_dir(base: Path, index: int, cmd: str) -> Path:
    """Assemble the fixture project the *index*-th write command runs against.

    One directory per command: they mutate, so a shared project would let the
    first command's leftovers mask the second one's second-run damage.
    """
    project_dir = write_fixture_project(base / f"write{index}")
    if any(cmd.startswith(c) for c in _DATA_METADATA_COMMANDS):
        (project_dir / "src" / "rebrew-data.toml").write_text(_DATA_TOML, encoding="utf-8")
    if cmd.startswith(("data annotate", "data move")):
        # The row above is named but unbound; its declaration in fcn.c is
        # what ``annotate`` binds ``file`` from, so the first run mutates.
        # ``annotate`` reads the root store (``metadata_dir``), unlike the
        # ``data set`` forms above, so seed that spelling too. ``data move``
        # reads the same root store.
        (project_dir / "rebrew-data.toml").write_text(_DATA_TOML, encoding="utf-8")
        fcn = project_dir / "src" / "SERVER" / "fcn.c"
        fcn.write_text(fcn.read_text(encoding="utf-8") + "\nint g_player = 0;\n", encoding="utf-8")
    if cmd.startswith("source rehome"):
        # Seed the row the rehome retargets: register binds _func1 to fcn.c,
        # and other.c defines it so the bulk move's ownership check passes
        # (and its second run converges via the ``moved_from`` stamp).
        from rebrew.utils import run_process_group as _run_group

        (project_dir / "src" / "SERVER" / "other.c").write_text(
            "int __cdecl _func1(void) { return 0; }\n", encoding="utf-8"
        )
        _run_group(
            ["rebrew", "source", "register"],
            cwd=str(project_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
    if cmd.startswith("blocker clear"):
        # Seed the blocker the clear removes, so its first run mutates.
        from rebrew.utils import run_process_group as _run_group

        _run_group(
            ["rebrew", "blocker", "set", "0x00401000", "probe"],
            cwd=str(project_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
    if cmd.startswith("orphans drop"):
        # Seed the auto-stub row the drop removes, so its first run mutates.
        from rebrew.utils import run_process_group as _run_group

        _run_group(
            ["rebrew", "source", "document-unmatched"],
            cwd=str(project_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
    if cmd.startswith("library remove"):
        # Seed the override the removal deletes, so its first run mutates.
        from rebrew.utils import run_process_group as _run_group

        _run_group(
            ["rebrew", "library", "set", ".", "--toolchain", "msvc-6.0"],
            cwd=str(project_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
    if cmd.startswith("coverage import-history"):
        # coverage export renders the snapshot the import then reads back.
        from rebrew.utils import run_process_group as _run_group

        _run_group(
            ["rebrew", "coverage", "export", "--output", "snapshots/"],
            cwd=str(project_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
        )
        snap = project_dir / "snapshots" / "coverage-SERVER.toml"
        snap.write_text(
            snap.read_text(encoding="utf-8").replace(
                "history = []",
                'history = [{va = 4198400, old_status = "UNKNOWN", new_status = "EXACT", '
                'changed_at = "2020-01-01T00:00:00+00:00", updated_by = "test"}]',
            ),
            encoding="utf-8",
        )
    return project_dir


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cwd = Path.cwd()
    sweep_base: Path | None = None
    if "--cwd" in argv:
        idx = argv.index("--cwd")
        if idx + 1 >= len(argv):
            print("--cwd requires a directory argument")
            return 2
        cwd = Path(argv[idx + 1])
        del argv[idx : idx + 2]
    if "--fixture-dir" in argv:
        idx = argv.index("--fixture-dir")
        if idx + 1 >= len(argv):
            print("--fixture-dir requires a directory argument")
            return 2
        base = Path(argv[idx + 1])
        cwd = write_fixture_project(base)
        # A sibling of the read-only fixture, not a subdirectory of it: the
        # write projects must not show up inside the project under test.
        sweep_base = base.with_name(base.name + "-write")
        del argv[idx : idx + 2]
    commands = DEFAULT_COMMANDS + argv

    # Every command is read-only (the module contract) and independent:
    # run them in parallel: serial `rebrew` subprocess spawns made the
    # idempotency check (and the suite test driving it) take ~19s; eight
    # workers cut that to a few seconds while preserving output order.
    from concurrent.futures import ThreadPoolExecutor

    failed = 0
    failures: list[tuple[str, str]] = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(lambda cmd: (cmd, *check_command_idempotency(cmd, cwd)), commands))
    for cmd, ok, reason in outcomes:
        marker = "PASS" if ok else "FAIL"
        print(f"[{marker}] {cmd}")
        if not ok:
            failed += 1
            failures.append((cmd, reason))

    # Phase 2 needs a scratch project of its own (each command mutates one),
    # so it only runs when the caller supplied --fixture-dir.
    write_outcomes: list[tuple[str, bool, str]] = []
    if sweep_base is not None:
        # Clear the whole base first: per-command dirs are addressed by
        # index, so shrinking or reordering WRITE_COMMANDS would otherwise
        # leave the stale write7/, write8/... trees behind forever.
        _clear_sweep_base(sweep_base)
        sweep_base.mkdir(parents=True, exist_ok=True)
        (sweep_base / _SCRATCH_MARKER).write_bytes(_SCRATCH_MARKER_CONTENT)
        # Each command mutates its own write{index} directory, so the runs
        # share nothing but the print order, which map preserves.
        write_root = sweep_base

        def _one_write(item: tuple[int, str]) -> tuple[str, bool, str]:
            index, command = item
            ok, reason = check_write_idempotency(
                command, _write_sweep_dir(write_root, index, command)
            )
            return command, ok, reason

        with ThreadPoolExecutor(max_workers=8) as pool:
            write_outcomes.extend(pool.map(_one_write, enumerate(WRITE_COMMANDS)))
        for cmd, ok, reason in write_outcomes:
            marker = "PASS" if ok else "FAIL"
            print(f"[{marker}] (write) {cmd}")
            if not ok:
                failed += 1
                failures.append((cmd, reason))

    if failed:
        print(f"\n{failed} command(s) were not safe to run twice:")
        for cmd, reason in failures:
            print(f"\n--- {cmd} ---")
            print(reason)
        return 1
    suffix = f" (+{len(write_outcomes)} write)" if write_outcomes else ""
    print(f"\nAll {len(commands)} read-only command(s) deterministic{suffix}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

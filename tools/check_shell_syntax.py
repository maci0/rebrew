"""check_shell_syntax.py — parse-check the shell no other gate parses.

Four shell bodies no other syntax gate reads:

* ``tools/**/*.sh`` gate scripts, plus tracked ``promo/**/*.sh``,
  ``tests/**/*.sh`` and ``*.bash`` scripts. The ``shellcheck`` hook reaches them only
  when shellcheck is installed (otherwise it names a skip and passes).
  This parse runs regardless (``bash -n``, the declared interpreter,
  whenever bash exists), so the defect fails locally.
* ``Makefile`` recipes. The ``shellcheck`` hook selects ``types: [shell]``
  and ``identify`` tags the Makefile ``makefile``, so a recipe edit (an
  unbalanced ``if``, a missing ``fi``) runs no local hook and no CI parse;
  it surfaces only when that target runs.
* ``.github/actions/uv-env/action.yml`` ``run:`` blocks. ``yamllint``
  judges only the YAML, and the file has no ``shell`` tag for shellcheck.
* ``.github/workflows/*.yml`` ``run:`` blocks. Same gap, holding every CI
  gate's shell; a defect surfaces only when that job runs.

Full ShellCheck is not sound here: recipes use make word-splitting idioms
(``set -- $(find ...)``, unquoted ``$(UV_RUN)``) that ``enable=all`` flags
by design, and ``${{...}}`` is not shell. A parse is sound and catches what
breaks a target or job outright: extract each logical recipe / ``run:``
block, reduce make and GitHub expressions to inert words, run ``sh -n``
(``bash -n`` for ``shell: bash``). Blocks whose declared or default shell is
not ``sh``/``bash`` (e.g. ``shell: pwsh``) are skipped by name, never
mangled into a false parse.

Fail-closed contract:

* An unreadable or unparsable input file is an error.
* A recipe group extracting to nothing is reported by the caller (see
  ``check_files``); a file with zero groups is an error, so selector drift
  cannot read as green.
* ``sh``/``bash`` resolve on PATH; when neither exists the caller names the
  skip (``SKIPPED-shell-syntax``), like the optional tool hooks.

Run from the repo root::

    python tools/check_shell_syntax.py [--check] [files...]

With no files, both gate files are checked. ``--check`` is accepted for
callers that pass it (the pre-commit hook passes filenames only).
Also importable for tests::

    from tools.check_shell_syntax import (
        check_files, extract_makefile_groups, extract_yaml_run_blocks,
    )
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# --- Makefile recipe extraction ---

_PLAIN_VAR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_RECIPE_PREFIX_RE = re.compile(r"^[@\-+]+")
_WRAPPED_SH_RE = re.compile(r"^\s*(?:sh|bash)\s+-c\s+'(.*)'\s+--\s*$", flags=re.DOTALL)
_BARE_SH_RE = re.compile(r"^\s*(?:sh|bash)\b")
_GHA_EXPR_RE = re.compile(r"\$\{\{.*?\}\}", flags=re.DOTALL)


def _is_target_header(line: str) -> bool:
    """True when *line* opens a rule (``name: prerequisites``)."""
    if not line or line[0] in " \t#":
        return False
    if ":=" in line:
        return False
    head = line.split(":", 1)[0]
    return "=" not in head


def extract_makefile_groups(text: str) -> list[tuple[str, str]]:
    """Return ``(target, shell_text)`` per logical recipe line.

    Backslash continuations join as make feeds them to the shell:
    backslash-newline pairs stay verbatim, so a ``# comment \\`` line keeps
    its newline (the comment ends there, as in a real run). Recipe prefixes
    (``@``, ``-``, ``+``) are stripped from each physical line's start.
    """
    lines = text.splitlines()
    groups: list[tuple[str, str]] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not _is_target_header(line):
            i += 1
            continue
        target = line.split(":", 1)[0].strip()
        # Consume a wrapped header (trailing backslash) before recipes.
        while line.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            line = lines[i]
        body: list[str] = []
        j = i + 1
        while j < len(lines) and lines[j].startswith("\t"):
            body.append(lines[j][1:])
            j += 1
        buf: list[str] = []
        for raw in body:
            piece = raw
            if not buf:
                piece = _RECIPE_PREFIX_RE.sub("", piece)
            buf.append(piece)
            if not piece.rstrip().endswith("\\"):
                groups.append((target, "\n".join(buf)))
                buf = []
        if buf:
            groups.append((target, "\n".join(buf)))
        i = j
    return groups


def reduce_make_expressions(shell: str) -> str:
    """Make *shell* parseable: ``$(VAR)`` → ``$VAR``, other ``$(...)`` → ``x``.

    ``$$`` → ``$``, make automatic variables (``$@``/``$<``/...) → ``x``,
    ``$1``-``$9`` stay. Nested parentheses balance, so ``$(shell ...)``
    with inner calls reduces whole.
    """
    out: list[str] = []
    i = 0
    n = len(shell)
    while i < n:
        if shell[i] == "$" and i + 1 < n:
            nxt = shell[i + 1]
            if nxt == "(":
                depth = 1
                j = i + 2
                while j < n and depth > 0:
                    if shell[j] == "(":
                        depth += 1
                    elif shell[j] == ")":
                        depth -= 1
                    j += 1
                inner = shell[i + 2 : j - 1] if depth == 0 else shell[i + 2 :]
                out.append("$" + inner if _PLAIN_VAR_RE.fullmatch(inner) else "x")
                i = j
                continue
            if nxt == "$":
                out.append("$")
                i += 2
                continue
            if nxt in "@<^*?":
                out.append("x")
                i += 2
                continue
        # Plain run: one slice instead of one list entry per character.
        start = i
        i += 1
        while i < n and shell[i] != "$":
            i += 1
        out.append(shell[start:i])
    return "".join(out)


# --- Composite-action run: extraction ---


def _yaml_steps(doc: dict[object, object], path: Path) -> list[object]:
    """Steps of a composite action (``runs.steps``) or a workflow job."""
    runs = doc.get("runs")
    if isinstance(runs, dict):
        steps = runs.get("steps")
        if not isinstance(steps, list):
            raise ValueError(f"{path}: runs.steps is not a list")
        return list(steps)
    jobs = doc.get("jobs")
    if isinstance(jobs, dict):
        job_steps: list[object] = []
        for job in jobs.values():
            if isinstance(job, dict) and isinstance(job.get("steps"), list):
                job_steps.extend(job["steps"])
        return job_steps
    raise ValueError(f"{path}: neither runs.steps nor jobs.*.steps (not a workflow/action?)")


def _precommit_entry_steps(doc: dict[object, object], path: Path) -> list[object]:
    """Hook dicts of a ``.pre-commit-config.yaml`` (``repos[].hooks[]``)."""
    repos = doc.get("repos")
    if not isinstance(repos, list):
        raise ValueError(f"{path}: repos is not a list (not a pre-commit config?)")
    hooks: list[object] = []
    for repo in repos:
        if not isinstance(repo, dict):
            continue
        repo_hooks = repo.get("hooks")
        if not isinstance(repo_hooks, list):
            raise ValueError(f"{path}: a repo's hooks is not a list")
        hooks.extend(repo_hooks)
    return hooks


def extract_yaml_run_blocks(text: str, path: Path) -> list[tuple[str, str, str]]:
    """Return ``(label, shell, script)`` per ``run:`` step in *text*.

    ``${{ ... }}`` reduces to ``x`` (substituted before the shell runs).
    The declared ``shell:`` picks the parser: ``bash`` → bash; the default
    (``sh`` on Linux, ``pwsh`` elsewhere; every current step declares
    ``bash`` or uses the Linux default) → sh; any other (``pwsh``,
    ``python``) is skipped by name in ``check_files``.

    A pre-commit config (top-level ``repos:``, no ``.github``) carries
    shell in hook ``entry:`` bodies: a wrapped quoted program
    (``bash -c '…' --``) parses the quoted body, bare entries parse whole,
    and non-shell programs (``rebrew …``, ``uv run … python …``) are
    skipped by parser name in ``check_files``; the wrapper's parse gates.
    """
    import yaml

    doc: object = yaml.safe_load(text)
    if not isinstance(doc, dict):
        raise ValueError(f"{path}: top level is not a mapping")
    steps = _precommit_entry_steps(doc, path) if "repos" in doc else _yaml_steps(doc, path)
    is_entries = "repos" in doc
    blocks: list[tuple[str, str, str]] = []
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        key = "entry" if is_entries else "run"
        label_key = "id" if is_entries else "name"
        if key not in step:
            continue
        script = step[key]
        if not isinstance(script, str):
            raise ValueError(f"{path}: step {idx} {key}: is not text")
        if is_entries:
            wrapped = _WRAPPED_SH_RE.match(script)
            if wrapped is not None:
                body, shell_name = wrapped.group(1), "bash"
            elif _BARE_SH_RE.match(script):
                body, shell_name = script, "bash"
            else:
                body, shell_name = script, "other"
        else:
            shell = step.get("shell", "sh")
            shell_name = shell if isinstance(shell, str) else "sh"
            body = script
        label = step.get(label_key, f"step {idx}")
        label_text = label if isinstance(label, str) else f"step {idx}"
        reduced = _GHA_EXPR_RE.sub("x", body)
        blocks.append((f"{path.name}: {label_text}", shell_name, reduced))
    return blocks


# --- Checking ---


def _parser_for(shell_name: str) -> str | None:
    """Resolve the ``-n`` parser for *shell_name*, or None if absent.

    Any shell other than ``sh``/``bash`` (``pwsh``, ``python``, ...) returns
    ``""``: a named skip in the caller, never a POSIX parse.
    """
    if shell_name == "bash":
        return shutil.which("bash") or shutil.which("sh")
    if shell_name == "sh":
        return shutil.which("sh")
    return ""


def _syntax_ok(parser: str, script: str, tmpdir: Path) -> str | None:
    """Return the parser's error text, or None when *script* parses."""
    probe = tmpdir / "probe.sh"
    probe.write_text(script if script.endswith("\n") else script + "\n", encoding="utf-8")
    result = subprocess.run([parser, "-n", str(probe)], capture_output=True, text=True, check=False)
    if result.returncode == 0:
        return None
    return (result.stderr or result.stdout).strip() or f"{parser} -n exited {result.returncode}"


def _batch_syntax_ok(parser: str, scripts: list[str]) -> bool:
    """Parse every *script* on its own; True only when all parse.

    A concatenated probe shares quotes and ``$( )`` across bodies, so
    two bodies each leaving a quote open parse clean together while
    each fails alone — a broken recipe reading as a pass. Per-body
    probes keep each verdict its own.
    """
    for script in scripts:
        result = subprocess.run(
            [parser, "-n", "/dev/stdin"],
            input=script if script.endswith("\n") else script + "\n",
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            return False
    return True


def check_files(paths: list[Path], root: Path) -> list[str]:
    """Check *paths* (relative to *root*); return error lines ([] = pass).

    Every input must yield at least one group and parse. An unreadable
    file, unparsable YAML, no shell bodies, or a missing parser is an
    error naming the file.

    Bodies across *paths* parse one per ``parser -n`` probe (the green
    gate path; a concatenated probe lets one body's open quote close
    in the next, passing two broken bodies); a failed body still names
    its own recipe or step.
    """
    errors: list[str] = []
    parser_cache: dict[str, str | None] = {}
    by_parser: dict[str, list[tuple[str, str]]] = {}
    with tempfile.TemporaryDirectory(prefix="rebrew-shell-syntax-") as tmp:
        tmpdir = Path(tmp)
        for rel in paths:
            full = root / rel
            try:
                text = full.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                errors.append(f"{rel}: unreadable ({exc}); refusing to pass an unchecked file")
                continue
            if rel.name == "Makefile":
                groups = [
                    (f"{rel}: {target}", "sh", reduce_make_expressions(body))
                    for target, body in extract_makefile_groups(text)
                ]
            elif rel.suffix in {".sh", ".bash"}:
                # Whole file is one shell body (tools/*.sh gate scripts).
                groups = [(f"{rel}: {rel.name}", "bash", text)]
            elif rel.suffix in {".yml", ".yaml"}:
                try:
                    groups = extract_yaml_run_blocks(text, rel)
                except Exception as exc:  # yaml YAMLError + shape errors: fail closed
                    errors.append(
                        f"{rel}: cannot read run blocks ({exc}); refusing to pass unchecked"
                    )
                    continue
            else:
                errors.append(
                    f"{rel}: not a checked gate file (Makefile, tools/*.sh or workflow/action YAML)"
                )
                continue
            if not groups:
                errors.append(f"{rel}: no shell bodies extracted; selector drift refuses to pass")
                continue
            for label, shell_name, script in groups:
                if shell_name not in parser_cache:
                    parser_cache[shell_name] = _parser_for(shell_name)
                parser = parser_cache[shell_name]
                if parser == "":
                    # stderr: pre-commit hides a passing hook's stdout, so a
                    # stdout skip reads as a silent pass in `make check`.
                    print(
                        f"SKIPPED-shell-syntax: {label}: shell {shell_name!r} is not "
                        "sh/bash; body not parse-checked",
                        file=sys.stderr,
                    )
                    continue
                if parser is None:
                    errors.append(
                        f"{label}: no {shell_name} on PATH to parse with "
                        "(SKIPPED-shell-syntax: install sh/bash to run this gate)"
                    )
                    continue
                by_parser.setdefault(parser, []).append((label, script))
        for parser, items in by_parser.items():
            if len(items) > 1 and _batch_syntax_ok(parser, [s for _, s in items]):
                continue
            for label, script in items:
                problem = _syntax_ok(parser, script, tmpdir)
                if problem is not None:
                    errors.append(f"{label}: shell syntax error:\n{problem}")
    return errors


def gate_files(root: Path) -> list[Path]:
    """Gate files under *root*: Makefile, tool scripts, workflows, actions, hooks."""
    files = [Path("Makefile"), Path(".pre-commit-config.yaml")]
    # rglob, not glob: a script under a tools/ subdirectory is still a
    # gate script once any hook or recipe runs it, and the shell-syntax
    # selector names nested tools/ paths the same way, so a nested
    # script cannot parse-check nowhere.
    for ext in ("*.sh", "*.bash"):
        files += sorted(p.relative_to(root) for p in (root / "tools").rglob(ext))
    # promo/ and tests/ tracked scripts too: the hook selector names
    # them (promo/encode.sh publishes the shipped mp4, tests/*.sh are
    # test helpers), so the no-argument default the hook runs must
    # parse them as well -- a selector-only trigger outside the
    # default read as a checked gate while `check_files` judged none
    # of them. rglob so a nested tests/ helper is reached the same way.
    for sub in ("promo", "tests"):
        base = root / sub
        if base.is_dir():
            files += sorted(p.relative_to(root) for p in base.rglob("*.sh"))
            files += sorted(p.relative_to(root) for p in base.rglob("*.bash"))
    files += sorted(p.relative_to(root) for p in (root / ".github" / "workflows").glob("*.y*ml"))
    files += sorted(
        p.relative_to(root) for p in (root / ".github" / "actions").glob("*/action.y*ml")
    )
    return files


DEFAULT_GATE_FILES = gate_files(Path.cwd())


def main(argv: list[str] | None = None) -> int:
    """Entry point: check the given gate files (both by default)."""
    args = list(sys.argv[1:] if argv is None else argv)
    args = [a for a in args if a != "--check"]
    root = Path.cwd()
    paths = [Path(a) for a in args] if args else gate_files(root)
    errors = check_files(paths, root)
    for line in errors:
        print(line, file=sys.stderr)
    if errors:
        print(
            "shell-syntax: FAILED (see above; recipes/run blocks must parse)",
            file=sys.stderr,
        )
        return 1
    print(f"shell-syntax: OK ({len(paths)} file(s) parse)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

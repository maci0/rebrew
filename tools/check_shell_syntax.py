"""check_shell_syntax.py — parse-check the shell no other gate parses.

Four shell bodies in this tree are read by no syntax gate today:

* ``tools/*.sh`` gate scripts. The ``shellcheck`` hook reaches them
  only when shellcheck is installed; without it the hook names a skip
  and passes, so an unbalanced conditional in a CI helper surfaced
  only when that helper next ran in CI. This whole-file parse runs
  regardless of shellcheck (``bash -n`` whenever bash exists, the
  file's declared interpreter), so the defect class fails locally too.
* ``Makefile`` recipes. The ``shellcheck`` hook selects
  ``types: [shell]``, and ``identify`` tags the Makefile ``makefile``,
  not ``shell``, so a recipe edit (an unbalanced ``if``, a missing
  ``fi``) runs no hook locally and no CI step parses it either — the
  defect surfaces only when that target happens to run.
* ``.github/actions/uv-env/action.yml`` ``run:`` blocks. ``yamllint``
  judges the YAML, never the shell inside it, and the action file has
  no ``shell`` type tag for the shellcheck hook.
* ``.github/workflows/*.yml`` ``run:`` blocks. Same gap as the action
  file, at larger scale: every CI gate's shell lives there, and an
  unbalanced conditional otherwise surfaces only when that job runs.

Full ShellCheck on any of these bodies is not sound: recipes rely on
make word-splitting idioms (``set -- $(find ...)``, unquoted
``$(UV_RUN)``) that ``enable=all`` flags by design, and ``${{...}}``
expressions are not shell at all. What is sound, and what catches the
defect class that breaks a target or job outright, is a parse:
extract each logical recipe / ``run:`` block, reduce make and GitHub
expressions to inert words, and run ``sh -n`` (``bash -n`` for
``shell: bash`` blocks). A missing ``fi`` fails here instead of at
the next ``make`` of that target or CI run of that job. Blocks whose
declared (or defaulted) shell is not ``sh``/``bash`` — e.g. a future
``shell: pwsh`` step — are skipped by name, never mangled into a
false parse.

Fail-closed contract:

* An unreadable or unparsable input file is an error, never a pass.
* A recipe group that extracts to nothing checks nothing and is
  reported as such by the caller (see ``check_files``); a file with
  zero groups is an error, so a selector drift cannot read as green.
* The shell binary is resolved on PATH (``sh``, ``bash``); when
  neither exists the caller names the skip (``SKIPPED-shell-syntax``)
  rather than passing silently — the same posture as the optional
  tool hooks.

Run from the repo root::

    python tools/check_shell_syntax.py [--check] [files...]

With no files, both gate files are checked. ``--check`` is kept for
callers that spell it (the pre-commit hook passes filenames only).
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

# A target header starts at column 0 and carries a ':' that is not
# ':=' and not inside a variable value (``VAR := ...`` / ``VAR = ...``
# never reach a recipe). Continuation lines of a wrapped header are
# indented with a tab in this tree and are consumed as part of the
# header before any recipe lines are collected.
_TARGET_RE = re.compile(r"^[^ \t#][^=]*:(?!=)")
_PLAIN_VAR_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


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

    A logical line joins backslash continuations the way make feeds
    them to the shell: backslash-newline pairs are kept verbatim, so
    a ``# comment \\`` line keeps its newline (the comment ends there
    for the shell, exactly as in a real run). Leading recipe prefixes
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
                piece = re.sub(r"^[@\-+]+", "", piece)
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

    ``$$`` → ``$`` (shell dollars), ``$@``/``$<``/... (make automatic
    variables) → ``x``, ``$1``-``$9`` stay (shell positional). Nested
    parentheses inside ``$(...)`` are balanced, so ``$(shell ...)``
    with inner calls reduces whole.
    """
    out: list[str] = []
    i = 0
    while i < len(shell):
        pair = shell[i : i + 2]
        if pair == "$(":
            depth = 1
            j = i + 2
            while j < len(shell) and depth > 0:
                if shell[j] == "(":
                    depth += 1
                elif shell[j] == ")":
                    depth -= 1
                j += 1
            inner = shell[i + 2 : j - 1] if depth == 0 else shell[i + 2 :]
            out.append("$" + inner if _PLAIN_VAR_RE.fullmatch(inner) else "x")
            i = j
        elif pair == "$$":
            out.append("$")
            i += 2
        elif shell[i] == "$" and i + 1 < len(shell) and shell[i + 1] in "@<^*?":
            out.append("x")
            i += 2
        else:
            out.append(shell[i])
            i += 1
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

    ``${{ ... }}`` GitHub expressions reduce to ``x`` (they are
    substituted before the shell runs, so the substituted text is
    what must parse). The declared ``shell:`` picks the parser:
    ``bash`` steps parse with bash, the default (``sh`` on Linux,
    ``pwsh`` elsewhere — every current step declares ``bash`` or
    relies on the Linux default) parses with sh, and any other
    declared shell (``pwsh``, ``python``) is skipped by name in
    ``check_files`` rather than parsed as POSIX shell.

    A pre-commit config (``.github``-free top level with ``repos:``)
    carries its shell in hook ``entry:`` bodies instead: entries that
    wrap a quoted program (``bash -c '…' --``) parse the quoted body,
    bare entries parse whole, and entries naming a non-shell program
    (``rebrew …``, ``uv run … python …``) are skipped by parser name
    in ``check_files`` — the wrapper's own parse is what gates here.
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
            wrapped = re.match(r"^\s*(?:sh|bash)\s+-c\s+'(.*)'\s+--\s*$", script, flags=re.S)
            if wrapped is not None:
                body, shell_name = wrapped.group(1), "bash"
            elif re.match(r"^\s*(?:sh|bash)\b", script):
                body, shell_name = script, "bash"
            else:
                body, shell_name = script, "other"
        else:
            shell = step.get("shell", "sh")
            shell_name = shell if isinstance(shell, str) else "sh"
            body = script
        label = step.get(label_key, f"step {idx}")
        label_text = label if isinstance(label, str) else f"step {idx}"
        reduced = re.sub(r"\$\{\{.*?\}\}", "x", body, flags=re.S)
        blocks.append((f"{path.name}: {label_text}", shell_name, reduced))
    return blocks


# --- Checking ---


def _parser_for(shell_name: str) -> str | None:
    """Resolve the ``-n`` parser for *shell_name*, or None if absent.

    Only ``sh``/``bash`` bodies parse here; any other declared shell
    (``pwsh``, ``python``, ...) returns ``""`` — a named skip in the
    caller, never a POSIX parse of a foreign grammar.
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


def check_files(paths: list[Path], root: Path) -> list[str]:
    """Check *paths* (relative to *root*); return error lines ([] = pass).

    Every input must yield at least one group and parse. An
    unreadable file, an unparsable YAML file, a file with no shell
    bodies, and a missing parser are each an error naming the file —
    never a silent pass.
    """
    errors: list[str] = []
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
        elif rel.suffix == ".sh":
            # Whole file is one shell body (tools/*.sh gate scripts).
            groups = [(f"{rel}: {rel.name}", "bash", text)]
        elif rel.suffix in {".yml", ".yaml"}:
            try:
                groups = extract_yaml_run_blocks(text, rel)
            except Exception as exc:  # yaml YAMLError + shape errors: fail closed
                errors.append(f"{rel}: cannot read run blocks ({exc}); refusing to pass unchecked")
                continue
        else:
            errors.append(
                f"{rel}: not a checked gate file (Makefile, tools/*.sh or workflow/action YAML)"
            )
            continue
        if not groups:
            errors.append(f"{rel}: no shell bodies extracted; selector drift refuses to pass")
            continue
        with tempfile.TemporaryDirectory(prefix="rebrew-shell-syntax-") as tmp:
            tmpdir = Path(tmp)
            for label, shell_name, script in groups:
                parser = _parser_for(shell_name)
                if parser == "":
                    # stderr, not stdout: pre-commit shows only stderr
                    # of a passing hook (stdout is verbose-only), so a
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
                problem = _syntax_ok(parser, script, tmpdir)
                if problem is not None:
                    errors.append(f"{label}: shell syntax error:\n{problem}")
    return errors


def gate_files(root: Path) -> list[Path]:
    """Gate files under *root*: Makefile, tool scripts, workflows, actions, hooks."""
    files = [Path("Makefile"), Path(".pre-commit-config.yaml")]
    files += sorted(p.relative_to(root) for p in (root / "tools").glob("*.sh"))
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

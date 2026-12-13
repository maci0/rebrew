"""Initialize a new rebrew project directory.

Usage:
    rebrew init [--target NAME] [--binary FILENAME] [--toolchain PROFILE]
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import TYPE_CHECKING, Any
lazy import hashlib
lazy import json
lazy import os
lazy import re
lazy import shutil
lazy import subprocess
lazy from collections.abc import Mapping

import typer
lazy import tomlkit
lazy from rich.markup import escape as markup_escape
lazy from rich.prompt import Confirm, Prompt

lazy from rebrew.cli import (
    EXIT_INTERRUPTED,
    EXIT_MISMATCH,
    EXIT_OK,
    error_exit,
    json_print,
    no_input_requested,
    option_default,
    stdin_is_tty,
)
lazy from rebrew.config import (
    DEFAULT_COMPILE_TIMEOUT,
    DEFAULT_PROJECT_JOBS,
    ConfigError,
    read_project_toml,
    target_module_value,
    validate_target_name,
)
lazy from rebrew.init_profiles import (
    BORLAND_CONSTRAINTS,
    DEFAULT_REBREW_TOML,
    DELPHI16_CONSTRAINTS,
    FAMILY_COUNTERPART,
    GCC_CONSTRAINTS,
    MSVC7_CONSTRAINTS,
    MSVC7_FIRST,
    MSVC8_CONSTRAINTS,
    MSVC8_FIRST,
    MSVC_COMPILER_PRODUCT_OFFSET,
    MSVC_CONSTRAINTS,
    profile_defaults,
    profile_families,
    profile_hint,
    withdrawn_profile_reason,
)
lazy from rebrew.metadata.storage import metadata_store
lazy from rebrew.theme import RICH_STYLES

if TYPE_CHECKING:
    from rebrew.toolchain_detect import ToolchainInfo
lazy from rebrew.compiler.toolchain import toolchain_link_candidates
lazy from rebrew.utils import (
    ascii_slug,
    atomic_write_bytes,
    atomic_write_text,
    console,
    file_bytes_equal,
    file_lock,
    read_json_text,
    resolved_path,
    sha256_file,
    shell_join,
    shell_quote,
    untrusted_ident,
)

logger = logging.getLogger(__name__)

app = typer.Typer(
    help="Initialize a new rebrew project directory.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew init\n\n"
        "  rebrew init --target mygame --binary mygame.exe\n\n"
        "  rebrew init --toolchain gcc-14.2.0\n\n"
        "  rebrew init --refresh-agents\n\n"
        "[dim]Creates rebrew-project.toml, project instructions and skills, and source/binary directories. Defaults to msvc-6.0 and program.exe. Place reference binaries in original/. --refresh-agents updates generated instructions while preserving the project-owned section. Use rebrew intake for guided binary onboarding.[/dim]\n\n"
        "[bold]Toolchains:[/bold]\n\n"
        "  rebrew toolchain list\n\n"
        "[dim]All shipped profiles compile in Docker. Pull or build the selected image before compiling; there is no host compiler fallback.[/dim]\n\n"
    ),
)


_DEFAULT_AGENTS_MD_TEMPLATE = Path(__file__).parent / "AGENTS.md.template"
_AGENTS_MD_TEMPLATE = _DEFAULT_AGENTS_MD_TEMPLATE
_NON_SLUG_RE = re.compile(r"[^a-z0-9_]+")
_MSVC_PROFILE_RE = re.compile(r"msvc-(ppc-)?(\d+)\.")

# Everything from this line to the end of AGENTS.md belongs to the project:
# a refresh renders the template above it and keeps the rest verbatim.
AGENTS_PROJECT_MARKER = "<!-- rebrew: project rules below, kept by --refresh-agents -->"
_AGENTS_PROJECT_MARKER_LEN = len(AGENTS_PROJECT_MARKER)


def _agents_project_tail(path: Path) -> str:
    """Return the project-owned tail of an existing AGENTS.md, marker included."""
    try:
        text = path.read_text(encoding="utf-8-sig", newline="")
    except OSError:
        return ""
    pos = 0
    text_len = len(text)
    while True:
        idx = text.find(AGENTS_PROJECT_MARKER, pos)
        if idx == -1:
            return ""
        end = idx + _AGENTS_PROJECT_MARKER_LEN
        at_start = idx == 0 or text[idx - 1] in "\r\n"
        at_end = end == text_len or text[end] in "\r\n"
        if at_start and at_end:
            return text[idx:]
        pos = idx + 1


_AGENT_SKILLS_SRC = Path(__file__).parent / "agent-skills"
_DEFAULT_PRINCIPLES_SRC = Path(__file__).parent / "PRINCIPLES.md"
_PRINCIPLES_SRC = _DEFAULT_PRINCIPLES_SRC

_PACKAGED_TEXT_CACHE_LOCK = threading.Lock()
_AGENTS_MD_TEMPLATE_CACHE: str | None = None
_PRINCIPLES_BYTES_CACHE: bytes | None = None


def _read_agents_md_template() -> str:
    """Read ``AGENTS.md.template``, memoizing the default packaged path."""
    global _AGENTS_MD_TEMPLATE_CACHE
    if _AGENTS_MD_TEMPLATE != _DEFAULT_AGENTS_MD_TEMPLATE:
        return _AGENTS_MD_TEMPLATE.read_text(encoding="utf-8")
    with _PACKAGED_TEXT_CACHE_LOCK:
        cached = _AGENTS_MD_TEMPLATE_CACHE
        if cached is not None:
            return cached
    text = _AGENTS_MD_TEMPLATE.read_text(encoding="utf-8")
    with _PACKAGED_TEXT_CACHE_LOCK:
        if _AGENTS_MD_TEMPLATE_CACHE is None:
            _AGENTS_MD_TEMPLATE_CACHE = text
        return _AGENTS_MD_TEMPLATE_CACHE


def _read_principles_bytes() -> bytes:
    """Read packaged ``PRINCIPLES.md``, memoizing the default packaged path."""
    global _PRINCIPLES_BYTES_CACHE
    src = _require_packaged_asset(_PRINCIPLES_SRC)
    if src != _DEFAULT_PRINCIPLES_SRC:
        return src.read_bytes()
    with _PACKAGED_TEXT_CACHE_LOCK:
        cached = _PRINCIPLES_BYTES_CACHE
        if cached is not None:
            return cached
    data = src.read_bytes()
    with _PACKAGED_TEXT_CACHE_LOCK:
        if _PRINCIPLES_BYTES_CACHE is None:
            _PRINCIPLES_BYTES_CACHE = data
        return _PRINCIPLES_BYTES_CACHE


def _require_packaged_asset(path: Path) -> Path:
    """*path* when the install carries it, else a failure naming the gap.

    ``package-data`` is the only thing that puts these files in the wheel, so a
    glob that stops matching leaves an install that imports fine and then
    renders a project with no principles and no skills.  Skipping quietly
    would report success on an incomplete artifact.
    """
    if not path.exists():
        raise FileNotFoundError(
            f"packaged asset missing: {path.name} (expected at {path}); "
            "the rebrew install is incomplete"
        )
    return path


# Records each file rebrew rendered into .agents/skills with its digest, so a
# refresh can drop files the packaged tree no longer ships.
_SCAFFOLD_MANIFEST = ".agents/skills/.rebrew-scaffold.json"
#: Serializes scaffold write/prune/manifest publish in-process; paired with a
#: per-project ``file_lock`` on the manifest sidecar so concurrent
#: ``--refresh-agents`` / init skill installs (ops workers, parallel lint
#: refresh) cannot prune a peer's freshly written skill or drop peer keys
#: from the manifest (same shape as stock digests / signature install).
_SCAFFOLD_REFRESH_LOCK = threading.Lock()


def _scaffold_lock_path(cwd: Path) -> Path:
    """Advisory lock for one project's scaffold write/prune (under ``.agents/``).

    Kept beside ``.agents/``, not under ``skills/``: a refused-only skill
    install must leave ``skills/`` empty, and skill-tree listings must not
    treat the lock as scaffold content.
    """
    return cwd / ".agents" / ".rebrew-scaffold.lock"


def warn_profile_family_mismatch(profile: str, tc: ToolchainInfo) -> None:
    """Warn when a high-confidence compiler-family detection contradicts the
    chosen profile: a Zig-built DLL with an ``msvc-6.0`` profile can never
    byte-match, so say so at init instead of after the first verify."""
    family = getattr(tc, "family", "") or ""
    expected = profile_families().get(profile)
    if not expected or family in expected or family == "unknown":
        return
    if getattr(tc, "confidence", "") != "high":
        return
    hint = getattr(tc, "version_hint", "") or ""
    alt = FAMILY_COUNTERPART.get(family)
    alt_msg = f" — use --toolchain {alt}" if alt else ""
    console.print(
        f"[yellow]warning:[/yellow] binary looks like {family}"
        f"{' ' + hint if hint else ''} (high confidence) but profile is "
        f"'{profile}'{alt_msg}; byte matching will not converge"
    )


def warn_profile_mismatch(profile: str, binary_format: str, arch: str) -> None:
    """Warn when the chosen compiler profile contradicts the detected binary.

    The config is still written with the detected format/arch (so doctor's
    alignment check sees the truth), but the user is told up front: a
    16-bit binary with a 32-bit profile would otherwise fail doctor
    immediately after init.  The 16-bit profile set is derived from the
    registry-merged defaults so newly added 16-bit profiles (borland-3.1,
    watcom-2.0-win16, ...) are covered automatically instead of a hardcoded list.
    """
    defaults = profile_defaults()
    profile_arch = defaults.get(profile, {}).get("arch", "")
    if not profile_arch or not arch:
        return
    is_16_arch = arch == "x86_16"
    is_16_profile = profile_arch == "x86_16"
    if is_16_arch == is_16_profile:
        return
    if is_16_arch:
        _bitness_16 = {name for name, cfg in defaults.items() if cfg.get("arch") == "x86_16"}
        msg = (
            f"detected a 16-bit binary ({binary_format}/{arch}) but profile "
            f"'{profile}' is a 32-bit compiler — switch to --toolchain "
            f"{'/'.join(sorted(_bitness_16))} for byte matching (or document "
            "functions as blockers)"
        )
        # Console is stderr, the --json stdout payload stays pure JSON.
        console.print(f"[yellow]warning:[/yellow] {msg}")
    else:
        msg = (
            f"profile '{profile}' is a 16-bit compiler but the binary is "
            f"{binary_format}/{arch} — use a 32-bit profile (e.g. msvc-6.0)"
        )
        console.print(f"[yellow]warning:[/yellow] {msg}")


def _guess_compiler_profile(tc: ToolchainInfo, binary: Path | None) -> str | None:
    """Pick the best-matching rebrew profile for a detected toolchain family.

    Delegates to the shared :func:`rebrew.toolchain_detect.suggest_profile`
    (the single source of truth for family→profile selection, used by init,
    intake, and doctor), falling back to ``FAMILY_COUNTERPART`` for
    families without a compat set.
    """
    from rebrew.toolchain_detect import suggest_profile

    guess = suggest_profile(tc, binary)
    return guess if guess is not None else FAMILY_COUNTERPART.get(tc.family)


def _detect_binary_format(path: Path) -> tuple[str, str] | None:
    """Detect ``(format, arch)`` from a binary already placed in original/.

    The shared detector handles PE, ELF, Mach-O, NE, and MZ. The explicit
    NE/MZ probes provide a fallback. Return ``None`` to keep profile defaults
    when the binary format is unknown.
    """
    from rebrew.formats.binary_loader import detect_format_and_arch, is_mz, is_ne

    try:
        fmt, arch = detect_format_and_arch(path)
        if fmt and arch:
            return fmt, arch
    except Exception:
        logger.debug("PE/ELF/Mach-O detection failed for %s", path, exc_info=True)
    # Fall back to the direct NE and MZ probes.
    try:
        if is_ne(path):
            return "ne", "x86_16"
        if is_mz(path):
            return "mz", "x86_16"
    except Exception:
        logger.debug("NE/MZ probe failed for %s", path, exc_info=True)
    return None


def _iter_skill_tree_files(root: Path) -> list[Path]:
    """Regular files under *root*, never following symlinks out of the tree.

    Community skills (``REBREW_SKILLS_DIR``) are untrusted overlays: a symlink
    to ``/etc/passwd`` or a directory junction outside the skill tree must not
    be read into ``.agents/skills`` (content exfiltration via ``rebrew init``).
    """
    try:
        root_resolved = root.resolve()
    except OSError as exc:
        logger.warning("cannot resolve skill tree root %s: %s; no skill files read", root, exc)
        return []
    found: list[Path] = []
    # Recursive scandir skipping symlinked directories and symlinked files
    # avoids descending into external trees and uses d_type without extra
    # stat/resolve syscalls per entry.
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            src = Path(entry.path)
                            if not src.resolve().is_relative_to(root_resolved):
                                continue
                            found.append(src)
                    except OSError as exc:
                        logger.warning(
                            "skipping unreadable skill file %s: %s; skill install will be incomplete",
                            entry.path,
                            exc,
                        )
        except OSError as exc:
            logger.warning(
                "skipping unreadable skill file %s: %s; skill install will be incomplete",
                current,
                exc,
            )
    found.sort()
    return found


#: Packaged skill bytes, read once per process (``agent_skill_files`` runs on
#: every lint scaffold check and refresh; the 23-file, ~244K tree is static).
#: ``REBREW_SKILLS_DIR`` overlays are read fresh each call, so edits apply
#: without a restart. Locked because lint may check targets concurrently.
_PACKAGED_SKILL_CACHE_LOCK = threading.Lock()
_PACKAGED_SKILL_CACHE: dict[str, bytes] | None = None
_PACKAGED_SKILL_MARKER_KEYS: frozenset[str] = frozenset()
_TARGET_MARKER = b"<target>"


def _packaged_skill_snapshot() -> tuple[dict[str, bytes], frozenset[str]]:
    """Return ``(packaged_bytes, marker_keys)`` memoized for this process."""
    global _PACKAGED_SKILL_CACHE, _PACKAGED_SKILL_MARKER_KEYS
    with _PACKAGED_SKILL_CACHE_LOCK:
        cached = _PACKAGED_SKILL_CACHE
        if cached is not None:
            return cached, _PACKAGED_SKILL_MARKER_KEYS
    # Build outside the lock: the tree is ~244K across dozens of files, and
    # holding ``_PACKAGED_SKILL_CACHE_LOCK`` across those reads starved
    # concurrent lint scaffold checks that share this memo (same shape as
    # walk-up / TOML cache validation).
    built = {
        src.relative_to(_AGENT_SKILLS_SRC).as_posix(): src.read_bytes()
        for src in _iter_skill_tree_files(_require_packaged_asset(_AGENT_SKILLS_SRC))
    }
    marker_keys = frozenset(
        rel for rel, data in built.items() if rel.endswith(".md") and _TARGET_MARKER in data
    )
    with _PACKAGED_SKILL_CACHE_LOCK:
        if _PACKAGED_SKILL_CACHE is None:
            _PACKAGED_SKILL_CACHE = built
            _PACKAGED_SKILL_MARKER_KEYS = marker_keys
        return _PACKAGED_SKILL_CACHE, _PACKAGED_SKILL_MARKER_KEYS


def _packaged_skill_files() -> dict[str, bytes]:
    """Packaged skill bytes by relative path, memoized for this process."""
    cached, _ = _packaged_skill_snapshot()
    return dict(cached)


def agent_skill_files(target_name: str) -> dict[str, bytes]:
    """Expected ``.agents/skills`` contents: relative path -> bytes.

    Public because two callers need the same answer: ``rebrew init`` (initial
    copy and ``--refresh-agents``), and ``rebrew lint``'s scaffold check (W033),
    which must not re-derive the render and drift from it.

    Packaged skills first, then user/community skills from
    ``REBREW_SKILLS_DIR`` (a user skill with the same name overrides the
    packaged one, the same overlay semantics ``rebrew skills list`` serves),
    then the ``<target>`` substitution over ``.md`` files.  One source of truth
    for the initial copy and a later refresh/check."""
    packaged, marker_keys = _packaged_skill_snapshot()
    replacement = target_name.encode("utf-8")

    from rebrew.skills import parse_frontmatter, read_skill_md, safe_skill_name, user_skills_dir

    user_skills = user_skills_dir()
    if user_skills is None or not user_skills.is_dir():
        if not marker_keys:
            return dict(packaged)
        return {
            rel: data.replace(_TARGET_MARKER, replacement) if rel in marker_keys else data
            for rel, data in packaged.items()
        }

    files: dict[str, bytes] = dict(packaged)
    overlay_keys: set[str] = set()
    for skill_dir in sorted(user_skills.iterdir()):
        # Even with a sanitized output name, rglob could follow a symlinked
        # skill directory into an arbitrary host tree.
        if skill_dir.is_symlink() or not skill_dir.is_dir():
            continue
        skill_md = skill_dir / "SKILL.md"
        if skill_md.is_symlink() or not skill_md.is_file():
            continue
        # Merge by canonical name (frontmatter or dir name, as in
        # `rebrew skills list`): a user "rebrew-workflow" replaces the
        # packaged one.
        fm = parse_frontmatter(read_skill_md(skill_md))
        name = safe_skill_name(fm.get("name") or skill_dir.name)
        if not name:
            continue
        for src in _iter_skill_tree_files(skill_dir):
            rel = src.relative_to(skill_dir).as_posix()
            if Path(rel).is_absolute() or ".." in Path(rel).parts:
                continue
            key = f"{name}/{rel}"
            files[key] = src.read_bytes()
            overlay_keys.add(key)

    return {
        rel: (
            data.replace(_TARGET_MARKER, replacement)
            if (rel in overlay_keys and rel.endswith(".md"))
            or (rel not in overlay_keys and rel in marker_keys)
            else data
        )
        for rel, data in files.items()
    }


def _load_scaffold_manifest(cwd: Path) -> dict[str, str]:
    """Rendered-path -> digest of the bytes rebrew wrote, from the last render.

    An unreadable or foreign manifest yields no entries, which leaves every
    file on disk untouched rather than guessing what rebrew owns.
    """
    manifest = cwd / _SCAFFOLD_MANIFEST
    try:
        data = json.loads(read_json_text(manifest))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        # An unreadable manifest is not "nothing owned": the refresh keeps
        # every file, so corruption silently disables pruning.
        logger.warning("scaffold manifest %s unreadable (%s); nothing pruned", manifest, exc)
        return {}
    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, dict):
        return {}
    return {str(rel): str(digest) for rel, digest in files.items()}


def _write_scaffold_manifest(cwd: Path, rendered: dict[str, bytes]) -> None:
    """Record *rendered* (path relative to the project root -> bytes) as
    rebrew-owned so the next refresh can prune what it no longer ships."""
    payload = {
        "version": 1,
        "files": {rel: hashlib.sha256(data).hexdigest() for rel, data in sorted(rendered.items())},
    }
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    manifest_path = cwd / _SCAFFOLD_MANIFEST
    if manifest_path.is_file() and file_bytes_equal(manifest_path, text.encode("utf-8")):
        return
    atomic_write_text(manifest_path, text)


_SKILLS_REL_ROOT = Path(".agents/skills")


def _stale_scaffold_files(
    cwd: Path, expected: dict[str, bytes], manifest: dict[str, str]
) -> list[tuple[str, str]]:
    """Files a previous render left behind that this one no longer produces.

    Only paths rebrew itself wrote are considered, and a file whose bytes
    changed since (hand-edited) is reported, never deleted.
    """
    stale: list[tuple[str, str]] = []
    cwd_resolved = resolved_path(cwd)
    for rel, digest in sorted(manifest.items()):
        if rel in expected:
            continue
        # The manifest is an on-disk file in the project: an entry must stay
        # inside it, or a tampered one could aim a delete outside.
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            continue
        path = cwd / rel
        if not resolved_path(path).is_relative_to(cwd_resolved):
            continue
        if not rel_path.is_relative_to(_SKILLS_REL_ROOT):
            logger.warning("ignored non-skill scaffold manifest entry %r", rel)
            continue
        if not path.is_file():
            continue
        # Streamed digest: read_bytes()+_file_digest pinned each stale
        # scaffold file whole in memory only to hash it (same pattern as
        # sha256_file's other callers).
        reason = "stale" if sha256_file(path) == digest else "stale-modified"
        stale.append((rel, reason))
    return stale


def _prune_stale_scaffold(
    cwd: Path, stale: list[tuple[str, str]], *, owned_digests: Mapping[str, str]
) -> list[str]:
    """Delete untouched stale scaffold files; keep (and return) edited ones.

    *owned_digests* is the manifest snapshot the stale list was built from.
    Re-check that digest under the caller's scaffold lock before unlink: a
    peer refresh (or hand-edit) that changed the bytes since the scan must
    keep the file, not delete the peer's write.
    """
    kept: list[str] = []
    for rel, reason in stale:
        if reason != "stale":
            kept.append(rel)
            continue
        path = cwd / rel
        expected_digest = owned_digests.get(rel)
        try:
            if not path.is_file():
                continue
            if expected_digest is None or sha256_file(path) != expected_digest:
                # Concurrent refresh or hand-edit changed the bytes since the scan.
                kept.append(rel)
                continue
        except OSError:
            kept.append(rel)
            continue
        path.unlink(missing_ok=True)
        parent = path.parent
        # Reap emptied skill directories, but keep .agents/ itself.
        while parent != cwd and parent.name != ".agents" and parent.is_dir():
            try:
                if any(parent.iterdir()):
                    break
                parent.rmdir()
            except OSError:
                # Peer refresh recreated an entry, or the dir vanished.
                break
            parent = parent.parent
    return kept


def _copy_agent_skills(dest: Path, target_name: str, *, json_output: bool = False) -> None:
    """Write the packaged agent-skills into *dest*/.agents/skills (see
    :func:`agent_skill_files`)."""
    files = agent_skill_files(target_name)
    if not files:
        console.print("[yellow]warning:[/yellow] agent-skills not found in package; skipping.")
        return

    dest_skills = dest / ".agents" / "skills"
    dest_root = resolved_path(dest_skills)
    refused = 0
    planned: list[tuple[Path, Path, bytes]] = []
    for rel, data in files.items():
        # REBREW_SKILLS_DIR overlays feed this map: refuse absolute paths and
        # ``..`` so a hostile tree cannot write outside ``.agents/skills``.
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            console.print(
                f"[yellow]warning:[/yellow] skipping unsafe skill path {markup_escape(repr(rel))}"
            )
            refused += 1
            continue
        out = resolved_path(dest_skills / rel_path)
        if not out.is_relative_to(dest_root):
            console.print(
                f"[yellow]warning:[/yellow] skipping escaping skill path {markup_escape(repr(rel))}"
            )
            refused += 1
            continue
        planned.append((rel_path, out, data))

    if not planned:
        if refused:
            console.print(
                f"[yellow]warning:[/yellow] no agent-skills written ({refused} path(s) skipped)."
            )
        return

    written = 0
    rendered: dict[str, bytes] = {}
    created_dirs: set[Path] = set()
    # Same lock as ``_refresh_agents``: init skill install and a concurrent
    # refresh must not interleave write/prune/manifest on this tree.
    (dest / ".agents").mkdir(parents=True, exist_ok=True)
    with _SCAFFOLD_REFRESH_LOCK, file_lock(_scaffold_lock_path(dest)):
        for rel_path, out, data in planned:
            parent = out.parent
            if parent not in created_dirs:
                parent.mkdir(parents=True, exist_ok=True)
                created_dirs.add(parent)
            # Skip byte-equal files so reruns keep mtimes and report no false
            # regeneration. Atomic + durable: a crash must not truncate a skill
            # the manifest still claims.
            if not out.is_file() or not file_bytes_equal(out, data):
                atomic_write_bytes(out, data)
                written += 1
            rendered[rel_path.as_posix()] = data

        if rendered:
            _write_scaffold_manifest(
                dest, {f".agents/skills/{rel}": data for rel, data in rendered.items()}
            )

    if written and not json_output:
        console.print("[green]Created .agents/skills/[/] (workflow instructions)")
    if not written and refused:
        console.print(
            f"[yellow]warning:[/yellow] no agent-skills written ({refused} path(s) skipped)."
        )


def _write_completion_scripts(project_root: Path) -> list[Path]:
    """Generate bash/zsh/fish completion scripts for the umbrella CLI.

    The installed CLI enables Typer's completion protocol
    (``_REBREW_COMPLETE`` env var) on demand, with no live
    ``--show-completion`` flag, so ``rebrew init --write-completions``
    generates all three shells explicitly under ``completions/``.

    The scripts must use Typer's templates (``complete_bash`` style): the
    umbrella command is a Typer command, whose completion entry point
    parses that instruction order and looks the shell up in Typer's
    registry. Upstream click's scripts (``bash_complete``) parse as
    instruction ``bash`` and fail with "Shell complete not supported".
    """
    from typer._completion_shared import get_completion_script

    prog_name = "rebrew"
    complete_var = f"_{prog_name.replace('-', '_').replace('.', '_')}_COMPLETE".upper()

    out_dir = project_root / "completions"
    out_dir.mkdir(exist_ok=True)
    written: list[Path] = []
    for shell in ("bash", "zsh", "fish"):
        script = get_completion_script(prog_name=prog_name, complete_var=complete_var, shell=shell)
        dest = out_dir / f"rebrew.{shell}"
        atomic_write_text(dest, script, encoding="utf-8")
        written.append(dest)
    return written


#: Vendored tools/ subdirectory per compiler profile (for --link-tools-from).
_PROFILE_TOOLS: dict[str, str] = {
    "msvc-4.0": "MSVC400",
    "msvc-4.2": "msvc/4.2-win32",
    "msvc-5.0": "msvc/5.0-win32",
    "msvc-6.0": "msvc/6.0-win32",
    "msvc-6.0-sp1": "msvc/6.0-sp1-win32",
    "msvc-6.0-sp2": "msvc/6.0-sp2-win32",
    "msvc-6.0-sp4": "msvc/6.0-sp4-win32",
    "msvc-9.0-sp1": "msvc/9.0-sp1-win32",
    "msvc-11.0": "msvc/11.0-win32",
    "msvc-7.0": "msvc/7.0-win32",  # VC 7.0 RTM (cl 13.00.9466)
    "borland-5.5": "borland/5.5-win32",
    "borland-2.0": "borland/2.0-win16",
    "borland-3.1": "borland/3.1-win16",
}


def _link_toolchain(
    cwd: Path,
    compiler_profile: str,
    master: Path,
    json_output: bool,
) -> Path | None:
    """Link the profile's toolchain into ``toolchain/`` from a shared installation.

    The profile's ``compiler.command`` references ``toolchain/<rel>/...``
    relative to the project root; one symlink makes that resolve to the
    master installation (e.g. ``~/zine/tools``).  Returns the linked path,
    or None when the profile has no vendored toolchain dir.

    Exits with a message naming the symlink constraint when the project
    filesystem cannot create one; the generated ``compiler.command`` points
    at ``toolchain/<rel>``, so a missing link is a hard error, not a warning.
    """
    tools_name = _PROFILE_TOOLS.get(compiler_profile)
    if tools_name is None:
        console.print(
            "[yellow]warning:[/yellow] "
            f"profile '{compiler_profile}' has no vendored toolchain dir — nothing to link"
        )
        return None

    candidates = toolchain_link_candidates(compiler_profile) or [tools_name]
    source: Path | None = None
    for cand in candidates:
        cand_path = Path(master).expanduser() / cand
        if cand_path.is_dir():
            source = cand_path
            break
    if source is None:
        error_exit(
            f"Toolchain not found in {Path(master).expanduser()} "
            f"(looked for {', '.join(candidates)})",
            json_mode=json_output,
        )

    rel = source.relative_to(Path(master).expanduser())
    target = cwd / "toolchain" / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink() or target.exists():
        console.print(
            f"[yellow]toolchain/{markup_escape(str(rel))} already exists; leaving it as-is[/]"
        )
        return target

    try:
        target.symlink_to(source, target_is_directory=True)
    except OSError as exc:
        # exFAT/FAT32, some CIFS/NFS mounts and Windows without Developer Mode
        # lack symlink(2). compiler.command will point at toolchain/<rel>, so
        # fail loud naming the constraint, not with a traceback.
        error_exit(
            f"cannot symlink toolchain/{rel} -> {source}: {exc}. "
            "The project filesystem has no symlink support "
            "(exFAT/FAT32 volumes and some network mounts cannot create one). "
            "Init the project on a filesystem that does, or copy the toolchain "
            "into place by hand and re-run without --link-tools-from.",
            json_mode=json_output,
        )
    if not json_output:
        console.print(
            f"[green]Linked toolchain/{markup_escape(str(rel))} -> {markup_escape(str(source))}[/]"
        )
    return target


def _toml_basic(value: str) -> str:
    """Return *value* escaped as the body of a TOML basic string."""
    return tomlkit.string(value).as_string()[1:-1]


def _rewrite_compiler_paths(toml_content: str, layout: tuple[str, str, str]) -> str:
    """Point the generated ``[compiler]`` section of *toml_content* at *layout*
    (command, includes, libs) and return the rewritten text.

    Used after ``--link-tools-from`` may have surfaced a better toolchain
    layout than the pre-write resolution saw.  Rewriting the content rather
    than the file keeps every fallible step ahead of the guard write: a second
    read-modify-write of the written TOML could fail with the "already
    initialized" marker in place, stranding the project.
    """
    cmd, inc, lib = layout
    doc = tomlkit.parse(toml_content)
    compiler = doc.get("compiler", tomlkit.table())
    compiler["command"] = cmd
    if inc:
        compiler["includes"] = inc
    if lib:
        compiler["libs"] = lib
    doc["compiler"] = compiler
    return tomlkit.dumps(doc)


# ---------------------------------------------------------------------------
# Interactive onboarding wizard (TTY only -- `--no-wizard`/`--json` opt out).
# ---------------------------------------------------------------------------

#: Binary candidates the wizard offers when picking the target binary.
_WIZARD_BINARY_GLOBS = ("*.exe", "*.dll", "*.sys", "*.bin", "*.com")


def _wizard_active(wizard: bool, json_output: bool, ctx: typer.Context | None) -> bool:
    """True when the onboarding wizard may prompt.

    All four conditions must hold: the ``--wizard`` flag (default on), not
    ``--json``, a typer context (only CLI entry passes one; direct Python
    calls get ``None`` and keep the non-wizard flow byte-identical), and an
    actual TTY on stdin.  Tests monkeypatch this to force the gate on/off.
    """
    return wizard and not json_output and ctx is not None and stdin_is_tty()


def _wizard_param_explicit(ctx: typer.Context, param_name: str) -> bool:
    """True when *param_name* came from the CLI (not the option default)."""
    try:
        src = ctx.get_parameter_source(param_name)
    except Exception:  # param unknown to the context: assume explicit
        logger.debug(
            "parameter source unreadable for %r; assuming explicit", param_name, exc_info=True
        )
        return True
    if src is None:
        return False
    # Name comparison, not identity: typer>=0.25 vendors click
    # (typer._click) with its own ParameterSource enum.
    return getattr(src, "name", "") != "DEFAULT"


def _binary_stem_target(binary_name: str) -> str | None:
    """Sanitized target name from the binary stem (``mini_pe.exe`` -> ``mini_pe``).

    ``ascii_slug`` keeps accented Latin letters (``Café.exe`` -> ``cafe``,
    ``Über.exe`` -> ``uber``) instead of deleting them, and expands sharp s
    (``straße.exe`` -> ``strasse``).  A stem with no Latin to keep at all
    (``日本語.exe``) yields ``None`` so the caller keeps its own default
    rather than being offered a name that is not the binary's.
    """
    stem = _NON_SLUG_RE.sub("_", ascii_slug(Path(binary_name).stem)).strip("_")
    return stem or None


def _prompt_target_name(binary_name: str, target_name: str) -> str:
    """Ask for a usable target name, correcting mistakes before confirmation."""
    stem = _binary_stem_target(binary_name)
    default = stem or target_name
    while True:
        answer = Prompt.ask("Target name", default=default, console=console) or target_name
        try:
            return validate_target_name(answer)
        except ConfigError as exc:
            # Correct at the field, not after every later question in main().
            console.print(untrusted_ident(exc), style=RICH_STYLES["yellow"], markup=False)
            console.print(
                "Use a single name without path separators.",
                style=RICH_STYLES["yellow"],
                markup=False,
            )
            default = target_name


def _resolve_manual_binary(cwd: Path, raw: str) -> str:
    """Validate a manually entered binary path/name and return its name.

    Accepts ``name``, ``original/name``, or a relative/absolute path to an
    existing file; the returned value is always the bare binary name (an
    ``original/`` prefix is stripped by the caller's normalization)."""
    p = Path(raw)
    candidates = [p] if p.is_absolute() else [p, cwd / "original" / raw]
    if not any(c.is_file() for c in candidates):
        console.print(
            f"[{RICH_STYLES['yellow']}]No such file — keeping the value as-is: "
            f"{markup_escape(raw)}[/]"
        )
    name = Path(raw).name
    return name or raw


def _prompt_binary(cwd: Path, binary_name: str) -> str:
    """Wizard step 1: pick (or enter) the target binary.

    Scans ``original/`` first, then the cwd root (non-recursive) for known
    binary extensions and offers the hits as numbered choices plus an
    "m" (manual path/name) option; manual input keeps the value on Enter
    and validates the path with a warning when nothing exists there.  Enter
    takes the choice the list marks default: the preset binary when listed,
    else the first listed binary."""
    found: list[Path] = []
    for base in (cwd / "original", cwd):
        if not base.is_dir():
            continue
        for glob in _WIZARD_BINARY_GLOBS:
            # Non-recursive, directory-filtered scan; sorted for stable orders.
            found.extend(sorted(p for p in base.glob(glob) if p.is_file()))
    if not found:
        if (cwd / "original" / binary_name).is_file() or (cwd / binary_name).is_file():
            return binary_name
        return _resolve_manual_binary(
            cwd, Prompt.ask("Binary path or name", default=binary_name, console=console)
        )
    labels = [p.relative_to(cwd).as_posix() if p.is_relative_to(cwd) else str(p) for p in found]
    # Enter takes the listed default: the preset binary if listed, else the
    # first listed one (the preset then only via `m`).
    default_index = next((i for i, p in enumerate(found, 1) if p.name == binary_name), 1)
    console.print("[bold]Select the target binary:[/bold]")
    for i, label in enumerate(labels, 1):
        suffix = " (default)" if i == default_index else ""
        console.print(f"  {i}. {markup_escape(label)}{suffix}")
    console.print("  m. enter a path/name manually")
    options = [str(i) for i in range(1, len(labels) + 1)] + ["m"]
    choice = Prompt.ask("Binary", choices=options, default=str(default_index), console=console)
    if choice == "m":
        return _resolve_manual_binary(
            cwd, Prompt.ask("Binary path or name", default=binary_name, console=console)
        )
    return Path(labels[int(choice) - 1]).name


def _suggested_profile(cwd: Path, binary_name: str) -> tuple[str | None, str]:
    """Detect the toolchain of the chosen binary and suggest a profile.

    Returns ``(suggestion, summary)``; ``summary`` is a one-line detection
    report (family/hint/format/arch) printed by the caller; empty when the
    binary is missing or detection failed (best-effort)."""
    from rebrew.toolchain_detect import detect_toolchain

    candidates = [cwd / "original" / binary_name, cwd / binary_name]
    binary_path = next((p for p in candidates if p.is_file()), None)
    if binary_path is None:
        return None, ""
    summary = f"binary: {binary_path.relative_to(cwd)}"
    detected = _detect_binary_format(binary_path)
    if detected is not None:
        summary += f" — {detected[0]}/{detected[1]}"
    try:
        tc = detect_toolchain(binary_path)
    except Exception as exc:  # bad/unknown binaries are fine, but say so
        # Without a suggestion the prompt falls back to the shipped default,
        # so Enter would write a profile detection never endorsed.
        summary += f"; toolchain detection failed: {exc}"
        return None, summary
    if tc.family or tc.version_hint:
        summary += f"; toolchain: {tc.family} {tc.version_hint} ({tc.confidence})".strip()
    return _guess_compiler_profile(tc, binary_path), summary


def _run_wizard(
    ctx: typer.Context,
    cwd: Path,
    target_name: str,
    binary_name: str,
    compiler_profile: str,
    write_completion_scripts: bool,
) -> tuple[str, str, str, bool]:
    """Interactive onboarding: binary, profile, target name, completions.

    Resolves only the four wizard-covered inputs; every parameter passed
    explicitly on the command line keeps its value.  Aborting at the final
    confirmation exits without writing anything.  Ctrl+C at any prompt echoes
    the same nothing-written recovery as declining there, then the interrupt
    propagates to the shared 130 report."""
    if ctx is None:
        # Direct Python call: no parameter-source information, treat every
        # value as user-provided and return the inputs unchanged.
        return target_name, binary_name, compiler_profile, write_completion_scripts
    covered = ("binary_name", "compiler_profile", "target_name", "write_completion_scripts")
    needed = [p for p in covered if not _wizard_param_explicit(ctx, p)]
    if not needed:
        # Fully flagged: nothing to ask, zero prompts even on a TTY.
        return target_name, binary_name, compiler_profile, write_completion_scripts

    console.print("[bold]rebrew init — onboarding wizard[/] (pass --no-wizard to skip)")
    # Answers sync into this dict as each prompt returns, so a Ctrl+C mid-flow
    # echoes what was collected rather than the entry defaults.
    answers: dict[str, Any] = {
        "target_name": target_name,
        "binary_name": binary_name,
        "compiler_profile": compiler_profile,
        "write_completion_scripts": write_completion_scripts,
    }
    try:
        return _wizard_questions(ctx, cwd, needed, answers)
    except (KeyboardInterrupt, EOFError) as exc:
        # Ctrl+C/Ctrl+D aborts like declining the summary: nothing written,
        # and the answers let a rerun reproduce it. Say so before re-raising
        # to the shared interrupted report, which names no next step.
        console.print(
            "Aborted — nothing was written. Re-run with flags to skip the wizard:\n  "
            + shell_join(
                [
                    "rebrew",
                    "init",
                    "--no-wizard",
                    "--target",
                    answers["target_name"],
                    "--binary",
                    answers["binary_name"],
                    "--toolchain",
                    answers["compiler_profile"],
                ]
                + (["--write-completions"] if answers["write_completion_scripts"] else [])
            )
        )
        # Rich raises EOFError, which click turns into Abort (exit 1, the
        # mismatch code); SystemExit bypasses it so Ctrl+D exits 130.
        if isinstance(exc, EOFError):
            raise SystemExit(EXIT_INTERRUPTED) from None
        raise


def _wizard_questions(
    ctx: typer.Context,
    cwd: Path,
    needed: list[str],
    answers: dict[str, Any],
) -> tuple[str, str, str, bool]:
    """Ask every wizard question, then confirm the settings summary.

    Each answer lands in *answers* as its prompt returns, so the caller can
    echo the collected values if the reader interrupts a later prompt."""
    target_name = answers["target_name"]
    binary_name = answers["binary_name"]
    compiler_profile = answers["compiler_profile"]
    write_completion_scripts = answers["write_completion_scripts"]
    if "binary_name" in needed:
        binary_name = _prompt_binary(cwd, binary_name)
        answers["binary_name"] = binary_name
        console.print(f"binary: {markup_escape(binary_name)}")

    suggestion, summary = _suggested_profile(cwd, binary_name)
    if summary:
        console.print(f"detected {markup_escape(summary)}")
    elif "compiler_profile" in needed:
        # A flagged --binary (or a manual entry kept as-is) that does not
        # exist disables detection; say so before the profile prompt
        # instead of presenting the shipped default as endorsed.
        console.print(
            f"[{RICH_STYLES['yellow']}]binary {markup_escape(binary_name)} not found "
            f"under original/ — skipping toolchain detection[/]"
        )

    if "compiler_profile" in needed:
        if suggestion and suggestion != compiler_profile:
            console.print(
                f"  [{RICH_STYLES['yellow']}]hint:[/] detection suggests [bold]{suggestion}[/bold] "
                f"(the default is {compiler_profile})"
            )
        # Probe hint before the first ask: the reprompt below already names
        # known profiles, but a first-time user who types "msvc" or "gcc"
        # should not have to guess wrong once to learn the spellings.
        probe = "msvc-"
        console.print(
            f"  {markup_escape(profile_hint(probe))} "
            f"Run 'rebrew toolchain list' for all; press Enter for "
            f"{markup_escape(suggestion or compiler_profile)}."
        )
        answer = Prompt.ask(
            "Compiler profile", default=suggestion or compiler_profile, console=console
        )
        if answer not in profile_defaults():
            # Reprompt once, then fall back to the current value. Name the
            # profiles here: --help is not a next step while the prompt is open.
            console.print(
                f"[{RICH_STYLES['yellow']}]unknown profile '{answer}'.[/]\n{profile_hint(answer)}"
            )
            retry = Prompt.ask("Compiler profile", default=compiler_profile, console=console)
            if retry not in profile_defaults():
                console.print(
                    f"[{RICH_STYLES['yellow']}]unknown '{retry}' too — keeping {compiler_profile}[/]"
                )
                retry = compiler_profile
            answer = retry
        compiler_profile = answer
        answers["compiler_profile"] = compiler_profile

    if "target_name" in needed:
        target_name = _prompt_target_name(binary_name, target_name)
        answers["target_name"] = target_name

    # Every wizard question is asked before the summary: a prompt after the
    # confirmation would ask about a setting the user already said yes to.
    if not _wizard_param_explicit(ctx, "write_completion_scripts"):
        write_completion_scripts = Confirm.ask(
            "Write shell completion scripts into completions/?", default=False, console=console
        )
        answers["write_completion_scripts"] = write_completion_scripts

    rows = [
        ("target", target_name),
        ("binary", f"original/{binary_name}"),
        ("compiler profile", compiler_profile),
        (
            "shell completions",
            "completions/ (bash, zsh, fish)" if write_completion_scripts else "no",
        ),
    ]
    if suggestion and suggestion != compiler_profile:
        rows.append(("suggested profile", f"{suggestion} (not used)"))
    console.print("[bold]Project settings:[/bold]")
    for key, value in rows:
        console.print(f"  [{RICH_STYLES['blue']}]{key:>18}:[/] {markup_escape(value)}")
    if not Confirm.ask("Create project with these settings?", default=True, console=console):
        # The recovery line repeats every answer the wizard collected, including
        # the completion choice, so a re-run reproduces the same project.
        flags = [
            "rebrew",
            "init",
            "--no-wizard",
            "--target",
            target_name,
            "--binary",
            binary_name,
            "--toolchain",
            compiler_profile,
        ]
        if write_completion_scripts:
            flags.append("--write-completions")
        console.print(
            "Aborted — nothing was written. Re-run with flags to skip the wizard:\n  "
            + shell_join(flags)
        )
        raise typer.Exit(code=EXIT_OK)

    return target_name, binary_name, compiler_profile, write_completion_scripts


def _toolchain_image_followup(compiler_profile: str) -> None:
    """Report the compiler profile's docker image state (wizard runs only).

    Missing image → print the exact build command and offer to run it
    (streamed output; failure/wibo/docker errors only warn, never crash
    init).  Native PATH toolchains have no image, so nothing to build."""
    from rebrew.compiler.toolchain import TOOLCHAINS, ToolchainError, image_present

    spec = TOOLCHAINS.get(compiler_profile)
    if spec is None:
        return
    image = spec.image
    if image is None:
        console.print(
            f"[dim]toolchain: {markup_escape(compiler_profile)} runs natively from PATH — nothing to build[/]"
        )
        return
    try:
        present = image_present(image)
    except ToolchainError as exc:
        console.print(
            f"[yellow]toolchain: docker daemon not reachable ({markup_escape(str(exc))}) — check later with "
            f"'rebrew toolchain build {markup_escape(compiler_profile)}'[/]"
        )
        return
    if present:
        console.print(f"[green]toolchain image {markup_escape(image)} present[/]")
        return
    build_cmd = f"rebrew toolchain build {compiler_profile}"
    console.print(
        f"[yellow]toolchain image {markup_escape(image)} not present locally[/] — build it with:\n  {markup_escape(build_cmd)}"
    )
    if not Confirm.ask("Build it now?", default=False, console=console):
        console.print(f"[dim]later: {markup_escape(build_cmd)}[/]")
        return
    exe = shutil.which("rebrew")
    if exe is None:
        console.print(
            f"[yellow]rebrew CLI not found on PATH — run '{markup_escape(build_cmd)}' yourself[/]"
        )
        return
    try:
        from rebrew.utils import run_process_group

        proc = run_process_group(
            [exe, "toolchain", "build", compiler_profile],
            stdin=subprocess.DEVNULL,  # real stdin is a TTY; keep the run non-interactive
            timeout=3600,
        )
    except subprocess.TimeoutExpired:
        console.print(
            f"[yellow]toolchain build exceeded 1h and was stopped — retry: {markup_escape(build_cmd)}[/]"
        )
        return
    if proc.returncode != 0:
        console.print(
            f"[yellow]toolchain build failed (exit {proc.returncode}) — retry: {markup_escape(build_cmd)}[/]"
        )


def _docker_only(profile: dict[str, Any], profile_name: str) -> dict[str, Any]:
    """Drop the inert host command/runner for an image-backed profile.

    Every registry toolchain compiles through its docker image, so a
    hand-written ``command`` (a legacy ``wine toolchain/...`` line) is inert
    and must not be written into a generated config or AGENTS.md.  A plugin
    toolchain registered without an image keeps its command.  Returns the
    same object unchanged when there is nothing to normalize.
    """
    from rebrew.compiler.toolchain import TOOLCHAINS

    spec = TOOLCHAINS.get(profile_name)
    if spec is not None and spec.image is not None:
        return {**profile, "command": "", "runner": ""}
    return profile


def _refresh_agents(
    cwd: Path, toml_path: Path, *, json_output: bool, check: bool = False, dry_run: bool = False
) -> None:
    """Rewrite (or check) the generated scaffold for an existing project.

    Covers AGENTS.md, PRINCIPLES.md and .agents/skills/ from the packaged
    sources and the project's own profile, so a renamed toolchain, a template
    change or a skill edit reaches projects already on disk.  A skill file the
    packaged tree no longer ships is pruned, so repeated refreshes converge on
    the packaged set instead of accumulating stale skills; a file edited since
    the last render is reported and kept.  Reads only the config; never
    rewrites it.  With *check*, report drift and exit non-zero instead of
    writing anything. With *dry_run*, preview that drift without a mismatch exit.
    """
    if not toml_path.exists():
        error_exit(f"no rebrew-project.toml in {cwd}", json_mode=json_output)
    try:
        data = read_project_toml(toml_path)
    except ConfigError as exc:
        error_exit(f"Config error: {exc}", json_mode=json_output)
    targets = data.get("targets", {})
    if not targets:
        error_exit("rebrew-project.toml declares no [targets]", json_mode=json_output)
    target_name = data.get("project", {}).get("default_target")
    if target_name is None and len(targets) == 1:
        target_name = next(iter(targets))
    if not isinstance(target_name, str) or target_name not in targets:
        error_exit(
            "rebrew-project.toml [project].default_target must name a declared target",
            json_mode=json_output,
        )
    target_cfg = targets[target_name]
    target_compiler = target_cfg.get("compiler", {})
    if not isinstance(target_compiler, dict):
        error_exit(
            f"Config error: rebrew-project.toml [targets.{target_name}.compiler] "
            "must be a TOML table",
            json_mode=json_output,
        )
    compiler = {**data.get("compiler", {}), **target_compiler}
    compiler_profile = str(compiler.get("profile", "")).strip()
    if not compiler_profile:
        error_exit("rebrew-project.toml has no [compiler] profile", json_mode=json_output)
    profile = profile_defaults().get(compiler_profile)
    if profile is None:
        error_exit(
            f"unknown compiler profile {compiler_profile!r} in rebrew-project.toml",
            json_mode=json_output,
        )
    profile = _docker_only(profile, compiler_profile)
    if "marker" in target_cfg:
        error_exit(
            f"Config error: rebrew-project.toml [targets.{target_name}]: marker was "
            "replaced by module; rename the key and retain its existing value",
            json_mode=json_output,
        )
    try:
        module_name = target_module_value(
            target_cfg.get("module"), target_name, f"[targets.{target_name}].module"
        )
    except ConfigError as exc:
        error_exit(f"Config error: {exc}", json_mode=json_output)
    content = _render_agents_md(
        cwd.name,
        target_name=target_name,
        module_name=module_name,
        binary_name=Path(str(target_cfg.get("binary", ""))).name,
        binary_format=str(target_cfg.get("format") or profile.get("format", "pe")),
        arch=str(target_cfg.get("arch") or profile.get("arch", "x86_32")),
        compiler_profile=compiler_profile,
        defaults=profile,
    )

    tail = _agents_project_tail(cwd / "AGENTS.md")
    if tail:
        content = content.rstrip("\n") + "\n\n" + tail
    expected: dict[str, bytes] = {"AGENTS.md": content.encode("utf-8")}
    expected["PRINCIPLES.md"] = _read_principles_bytes()
    for rel, data_bytes in agent_skill_files(target_name).items():
        expected[f".agents/skills/{rel}"] = data_bytes

    project_root = resolved_path(cwd)
    resolved_targets: dict[str, Path] = {}
    for rel in expected:
        resolved = resolved_path(cwd / rel)
        if not resolved.is_relative_to(project_root):
            error_exit(
                f"cannot refresh {rel}: destination resolves outside project {project_root}",
                json_mode=json_output,
            )
        resolved_targets[rel] = resolved

    if check or dry_run:
        manifest = _load_scaffold_manifest(cwd)
        stale = _stale_scaffold_files(cwd, expected, manifest)
        drift: list[dict[str, str]] = []
        for rel, want in expected.items():
            path = cwd / rel
            if not path.is_file():
                drift.append({"path": rel, "reason": "missing"})
            elif not file_bytes_equal(path, want):
                drift.append({"path": rel, "reason": "differs"})
        drift += [{"path": rel, "reason": reason} for rel, reason in stale]
        if json_output:
            report: dict[str, Any] = {"drift": drift, "count": len(drift)}
            if dry_run:
                report["dry_run"] = True
            json_print(report)
        elif drift:
            console.print(f"[yellow]{len(drift)} generated file(s) drifted:[/yellow]")
            for item in drift:
                console.print(f"  {item['path']} ({item['reason']})")
        else:
            console.print("[green]Generated scaffold matches the packaged sources.[/green]")
        if check:
            raise typer.Exit(code=EXIT_MISMATCH if drift else EXIT_OK)
        return

    (cwd / ".agents").mkdir(parents=True, exist_ok=True)
    # Write, prune, and manifest publish are one critical section: a concurrent
    # refresh that pruned from a pre-lock stale list deleted a peer's skill and
    # left the peer's manifest claiming a missing file.
    with _SCAFFOLD_REFRESH_LOCK, file_lock(_scaffold_lock_path(cwd)):
        manifest = _load_scaffold_manifest(cwd)
        stale = _stale_scaffold_files(cwd, expected, manifest)
        written = 0
        created_dirs: set[Path] = set()
        for rel, data_bytes in expected.items():
            path = cwd / rel
            if path.is_file() and file_bytes_equal(path, data_bytes):
                continue
            parent = path.parent
            if parent not in created_dirs:
                parent.mkdir(parents=True, exist_ok=True)
                created_dirs.add(parent)
            # Resolve first so an in-project symlink's target gets the bytes
            # (external links were refused above). The atomic, fsynced write means
            # a crash cannot truncate AGENTS.md/PRINCIPLES.md behind the manifest.
            atomic_write_bytes(resolved_targets[rel], data_bytes)
            written += 1
        kept = _prune_stale_scaffold(cwd, stale, owned_digests=manifest)
        rendered = {
            rel: data for rel, data in expected.items() if rel.startswith(".agents/skills/")
        }
        if rendered or manifest:
            _write_scaffold_manifest(cwd, rendered)
    for rel in kept:
        console.print(
            f"[yellow]warning:[/yellow] {rel} is no longer packaged and was edited; kept as is."
        )
    if json_output:
        json_print(
            {
                "written": written,
                "removed": len(stale) - len(kept),
                "kept": kept,
                "compiler": compiler_profile,
            }
        )
        return
    console.print(
        f"[green]Refreshed {written} scaffold file(s)[/] "
        f"(AGENTS.md, PRINCIPLES.md, .agents/skills/) for profile {compiler_profile}"
    )
    if len(stale) - len(kept):
        console.print(f"[green]Removed {len(stale) - len(kept)} stale skill file(s).[/]")


def _render_agents_md(
    project_name: str,
    *,
    target_name: str,
    module_name: str,
    binary_name: str,
    binary_format: str,
    arch: str,
    compiler_profile: str,
    defaults: dict[str, Any],
) -> str:
    """Render AGENTS.md from the packaged template.

    Shared by ``rebrew init`` (a new project) and ``--refresh-agents`` (an
    existing one), so a renamed profile or a template change reaches projects
    already on disk without hand-editing a generated file.
    """
    msvc = _MSVC_PROFILE_RE.match(compiler_profile)
    if compiler_profile == "delphi-1.0":
        constraints = DELPHI16_CONSTRAINTS
    elif compiler_profile.startswith("borland-"):
        constraints = BORLAND_CONSTRAINTS
    elif msvc is not None:
        product = int(msvc[2]) - (MSVC_COMPILER_PRODUCT_OFFSET if msvc[1] else 0)
        if product >= MSVC8_FIRST:
            constraints = MSVC8_CONSTRAINTS
        elif product >= MSVC7_FIRST:
            constraints = MSVC7_CONSTRAINTS
        else:
            constraints = MSVC_CONSTRAINTS
    elif compiler_profile.startswith("msvc"):
        # A registered MSVC name without a version: the block every MSVC compiler accepts.
        constraints = MSVC_CONSTRAINTS
    else:
        constraints = GCC_CONSTRAINTS
    quick_start = (
        "```sh\n"
        f"rebrew build delphi src/{target_name}/PROGRAM.DPR --output build/PROGRAM.EXE --map build/PROGRAM.MAP\n"
        "rebrew binary ne-compare build/PROGRAM.EXE --json\n"
        "rebrew binary forms --json\n"
        "```\n\n"
        "Replace the program and output paths with this project's paths. Preserve configured DCC switches; "
        "source units rebuild with -B and maps come from the same invocation. "
        "Whole-program compilation and form round trips do not write function verdicts."
        if compiler_profile == "delphi-1.0"
        else "```\n"
        "1. rebrew todo --json                          # get highest-impact action items\n"
        "2. rebrew library match --lib <runtime>.LIB --va 0x<VA>   # is it already in a library?\n"
        "3. rebrew skeleton 0x<VA>                      # only for an inventory VA without source\n"
        "4. rebrew test 0x<VA> --json                  # compile + compare\n"
        "5. # iterate code until STATUS: EXACT or RELOC\n"
        "6. rebrew test --all --json                    # recheck eligible files in the selected target\n"
        "```"
    )
    template = _read_agents_md_template()
    return template.format(
        quick_start=quick_start,
        project_name=project_name,
        target_name=target_name,
        module_name=module_name,
        binary_name=binary_name,
        binary_format=binary_format,
        arch=arch,
        compiler_profile=compiler_profile,
        compiler_command=_compiler_command(compiler_profile, defaults),
        compiler_constraints=constraints,
        cflags=defaults["cflags"],
        lang=defaults.get("lang", "C89"),
    )


def _compiler_command(profile_name: str, defaults: dict[str, Any]) -> str:
    """The compiler invocation AGENTS.md records for *profile_name*.

    A docker-backed profile has no host command (``command`` is empty), so
    name the image it compiles in rather than rendering an empty pair of
    backticks.
    """
    command = str(defaults.get("command", "")).strip()
    if command:
        return command
    from rebrew.compiler.toolchain import TOOLCHAINS

    spec = TOOLCHAINS.get(profile_name)
    if spec is not None and spec.image:
        return f"docker image {spec.image}"
    return "docker image"


@app.callback(invoke_without_command=True)
def main(
    binary_name: str = typer.Option(
        "program.exe",
        "--binary",
        "-b",
        help="Name of the executable binary file (an 'original/' prefix is accepted and stripped)",
    ),
    compiler_profile: str = typer.Option("msvc-6.0", "--toolchain", help="Compiler profile to use"),
    guess_compiler: bool = typer.Option(
        False,
        "--guess-compiler",
        help=(
            "Auto-select the compiler profile from the target binary (diec → PDB → PE metadata → heuristics; prefers the 16-bit profile for DOS/NE binaries).  Requires the binary to be in place"
        ),
    ),
    install_wibo: bool = typer.Option(
        False,
        "--install-wibo",
        help="Download optional tools/wibo for host-only plugin toolchains",
    ),
    write_completion_scripts: bool = typer.Option(
        False,
        "--write-completions",
        help="Write bash/zsh/fish completion scripts into completions/",
    ),
    toolchain_dir: Path | None = typer.Option(
        None,
        "--link-tools-from",
        help=(
            "Shared installation to link into toolchain/. Applies to profiles with a known toolchain directory."
        ),
    ),
    refresh_agents: bool = typer.Option(
        False,
        "--refresh-agents",
        help=(
            "Rewrite the generated scaffold (AGENTS.md, PRINCIPLES.md, .agents/skills/) from rebrew-project.toml and exit"
        ),
    ),
    check: bool = typer.Option(
        False,
        "--check",
        help=(
            "Report generated-scaffold drift (AGENTS.md, PRINCIPLES.md, .agents/skills/) against the packaged sources instead of writing; exit 1 when any file differs"
        ),
    ),
    wizard: bool = typer.Option(
        True,
        "--wizard/--no-wizard",
        help=(
            "Run the interactive onboarding wizard (TTY only, off under --json).  Only parameters not passed on the CLI are prompted"
        ),
        rich_help_panel="Interactive setup",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target_name: str = typer.Option(
        "main", "--target", "-t", help="Target name for the initial binary"
    ),
    # typer injects the real Context on CLI runs; direct Python calls get None
    # (a union annotation would defeat typer's Context detection).
    ctx: typer.Context = None,  # ty: ignore[invalid-parameter-default] -- typer injects Context; bare None keeps Context detection
) -> None:
    """Initialize a new rebrew project in the current directory.

    Creates a rebrew-project.toml configuration, an AGENTS.md for project workflows, and the necessary directory structure for decompilation.

    A rerun in an initialized directory succeeds without writing only when the project already has the requested target with the same binary and toolchain; otherwise it exits 2.
    """
    cwd = Path.cwd()
    toml_path = cwd / "rebrew-project.toml"

    # Direct main() calls (unit tests) leak typer.OptionInfo for omitted
    # params (docs/DEVELOPMENT.md); normalize to the declared default.
    toolchain_dir = option_default(toolchain_dir, None)
    binary_name = option_default(binary_name, "program.exe")
    compiler_profile = option_default(compiler_profile, "msvc-6.0")
    guess_compiler = option_default(guess_compiler, False)
    dry_run = option_default(dry_run, False)
    json_output = option_default(json_output, False)
    wizard = option_default(wizard, True)
    install_wibo = option_default(install_wibo, False)
    write_completion_scripts = option_default(write_completion_scripts, False)
    target_name = option_default(target_name, "main")
    refresh_agents = option_default(refresh_agents, False)
    check = option_default(check, False)

    # Accept "original/bench.exe" or "bench.exe": the config already prefixes
    # "original/", so avoid "original/original/bench.exe".
    binary_name = binary_name.replace("\\", "/")
    if binary_name.lower().startswith("original/"):
        binary_name = binary_name[len("original/") :]

    if refresh_agents or check:
        _refresh_agents(cwd, toml_path, json_output=json_output, check=check, dry_run=dry_run)
        return

    if toml_path.exists():
        # A rerun in an initialized directory succeeds as a no-op; a foreign
        # or unparseable file still refuses.
        try:
            existing_toml = read_project_toml(toml_path)
        except Exception as exc:
            logger.warning(
                "existing %s unreadable, refusing to treat it as this project's config: %s",
                toml_path,
                exc,
                exc_info=True,
            )
            existing_toml = None
        if existing_toml is None:
            error_exit(f"A rebrew-project.toml already exists in {cwd}", json_mode=json_output)
        # Converge only when the project already has what was asked; anything
        # else is a different project, refused as before reruns converged.
        targets = existing_toml.get("targets")
        existing = targets.get(target_name) if isinstance(targets, dict) else None
        binary = f"original/{binary_name}"
        mismatch = None
        toolchain = None
        if not isinstance(existing, dict):
            mismatch = f"target {target_name!r} is not defined"
        else:
            target_compiler = existing.get("compiler")
            compiler = existing_toml.get("compiler")
            toolchain = (
                target_compiler.get("profile") if isinstance(target_compiler, dict) else None
            ) or (compiler.get("profile") if isinstance(compiler, dict) else None)
            if existing.get("binary") != binary:
                mismatch = f"binary {binary!r} differs from {existing.get('binary')!r}"
            elif not guess_compiler and toolchain != compiler_profile:
                mismatch = f"toolchain {compiler_profile!r} differs from {toolchain!r}"
        if mismatch is not None:
            error_exit(
                f"A rebrew-project.toml already exists in {cwd} and does not match: {mismatch}",
                json_mode=json_output,
                kind="conflict",
                hint="Re-run with the existing target, binary, and toolchain, or initialize a different directory.",
            )
        if json_output:
            json_print(
                {
                    "already_initialized": True,
                    "path": str(toml_path),
                    "target": target_name,
                    "binary": binary,
                    "toolchain": toolchain,
                }
            )
        else:
            console.print(f"[green]Already initialized:[/green] {toml_path} exists; nothing to do.")
            console.print(
                "[dim]Use 'rebrew init --refresh-agents' to refresh generated instructions.[/dim]"
            )
        return

    # Onboarding wizard: TTY-only, off under --json/--no-input/--no-wizard. It
    # prompts only for params not passed; direct calls (ctx=None) skip it.
    wizard = wizard and not no_input_requested()
    wizard_ran = False
    if _wizard_active(wizard, json_output, ctx):
        target_name, binary_name, compiler_profile, write_completion_scripts = _run_wizard(
            ctx, cwd, target_name, binary_name, compiler_profile, write_completion_scripts
        )
        wizard_ran = True
    elif wizard and not json_output and not stdin_is_tty():
        # The default-on wizard skips on piped stdin: say why and how to
        # proceed. Silent under `--no-wizard`.
        console.print(
            "[yellow]note:[/yellow] skipping the onboarding wizard: stdin is not a "
            "terminal. Pass the answers as flags, or run rebrew init on a terminal."
        )

    # The target name becomes src/<target>/, bin/<target>/ and a [targets.<name>]
    # key, so a separator or a dot segment would scaffold outside the project.
    try:
        target_name = validate_target_name(target_name)
    except ConfigError as exc:
        error_exit(str(exc), json_mode=json_output)

    # --guess-compiler: pick the profile from the binary (already under
    # original/) before profile defaults are looked up, so it drives the
    # whole config.
    guess_tc = None
    binary_path = cwd / "original" / binary_name
    if guess_compiler:
        if not binary_path.exists():
            error_exit(
                f"cannot guess compiler: binary not found at {binary_path} "
                "(copy it into original/ first)",
                json_mode=json_output,
            )
        from rebrew.toolchain_detect import detect_toolchain

        guess_tc = detect_toolchain(binary_path)
        guess = _guess_compiler_profile(guess_tc, binary_path)
        if guess is None:
            error_exit(
                f"cannot guess a compiler profile for {binary_path} "
                f"(detected family {guess_tc.family!r}). Pass --toolchain "
                f"<profile>.\n{profile_hint('')}",
                json_mode=json_output,
            )
        if guess != compiler_profile:
            if not json_output:
                console.print(
                    f"[green]guessed compiler[/green] {guess} "
                    f"(detected {guess_tc.family} {guess_tc.version_hint or ''})"
                )
            compiler_profile = guess

    # Look up compiler defaults for the profile (registry-merged, so every
    # registered, non-withdrawn `toolchain list` name is accepted).
    defaults = profile_defaults()
    if compiler_profile not in defaults:
        error_exit(
            f"Unknown compiler profile '{compiler_profile}'.\n{profile_hint(compiler_profile)}",
            json_mode=json_output,
        )
    withdrawn = withdrawn_profile_reason(compiler_profile)
    if withdrawn:
        error_exit(
            f"compiler profile {compiler_profile!r} is withdrawn: {withdrawn}; choose another profile",
            json_mode=json_output,
        )
    profile = defaults[compiler_profile]
    if compiler_profile in ("msvc-6.0", "msvc-7.0"):
        # Defaults point at toolchain/msvc/6.0-win32/source/VC98 or the
        # vendored Vc7/ tree; compile-only mirrors (6.0-sp6-win32 /
        # 6.0-sp3-win32) lack them, so write the best present layout,
        # project tools/ before Rebrew's vendored tree.
        from rebrew.compiler.toolchain import resolve_msvc_toolchain

        layout = resolve_msvc_toolchain(cwd, compiler_profile)
        if layout is not None:
            cmd, inc, lib = layout
            profile = {**profile, "command": cmd, "includes": inc, "libs": lib}
    # Image-backed: host wine command/runner are inert, so write an empty
    # command (no stale "wine toolchain/..." for doctor/verify to misread).
    # A plugin toolchain without an image keeps its command.
    normalized = _docker_only(profile, compiler_profile)
    if normalized is not profile:
        # wibo is a host-wine alternative for native profiles only;
        # ignore --install-wibo for image-backed profiles.
        install_wibo = False
    profile = normalized
    runner = "tools/wibo" if install_wibo else profile["runner"]
    compiler_command = profile["command"]
    if install_wibo and compiler_command.startswith("wine "):
        # wibo runs CL.EXE directly: drop the wine prefix so
        # resolve_cl_command sees cmd_parts[0] == runner (mixing "tools/wibo"
        # with "wine" gives every compile a bogus argv).
        compiler_command = compiler_command.removeprefix("wine ")

    # Detect format/arch from original/<name> when present; the profile's
    # pe / x86_32 defaults mislabel NE 16-bit targets (skifree16). Detected
    # values override them in both the config and AGENTS.md.
    binary_format = profile.get("format", "pe")
    target_arch = profile.get("arch", "x86_32")
    binary_path = cwd / "original" / binary_name
    if binary_path.exists():
        detected = _detect_binary_format(binary_path)
        if detected is not None:
            binary_format, target_arch = detected

    # Warn now when detection contradicts the profile (16-bit NE with 32-bit
    # msvc-6.0), not later via doctor.
    warn_profile_mismatch(compiler_profile, binary_format, target_arch)

    # A high-confidence family contradicting the profile (Zig DLL with
    # msvc-6.0) can never byte-match: warn at init. Reused for CRT linkage.
    # ``--guess-compiler`` already detected this binary above; re-detecting
    # re-ran DIE/PDB/PE-meta/heuristics on the same bytes.
    tc = guess_tc
    if tc is None and binary_path.exists():
        try:
            from rebrew.toolchain_detect import detect_toolchain

            tc = detect_toolchain(binary_path)
        except Exception:
            logger.warning(
                "toolchain detection failed for %s; keeping the profile default %s",
                binary_path,
                compiler_profile,
                exc_info=True,
            )
    if tc is not None:
        warn_profile_family_mismatch(compiler_profile, tc)

    # Detect CRT linkage: a msvcrt.dll import needs /MD, not the /MT default;
    # wrong linkage breaks every CRT call site (memcpy as rel32, not IAT).
    base_cflags = profile.get("base_cflags", "/nologo /c /MT")
    cflags = profile.get("cflags", "/O2 /Gd")
    if tc is not None and compiler_profile.startswith("msvc"):
        if tc.base_cflags:
            base_cflags = f"/nologo /c {tc.base_cflags}"
            console.print(
                f"[cyan]CRT linkage:[/cyan] {tc.crt} "
                f"({tc.crt_linkage}) — base_cflags={tc.base_cflags}"
            )
        # /O1 vs /O2 changes wrapper codegen: seed the default from the
        # binary. "mixed" keeps the default (per-function sweeps).
        if tc.opt_level in ("/O1", "/O2") and tc.opt_level != (cflags.split() or [""])[0]:
            console.print(
                f"[cyan]Optimization:[/cyan] fingerprint shows {tc.opt_level} — "
                f"setting compiler cflags"
            )
            cflags = f"{tc.opt_level} /Gd"

    # Render rebrew-project.toml (written after the steps that can fail)
    try:
        new_module = target_module_value(None, target_name, f"[targets.{target_name}].module")
    except ConfigError as exc:
        error_exit(f"Config error: {exc}", json_mode=json_output)
    toml_content = DEFAULT_REBREW_TOML.format(
        project_name=_toml_basic(cwd.name),
        target_name=_toml_basic(target_name),
        binary_name=_toml_basic(binary_name),
        module=_toml_basic(new_module),
        compiler_profile=_toml_basic(compiler_profile),
        compiler_command=_toml_basic(compiler_command),
        compiler_includes=_toml_basic(profile["includes"]),
        compiler_libs=_toml_basic(profile["libs"]),
        cflags=_toml_basic(cflags),
        base_cflags=_toml_basic(base_cflags),
        default_jobs=DEFAULT_PROJECT_JOBS,
        compile_timeout=DEFAULT_COMPILE_TIMEOUT,
    )
    toml_content = toml_content.replace("__COMPILER_RUNNER__", _toml_basic(runner))
    toml_content = toml_content.replace("__TARGET_FORMAT__", _toml_basic(binary_format))
    toml_content = toml_content.replace("__TARGET_ARCH__", _toml_basic(target_arch))
    if dry_run:
        if json_output:
            json_print(
                {
                    "project_root": str(cwd),
                    "target": target_name,
                    "binary": binary_name,
                    "compiler": compiler_profile,
                    "dry_run": True,
                }
            )
        else:
            console.print(
                f"[cyan]dry-run:[/cyan] would init project {cwd.name!r} "
                f"(target {target_name!r}, binary {binary_name!r}, profile {compiler_profile!r})"
            )
        return
    agents_path = cwd / "AGENTS.md"
    agents_content = _render_agents_md(
        cwd.name,
        target_name=target_name,
        module_name=new_module,
        binary_name=binary_name,
        binary_format=binary_format,
        arch=target_arch,
        compiler_profile=compiler_profile,
        defaults=profile,
    )
    atomic_write_text(agents_path, agents_content, encoding="utf-8")
    if not json_output:
        console.print(f"[green]Created {agents_path.name}[/] (project instructions)")

    original_dir = cwd / "original"
    original_dir.mkdir(exist_ok=True)
    if not json_output:
        console.print(f"[green]Created {original_dir.name}/[/] (Place your original binaries here)")

    src_dir = cwd / "src" / target_name
    src_dir.mkdir(parents=True, exist_ok=True)
    if not json_output:
        console.print(f"[green]Created src/{target_name}/[/]")

    bin_dir = cwd / "bin" / target_name
    bin_dir.mkdir(parents=True, exist_ok=True)
    if not json_output:
        console.print(f"[green]Created bin/{target_name}/[/]")

    # Discovery inventory is written by intake/discover as
    # src/<target>/function_structure.json, no functions.txt scaffold.

    from rebrew.metadata.data import save_data_metadata
    from rebrew.metadata.functions import save_metadata
    from rebrew.metadata.storage import metadata_write_lock

    # Create-only under each store's write lock, re-checked inside it:
    # an unlocked exists check let a peer's populated store be wiped by
    # save_*({}) when it landed between the check and the save.
    if not metadata_store(cwd / "rebrew-functions.toml").exists():
        with metadata_write_lock(cwd, "rebrew-functions.toml"):
            if not metadata_store(cwd / "rebrew-functions.toml").exists():
                save_metadata(cwd, {})
    if not metadata_store(cwd / "rebrew-data.toml").exists():
        with metadata_write_lock(cwd, "rebrew-data.toml"):
            if not metadata_store(cwd / "rebrew-data.toml").exists():
                save_data_metadata(cwd, {}, expected_hash=None)
    if not json_output:
        console.print("[green]Created rebrew-functions.toml[/]")
        console.print("[green]Created rebrew-data.toml[/]")

    _copy_agent_skills(cwd, target_name, json_output=json_output)

    principles_src = _require_packaged_asset(_PRINCIPLES_SRC)
    principles_dest = cwd / "PRINCIPLES.md"
    if not principles_dest.exists():
        # Copy bytes + mode only (no packaged SELinux labels on shared volumes),
        # atomically, so a killed init leaves no truncated PRINCIPLES.md for
        # the exists-guard to preserve.
        atomic_write_bytes(
            principles_dest,
            principles_src.read_bytes(),
            mode=principles_src.stat().st_mode & 0o777,
        )
        if not json_output:
            console.print("[green]Created PRINCIPLES.md[/] (Project design principles)")

    if install_wibo:
        from rebrew.wibo import download_wibo

        wibo_path = cwd / "tools" / "wibo"
        tag_name = download_wibo(wibo_path)
        if not json_output:
            console.print(f"[green]Downloaded wibo {untrusted_ident(tag_name)} to {wibo_path}[/]")

    linked_toolchain: Path | None = None
    if toolchain_dir is not None:
        linked_toolchain = _link_toolchain(cwd, compiler_profile, toolchain_dir, json_output)

    completion_paths: list[Path] = []
    if write_completion_scripts:
        completion_paths = _write_completion_scripts(cwd)
        if not json_output:
            for p in completion_paths:
                console.print(
                    f"[green]Created {p.relative_to(cwd)}[/] (source this for completions)"
                )

    # The TOML is the "already initialized" guard, so it is written after
    # every fallible step (wibo download, toolchain link, completion render),
    # all of which converge on rerun. Nothing fallible may follow it, or a
    # half-initialized project can never be finished.
    if toolchain_dir is not None and compiler_profile in ("msvc-6.0", "msvc-7.0"):
        # The link may have created a better layout (e.g. a master
        # toolchain/msvc/6.0-win32): re-resolve and point the content at it.
        from rebrew.compiler.toolchain import resolve_msvc_toolchain

        layout = resolve_msvc_toolchain(cwd, compiler_profile)
        if layout is not None:
            toml_content = _rewrite_compiler_paths(toml_content, layout)

    try:
        with (cwd / ".gitignore").open("x", encoding="utf-8", newline="\n") as ignore:
            ignore.write("/.rebrew/\n/bin/\n/original/\n/output/\n/tools/\n")
    except FileExistsError:
        pass

    atomic_write_text(toml_path, toml_content, encoding="utf-8")
    if not json_output:
        console.print(f"[green]Created {toml_path.name}[/]")

    # Wizard-only: report the toolchain image state (present/build command)
    # right after the project is written.  Non-wizard runs stay untouched.
    if wizard_ran:
        _toolchain_image_followup(compiler_profile)

    if json_output:
        json_print(
            {
                "project_root": str(cwd),
                "toml": str(toml_path),
                "target": target_name,
                "binary": binary_name,
                "compiler": compiler_profile,
                "directories": [
                    str(original_dir),
                    str(src_dir),
                    str(bin_dir),
                ],
                "completions": [str(p) for p in completion_paths],
                "linked_toolchain": str(linked_toolchain) if linked_toolchain else None,
            }
        )
    else:
        console.print("\n[bold cyan]Project initialized. Next steps:[/]")
        if (original_dir / binary_name).is_file():
            console.print(f"1. Binary ready at original/{markup_escape(binary_name)}")
        else:
            console.print(f"1. Copy your original binary to original/{markup_escape(binary_name)}")
        console.print("2. Verify your compiler paths in rebrew-project.toml")
        console.print("3. Run 'rebrew todo' for the next functions to reconstruct")
        console.print(
            "4. First time with rebrew? See the rebrew repo's docs/GETTING_STARTED.md"
            " for the walkthrough"
        )
        if wizard_ran:
            console.print("5. Run 'rebrew doctor' to check project health and toolchain setup")
            console.print(
                f"6. Run 'rebrew intake {markup_escape(shell_quote('original/' + binary_name))}' to onboard the binary"
            )
        if write_completion_scripts:
            console.print("\n[bold cyan]Shell completion:[/]")
            console.print("  bash: source completions/rebrew.bash")
            console.print("  zsh:  source completions/rebrew.zsh")
            console.print("  fish: source completions/rebrew.fish")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()

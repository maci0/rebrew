"""Run FLIRT signature matching against functions in the target binary.

Usage: rebrew library scan-signatures [sig_dir]
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from threading import Lock
lazy import bisect
lazy import json
lazy import logging
lazy import os
lazy import warnings
lazy import zlib
lazy from collections.abc import Mapping
lazy from hashlib import sha256
lazy from typing import Any

lazy import msgspec

try:
    import flirt
except ImportError:  # core dep, but a source build can be skipped; degrade, don't crash
    flirt = None

import typer

from rebrew import __version__  # module statement below reads it while loading
from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    parse_va,
    require_config,
    untrusted_ident,
    untrusted_text,
)
from rebrew.errors import EXITS, ConfigError, RebrewError  # base classes: definition-time use
lazy from rebrew.config import REBREW_FLIRT_SIGS_DIR_ENV, env_dir_path
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.utils import (
    SOURCE_CHECKOUT,
    atomic_write_bytes,
    atomic_write_text,
    byte_size,
    counted,
    error_text,
    file_lock,
    portable_path_parts,
    read_json_text,
    sha256_file,
)

#: Shown wherever the binding is absent. python-flirt is a pinned direct-URL
#: dependency (no PyPI release), so the fix is reinstalling rebrew itself
#: (which rebuilds it from source), never ``uv add python-flirt``. The git
#: URL is pinned to this release's tag, like README's install: an unpinned
#: ``git+`` URL tracks the moving default branch and would rebuild FLIRT
#: against a different rebrew.
FLIRT_MISSING_MSG = (
    "python-flirt is not installed; FLIRT signature scanning is unavailable. "
    "Reinstall rebrew so its pinned python-flirt release archive builds: "
    f"uv tool install --reinstall rebrew @ git+https://github.com/maci0/rebrew.git@v{__version__} "
    "(or from a checkout: make setup). "
    "On Linux musl or glibc < 2.28, override python-flirt with the pinned "
    "sdist from the same binding release (see the README install note)."
)

_MAX_FUNC_SCAN = 4096
_MIN_MATCH_WINDOW = 32
#: Skip and count hits whose first 16 probe bytes are zero. Only signatures with all-zero fixed
#: lead bytes can match there, e.g. wrongly cut library-member fragments (D3-data8-050). A
#: 32-byte probe missed released 16-byte all-zero lead `COPYLZFILE` at a zero run's end because
#: it reached into code (D3-data8-065). Degenerate leads shorter than 16 can still match at that
#: boundary.
#:
#: Across two linked MSC 6.0 programs, one real function began with 8 zero bytes, none with 12
#: or more. Of 49,347 regenerated recondb OMF x86 patterns, 6 leads began with 4 zero bytes.
#: Only the all-zero lead began with 8 or more.
_ZERO_LEAD_BYTES = 16
_ZERO_LEAD = bytes(_ZERO_LEAD_BYTES)
_FUNC_ALIGNMENT = 16
_MAX_AMBIGUOUS = 3
_MAX_AMBIGUOUS_REPORT = 12  # cap on candidate names kept per ambiguous match

#: Returned when rebrew runs from a wheel install, where no source checkout
#: sits above the package.  A relative name that resolves inside the process
#: cwd, never a guess derived from the module's own location: a wheel's
#: ``parents[2]`` is the interpreter's ``lib/python3.X``, whose parent is a
#: system ``lib`` that could hold an unrelated directory of the same name.
NO_SIGS_CHECKOUT = Path("__no_rebrew_flirt_sigs_checkout__")


def _no_library_hint() -> str:
    """Hint shown when no shared signature directory is configured."""
    return (
        f"Set {REBREW_FLIRT_SIGS_DIR_ENV} to a shared signature directory, "
        "or put signatures in the project's flirt_sigs/ directory"
    )


#: The first index schema rebrew supports, introduced in recondb 3.0.0.
SIGNATURE_INDEX_SCHEMA_VERSION = 3
#: Schema 4 adds optional relabel history. The current architecture is still in files.
_SIGNATURE_INDEX_SCHEMA_VERSIONS = (SIGNATURE_INDEX_SCHEMA_VERSION, 4)
RECONDB_INDEX_RELEASE = "3.0.0"
_INSTALLED_SIGNATURES = ".rebrew-installed.json"
_SIGNATURE_INSTALL_LOCK = Lock()
#: The reason `init-signatures` gives for removing a stock copy of a key the index no longer lists.
_DROPPED_FROM_INDEX = "the checkout's index no longer lists it"


def _flirt_sigs_repo() -> Path:
    """Root of the standalone ReconDB checkout (standard library sigs).

    Defaults to the sibling checkout (same workspace as this repo), located
    through :data:`rebrew.utils.SOURCE_CHECKOUT`; overridable via
    REBREW_FLIRT_SIGS_DIR.  Project-specific sigs stay in the project's own
    ``flirt_sigs/`` and are merged on top.

    Raises :class:`ConfigError` when the env override is not a directory, so a
    typo is reported instead of silently dropping every standard-library
    signature. The ``match`` command turns that into its own error exit.

    A wheel install has no checkout beside it and returns
    :data:`NO_SIGS_CHECKOUT`, which every caller probes with ``.is_dir()``.
    """
    env = os.environ.get(REBREW_FLIRT_SIGS_DIR_ENV, "").strip()
    if env:
        resolved = env_dir_path(REBREW_FLIRT_SIGS_DIR_ENV, env)
        assert resolved is not None  # a non-blank value never resolves to None
        return resolved
    if SOURCE_CHECKOUT is None:
        return NO_SIGS_CHECKOUT
    return SOURCE_CHECKOUT.parent / "recondb"


def _sig_base(root: Path) -> Path:
    """The directory *root*'s signature files are keyed against: its ``sigs/`` when it has one.

    A recondb checkout keeps its signatures under ``sigs/``; a project's
    ``flirt_sigs/`` or an explicit signature directory holds them directly.
    """
    return root / "sigs" if (root / "sigs").is_dir() else root


def _sig_key(path: Path, base: Path) -> str:
    """A signature file's key: its path relative to its root's :func:`_sig_base`.

    recondb's ``index.json`` keys a file the same way (``msvc/vc6/libcmt_vc6.sig``).
    """
    return path.relative_to(base).as_posix()


def _sig_entries(
    dirs: list[Path],
    listed: Mapping[Path, list[str]] | None = None,
    excluded: frozenset[tuple[Path, str]] = frozenset(),
) -> list[tuple[Path, str]]:
    """``(base, key)`` for the signature files of *dirs* a scan loads; the file is ``base / key``.

    A base in *listed* is not walked: its files are the keys its ``index.json``
    lists (:func:`_arch_index`), in the order a walk would find them.  A
    ``(base, key)`` in *excluded* is passed over, so the next root's file of
    that directory and stem can load.

    One file per stem in each directory, the ``.sig`` preferred (it carries the
    patterns of the ``.pat`` it was built from; python-flirt parses the
    compiled form directly): the set recondb's ``tools/select_sigs.py``
    ``loaded_files`` defines and indexes.  Two directories may hold files of one
    name with other bytes, so a file is known by its directory and stem relative
    to its base, never by its name alone.  Recursive: recondb groups signatures
    by compiler family (``sigs/<family>/<toolchain>/``).  An earlier root wins
    for the same directory and stem, so a project's own copy under
    ``flirt_sigs/<family>/<toolchain>/`` overrides the shared checkout's.
    """
    seen: dict[tuple[str, str], tuple[Path, str]] = {}
    for root in dirs:
        if not root.is_dir():
            continue
        base = _sig_base(root)
        keys = (listed or {}).get(base)
        # One walk serves both suffixes (``rglob("*")`` + suffix filter matches
        # ``rglob("*<suffix>")`` exactly, directories included); the old code
        # walked the sig tree twice when no index listed it.
        source_keys: list[str] = (
            [_sig_key(path, base) for path in base.rglob("*")] if keys is None else keys
        )
        for suffix in (".sig", ".pat"):
            found = [key for key in source_keys if key.endswith(suffix)]
            # Sorted by path components, as sorting the paths themselves orders them.
            for key in sorted(found, key=lambda k: k.split("/")):
                parent, _, name = key.rpartition("/")
                if (base, key) not in excluded:
                    seen.setdefault((parent, name[: -len(suffix)]), (base, key))
    return list(seen.values())


def signature_files(dirs: list[Path]) -> list[Path]:
    """The signature files of *dirs* a scan loads (:func:`_sig_entries`)."""
    return [base / key for base, key in _sig_entries(dirs)]


def _init_project_sigs(cfg: Any, json_output: bool, matched_only: bool = False) -> None:
    """Copy the shared sig checkout into the project's ``flirt_sigs/``.

    Record the bytes of each copy. A published withdrawal can replace a
    known stock copy. A local edit takes precedence and is reported.

    With *matched_only*, copy just the CRT family matching the target's
    detected linkage (static→``libcmt*``, dynamic→``msvcrt*``/``crtdll*``;
    unknown linkage copies both) plus the WinAPI import sigs — typically a
    third of the checkout instead of all 260+ files.
    """
    try:
        repo = _flirt_sigs_repo()
    except ConfigError as exc:
        error_exit(str(exc), json_mode=json_output)
    if not repo.is_dir():
        if repo == NO_SIGS_CHECKOUT:
            error_exit(
                f"no shared signature directory configured. {_no_library_hint()}",
                json_mode=json_output,
            )
        error_exit(
            f"signature source not found: {repo}; {_no_library_hint()}", json_mode=json_output
        )
    wanted: set[str] | None = None
    linkage = ""
    if matched_only:
        linkage = _detect_crt_linkage(cfg)
        wanted = _matched_sig_names(linkage)
    dest = Path(cfg.root) / "flirt_sigs"
    if dest.is_symlink():
        error_exit("flirt_sigs/ cannot be a symlink", json_mode=json_output)
    dest.mkdir(parents=True, exist_ok=True)
    try:
        lock = dest / f"{_INSTALLED_SIGNATURES}.lock"
        if lock.is_symlink():
            raise ConfigError(f"signature install lock {lock} cannot be a symlink")
        with _SIGNATURE_INSTALL_LOCK, file_lock(lock):
            copied, replaced, removed, preserved = _sync_project_sigs(repo, dest, wanted)
    except (ConfigError, OSError) as exc:
        error_exit(str(exc), json_mode=json_output)
    total = len(signature_files([dest]))
    if json_output:
        json_print(
            {
                "copied": copied,
                "total": total,
                "dir": str(dest),
                "linkage": linkage,
                "replaced_withdrawn": replaced,
                "removed_withdrawn": removed,
                "preserved_withdrawn": preserved,
            }
        )
        return
    console.print(f"{counted(copied, 'signature pack')} copied to flirt_sigs/, {total} there now")
    for entry in replaced:
        console.print(
            untrusted_text(f"Replaced withdrawn {entry['old']} with {entry['replacement']}")
        )
    for entry in removed:
        console.print(untrusted_text(f"Removed withdrawn {entry['old']}: {entry['reason']}"))
    for key, reason in preserved.items():
        console.print(untrusted_text(f"Kept withdrawn {key}: {reason}"))


def _signature_version(meta: Any) -> tuple[int, int]:
    """The index's two OMF version fields, with zero for pre-versioned files."""
    if not isinstance(meta, dict):
        return 0, 0
    generator = meta.get("omf_generator")
    rule = meta.get("omf_collision_rule")
    return (
        generator if type(generator) is int and generator > 0 else 0,
        rule if type(rule) is int and rule > 0 else 0,
    )


def _local_signature_path(base: Path, key: str, *, resolved_base: Path | None = None) -> Path:
    # ReconDB ships POSIX filenames containing literal backslashes. The folded
    # spelling is the portable relative path portable_path_parts validates
    # (the raw key is refused there for its backslashes on every platform);
    # the join follows the host spelling: folded parts on Windows, where a
    # backslash is a separator, the literal-backslash name on POSIX.
    folded = key.replace("\\", "/")
    if not portable_path_parts(folded):
        raise ConfigError(f"signature path {key!r} leaves {base}")
    path = base.joinpath(*folded.split("/")) if os.sep == "\\" else base / key
    if not path.resolve().is_relative_to(
        resolved_base if resolved_base is not None else base.resolve()
    ):
        raise ConfigError(f"signature path {key!r} leaves {base}")
    return path


def _installed_copies(dest: Path) -> dict[str, dict[str, Any]]:
    """The install record of a project's ``flirt_sigs/`` *dest*: ``key -> {sha256, arch, ...}``.

    Empty when there is none (copies made before rebrew kept one).  Raises
    :class:`ConfigError` for a record that is a symlink, unreadable or malformed.
    """
    ledger = dest / _INSTALLED_SIGNATURES
    if ledger.is_symlink():
        raise ConfigError(f"signature install record {ledger} must not be a symlink")
    if not ledger.is_file():
        return {}
    try:
        installed = msgspec.json.decode(read_json_text(ledger))
    except ValueError as exc:
        raise ConfigError(f"signature install record {ledger} cannot be read: {exc}") from None
    if not isinstance(installed, dict) or any(
        not isinstance(entry, dict) or not isinstance(entry.get("sha256"), str)
        for entry in installed.values()
    ):
        raise ConfigError(f"signature install record {ledger} is invalid")
    return installed


def _sync_project_sigs(
    repo: Path, dest: Path, wanted: set[str] | None
) -> tuple[int, list[dict[str, str]], list[dict[str, str]], dict[str, str]]:
    """Bring *dest* in step with the checkout: withdrawals, dropped keys, new copies.

    Returns ``(copied, replaced, removed, preserved)``.
    """
    base = _sig_base(repo)
    resolved_base = base.resolve()
    resolved_dest = dest.resolve()
    index = _read_sig_index(base)
    files = index["files"] if index is not None else {}
    listed = {base: list(files)} if index is not None else None
    ledger = dest / _INSTALLED_SIGNATURES
    installed = _installed_copies(dest)
    withdrawn = index.get("withdrawn", {}) if index is not None else {}
    if not isinstance(withdrawn, dict):
        raise ConfigError("signature index withdrawal table must be an object")
    replaced: list[dict[str, str]] = []
    removed: list[dict[str, str]] = []
    preserved: dict[str, str] = {}
    for key, entry in sorted(withdrawn.items()):
        digest, replacement, reason = _withdrawal(key, entry, files)
        if replacement is None:
            if _remove_withdrawn(
                dest, key, digest, reason, installed, preserved, resolved_dest=resolved_dest
            ):
                removed.append({"old": key, "reason": reason})
        elif _refresh_withdrawn(
            base,
            dest,
            key,
            digest,
            replacement,
            files,
            installed,
            preserved,
            resolved_base=resolved_base,
            resolved_dest=resolved_dest,
        ):
            replaced.append({"old": key, "replacement": replacement})
    if index is not None:
        # A stock copy of a key the index lists neither as a file nor as withdrawn: a later
        # index dropped it.  An edited copy stays and keeps its recorded architecture.
        for key, record in sorted(installed.items()):
            path = _local_signature_path(dest, key, resolved_base=resolved_dest)
            if key not in files and key not in withdrawn and _stock_copy(path, record["sha256"]):
                path.unlink()
                del installed[key]
                removed.append({"old": key, "reason": _DROPPED_FROM_INDEX})

    copied = 0
    for source_base, key in _sig_entries([repo], listed):
        if wanted is not None and key not in wanted:
            continue
        src = _local_signature_path(
            source_base, key, resolved_base=resolved_base if source_base == base else None
        )
        target = _local_signature_path(dest, key, resolved_base=resolved_dest)
        if target.exists() or target.is_symlink():
            continue
        data = src.read_bytes()
        atomic_write_bytes(target, data)
        generator, rule = _signature_version(files.get(key))
        installed[key] = {
            "sha256": sha256(data).hexdigest(),
            "omf_generator": generator,
            "omf_collision_rule": rule,
            "arch": _indexed_arch(files.get(key)),
        }
        copied += 1
    if copied or replaced or removed:
        atomic_write_text(ledger, json.dumps(installed, sort_keys=True, indent=2) + "\n")
    return copied, replaced, removed, preserved


def _withdrawal(key: str, entry: Any, files: dict[str, Any]) -> tuple[str, str | None, str]:
    """``(sha256, replacement, reason)`` of one ``withdrawn`` entry of the index.

    recondb writes one of two forms: a ``replacement`` ``.pat``, or a removal
    with a ``reason`` and its ``evidence`` (then *replacement* is None and
    *reason* is the index's text).
    """
    fields = entry if isinstance(entry, dict) else {}
    digest = fields.get("sha256")
    replacement = fields.get("replacement")
    reason, evidence = fields.get("reason"), fields.get("evidence")
    removal = replacement is None and all(
        isinstance(text, str) and text.strip() for text in (reason, evidence)
    )
    if (
        not key.endswith(".sig")
        or key in files
        or not isinstance(digest, str)
        or len(digest) != 64
        or any(c not in "0123456789abcdef" for c in digest)
        or not (removal or (isinstance(replacement, str) and replacement.endswith(".pat")))
    ):
        raise ConfigError(f"invalid signature index withdrawal for {key!r}")
    return digest, replacement, str(reason) if removal else ""


def _stock_copy(path: Path, digest: str) -> bool:
    """True when *path* is a regular file holding exactly the bytes of *digest*."""
    return not path.is_symlink() and path.is_file() and sha256_file(path) == digest


def _remove_withdrawn(
    dest: Path,
    key: str,
    digest: str,
    reason: str,
    installed: dict[str, dict[str, Any]],
    preserved: dict[str, str],
    *,
    resolved_dest: Path | None = None,
) -> bool:
    """Remove one proven stock copy of a collection recondb withdrew without a replacement."""
    local_sig = _local_signature_path(dest, key, resolved_base=resolved_dest)
    if not local_sig.exists() and not local_sig.is_symlink():
        return False
    if not _stock_copy(local_sig, installed.get(key, {}).get("sha256", digest)):
        preserved[key] = (
            f"the local copy has been edited; the signature index withdrew it: {reason}"
        )
        return False
    local_sig.unlink()
    installed.pop(key, None)
    return True


def _refresh_withdrawn(
    base: Path,
    dest: Path,
    key: str,
    digest: str,
    replacement: str,
    files: dict[str, Any],
    installed: dict[str, dict[str, Any]],
    preserved: dict[str, str],
    *,
    resolved_base: Path | None = None,
    resolved_dest: Path | None = None,
) -> bool:
    """Replace one proven stock copy only after its published replacement is ready."""
    source_pat = _local_signature_path(base, replacement, resolved_base=resolved_base)
    local_sig = _local_signature_path(dest, key, resolved_base=resolved_dest)
    local_pat = _local_signature_path(dest, replacement, resolved_base=resolved_dest)
    new_version = _signature_version(files.get(replacement))
    if not all(new_version):
        raise ConfigError(f"withdrawn {key!r} has no indexed OMF pattern replacement with versions")
    if not local_sig.exists() and not local_sig.is_symlink():
        return False
    old = installed.get(key, {})
    if not _stock_copy(local_sig, old.get("sha256", digest)):
        preserved[key] = "the local copy does not match its installed or published digest"
        return False
    if new_version <= _signature_version(old):
        preserved[key] = "the replacement does not have a newer generator or collision rule"
        return False
    if source_pat.is_symlink() or not source_pat.is_file():
        raise ConfigError(f"withdrawn {key!r} has no published replacement at {replacement!r}")

    data = source_pat.read_bytes()
    replacement_digest = sha256(data).hexdigest()
    if local_pat.is_symlink() or (local_pat.exists() and not local_pat.is_file()):
        preserved[key] = f"the replacement path {replacement} already holds an unmanaged file"
        return False
    if local_pat.is_file() and sha256_file(local_pat) not in (
        replacement_digest,
        installed.get(replacement, {}).get("sha256"),
    ):
        preserved[key] = f"the local replacement {replacement} has been edited"
        return False
    atomic_write_bytes(local_pat, data)
    installed[replacement] = {
        "sha256": replacement_digest,
        "omf_generator": new_version[0],
        "omf_collision_rule": new_version[1],
        "arch": _indexed_arch(files.get(replacement)),
    }
    local_sig.unlink()
    installed.pop(key, None)
    return True


def _detect_crt_linkage(cfg: Any) -> str:
    """``static`` / ``dynamic`` / ``""`` for the target binary."""
    try:
        from rebrew.toolchain_detect import detect_toolchain

        info = detect_toolchain(Path(cfg.target_binary))
        return str(info.crt_linkage or "")
    except Exception:
        # Unknown linkage keeps every CRT-ish sig (see ``_matched_sig_names``);
        # log so a real detection failure is not mistaken for "no CRT".
        # WARNING, not DEBUG: "" is also the legitimate no-CRT answer, and a
        # DEBUG record is dropped at the default level, leaving a failed
        # detection indistinguishable from a binary with no CRT linkage.
        logging.getLogger(__name__).warning(
            "CRT linkage detection failed for %s; keeping every CRT-ish signature",
            getattr(cfg, "target_binary", "?"),
            exc_info=True,
        )
        return ""


#: CRT sig stems by linkage (``*_vc6.pat`` suffix stripped for matching).
_CRT_STATIC_STEMS = ("libcmt", "libcmtd")
_CRT_DYNAMIC_STEMS = ("msvcrt", "msvcrtd", "msvcirt", "msvcirtd", "crtdll")


def _matched_sig_names(linkage: str) -> set[str]:
    """The keys (:func:`_sig_key`) of the sig files worth copying for *linkage* (best-effort heuristics).

    Unknown linkage keeps everything CRT-ish plus WinAPI; known linkage
    keeps its own CRT family plus WinAPI and drops the other family (a
    static binary never matches msvcrt imports and vice versa).
    """
    names: set[str] = set()
    try:
        repo = _flirt_sigs_repo()
    except ConfigError:
        # Best-effort helper reached only after the caller already validated
        # the same env value, so there is nothing left to report here.
        return names
    if not repo.is_dir():
        return names
    for _base, key in _sig_entries([repo]):
        stem = key.rpartition("/")[2].lower()
        is_crt = stem.startswith(_CRT_STATIC_STEMS + _CRT_DYNAMIC_STEMS)
        if (
            not is_crt
            or not linkage
            or (linkage == "static" and stem.startswith(_CRT_STATIC_STEMS))
            or (linkage == "dynamic" and stem.startswith(_CRT_DYNAMIC_STEMS))
        ):
            names.add(key)  # WinAPI + misc always; CRT iff linkage matches
    return names


class SignatureFileError(RebrewError, ValueError):
    """A ``.sig`` or ``.pat`` file python-flirt cannot parse."""


class SignatureIndexKeyError(ConfigError):
    """A signature directory's ``index.json`` lists a key that is not a path inside it.

    The message names the index as ``<directory>/index.json`` and the key as written,
    never a host path.
    """


#: Most bytes a compressed ``.sig`` body may inflate to.  The largest of the
#: 3,165 compressed files in the recondb corpus (2026-12-01),
#: ``flare_msvc_atlmfc_32_64.sig``, inflates to 42,928,316 bytes.
MAX_SIG_INFLATED_BYTES = 64 * 1024 * 1024
_SIG_COMPRESSED = 0x10
#: Header bytes between the fixed 0x25-byte part and the library name, by version.
_SIG_HEADER_EXTRA = {5: 0, 6: 4, 7: 4, 8: 6, 9: 6, 10: 8}


def inflated_sig(content: bytes, name: str) -> bytes:
    """The ``.sig`` *content* (file *name*) with a compressed body inflated.

    python-flirt inflates a compressed body (feature bit 0x10, zlib) whole,
    without a limit; this inflates it to at most :data:`MAX_SIG_INFLATED_BYTES`
    and clears the bit, and python-flirt parses the result as it would have
    parsed its own inflate.  Bytes python-flirt refuses as a header are returned
    as given.  Raises :class:`SignatureFileError` for a body that does not
    inflate or inflates past the bound.
    """
    if (
        len(content) < 0x25
        or content[:6] != b"IDASGN"
        or content[6] not in _SIG_HEADER_EXTRA
        or not content[0x10] & _SIG_COMPRESSED
    ):
        return content
    header_size = 0x25 + _SIG_HEADER_EXTRA[content[6]] + content[0x22]
    inflater = zlib.decompressobj()
    try:
        body = inflater.decompress(content[header_size:], MAX_SIG_INFLATED_BYTES + 1)
    except zlib.error as exc:
        raise SignatureFileError(f"{name} has a body that does not inflate") from exc
    if len(body) > MAX_SIG_INFLATED_BYTES:
        raise SignatureFileError(f"{name} inflates past {MAX_SIG_INFLATED_BYTES:,} bytes")
    if not inflater.eof:
        raise SignatureFileError(f"{name} has a truncated compressed body")
    header = bytearray(content[:header_size])
    header[0x10] &= ~_SIG_COMPRESSED & 0xFF
    return bytes(header) + body


def parse_signature_file(path: Path, *, content: bytes | None = None) -> list[Any]:
    """The signatures of one ``.sig`` (binary) or ``.pat`` (text) file.

    *content* is the file's bytes when the caller already read them (doctor's
    strict UTF-8 probe); passing it avoids a second read of the same file.

    Raises :class:`SignatureFileError` for a file python-flirt cannot parse:
    its errors, and its panics, which pyo3 raises as a ``BaseException``
    (``pyo3_runtime.PanicException``) that ``except Exception`` does not catch,
    and a compressed body :func:`inflated_sig` refuses.
    A ``.pat`` is decoded with ``errors="replace"``, not ``"ignore"``: dropping a
    byte merges distinct names (``b"foo\xe9"`` would become the unrelated ``"foo"``).
    Raises :class:`OSError` when the file cannot be read.
    """
    if flirt is None:
        raise SignatureFileError(FLIRT_MISSING_MSG)
    if content is None:
        content = path.read_bytes()
    is_sig = is_folded_suffix(path, ".sig")
    if is_sig:
        content = inflated_sig(content, path.name)
    try:
        if is_sig:
            return list(flirt.__dict__["parse_sig"](content))
        return list(flirt.__dict__["parse_pat"](content.decode("utf-8", errors="replace")))
    except EXITS:
        raise
    except BaseException as exc:  # a python-flirt panic is a BaseException
        raise SignatureFileError(f"{path.name} is not a signature file python-flirt reads") from exc


def compile_signatures(sigs: list[Any]) -> Any:
    """python-flirt's matcher for *sigs*.

    A signature whose pattern python-flirt parsed but cannot compile (an empty
    one) makes ``flirt.compile`` panic; pyo3 raises that as
    ``pyo3_runtime.PanicException``, a direct ``BaseException`` subclass whose
    module cannot be imported, so it is matched by module and name and becomes
    :class:`SignatureFileError`.  Anything else propagates.
    """
    if flirt is None:
        raise SignatureFileError(FLIRT_MISSING_MSG)
    try:
        return flirt.__dict__["compile"](sigs)
    except BaseException as exc:
        kind = type(exc)
        if (kind.__module__, kind.__qualname__) != ("pyo3_runtime", "PanicException"):
            raise
        raise SignatureFileError("the signatures do not compile into a matcher") from exc


#: Unreadable signature files a scan names; it counts the rest.
NAMED_UNREADABLE = 5


class UnreadableFiles:
    """Print a warning for each signature file a scan cannot read.

    The first :data:`NAMED_UNREADABLE` print as they are added, the others as one
    count in :meth:`close`: a checkout with an index and without its files has thousands.
    A *quiet* one counts and prints nothing, for a scan of files another one reported.
    """

    def __init__(self, *, quiet: bool = False) -> None:
        self.count = 0
        self.quiet = quiet

    def add(self, name: str | Path, exc: Exception) -> None:
        """Count file *name*, and print it with the reason when it is among the first."""
        self.count += 1
        if self.count <= NAMED_UNREADABLE and not self.quiet:
            reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else exc
            console.print(
                f"[yellow]warning:[/yellow] unreadable signature {untrusted_ident(name)}: "
                f"{error_text(untrusted_ident(reason))}"
            )

    def close(self) -> None:
        """Print how many files there were, when some of them were not named."""
        if self.count > NAMED_UNREADABLE and not self.quiet:
            console.print(
                f"[yellow]warning:[/yellow] unreadable signature files: {self.count:,}, "
                f"the first {NAMED_UNREADABLE} named above"
            )


def _parse_sig_files(files: list[Path]) -> list[Any]:
    """The signatures of *files*, in one list (:func:`_parse_each`)."""
    return [sig for parsed in _parse_each(files) for sig in parsed]


def _parse_each(files: list[Path]) -> list[list[Any]]:
    """Parse each FLIRT signature file, warning (not aborting) on bad ones, which have no signatures.

    Prints one line for all of them: a recondb checkout has more than 40,000 files for an architecture.
    """
    if flirt is None:
        warnings.warn("python-flirt not installed, skipping signature scan", stacklevel=2)
        return [[] for _file in files]
    each: list[list[Any]] = []
    unreadable = UnreadableFiles()
    for filepath in files:
        try:
            parsed = parse_signature_file(filepath)
        except (OSError, SignatureFileError) as e:
            # One bad file must not abort the whole scan.
            unreadable.add(filepath, e)
            parsed = []
        each.append(parsed)
    unreadable.close()
    if loaded := len(files) - unreadable.count:
        source = (
            untrusted_ident(files[0].name) if len(files) == 1 else counted(loaded, "signature file")
        )
        console.print(f"Loaded {counted(sum(map(len, each)), 'signature')} from {source}")
    return each


#: BinaryInfo.arch -> the signature index's architecture vocabulary (recondb
#: ``tools/select_sigs.py`` ``classify``); an arch missing here selects no indexed file
#: (:func:`select_signature_files`).  Public:
#: `analyze` filters the dossier's FLIRT scan the same way `rebrew library scan-signatures` does.
ARCH_FAMILIES: dict[str, str] = {
    "x86_16": "x86",
    "x86_32": "x86",
    "x86_64": "x64",
    "arm32": "arm",
    "arm32-thumb": "arm",
    "thumb": "arm",
    "arm64": "arm64",
    "mips32": "mips",
    "mips64": "mips",
    "ppc32": "ppc",
    "ppc64": "ppc",
    "sh2": "sh",
    "xtensa": "xtensa",
    "alpha": "alpha",
    "alpha64": "alpha",
    "ia64": "ia64",
}


def _read_sig_index(base: Path) -> dict[str, Any] | None:
    candidate = base / "index.json"
    if not candidate.is_file():
        return None
    try:
        data = msgspec.json.decode(read_json_text(candidate))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"signature index {candidate} cannot be read: {exc}") from None
    version = data.get("schema_version") if isinstance(data, dict) else None
    if (
        not isinstance(data, dict)
        or type(version) is not int
        or version not in _SIGNATURE_INDEX_SCHEMA_VERSIONS
    ):
        versions = " or ".join(map(str, _SIGNATURE_INDEX_SCHEMA_VERSIONS))
        raise ConfigError(
            f"signature index {candidate} must use schema_version {versions}; "
            "use a signature directory with a supported index"
        )
    if not isinstance(data.get("files"), dict):
        raise ConfigError(f"signature index {candidate} has no object of files")
    return data


def _index_key_inside(base: Path, key: Any) -> bool:
    """Whether index key *key* names a path inside *base*, decided without leaving it.

    The key must be a portable relative path (:func:`portable_path_parts`: no ``..``, no
    absolute spelling), checked with backslashes read as separators too, since ReconDB's
    POSIX filenames keep literal backslashes (as :func:`_local_signature_path` does).  No
    directory or file ``base / key`` walks through may be a symlink.  Only paths under
    *base* are ``lstat``-ed; the joined path is never resolved, so the answer does not
    depend on anything outside *base*.
    """
    if not isinstance(key, str):
        return False
    folded = key.replace("\\", "/")
    if not portable_path_parts(folded):
        return False
    current = base
    # The walk follows the same parts _local_signature_path joins: the folded
    # segments on Windows, the literal-backslash name on POSIX.
    for part in folded.split("/") if os.sep == "\\" else Path(key).parts:
        current /= part
        if current.is_symlink():
            return False
    return True


def _indexed_arch(meta: Any) -> str:
    """The architecture an index entry *meta* states; ``""`` when it states none."""
    return str(meta.get("arch", "")) if isinstance(meta, dict) else ""


def _arch_index(dirs: list[Path]) -> tuple[dict[str, str], dict[Path, list[str]], dict[str, str]]:
    """``key -> arch`` from the ``index.json`` beside the signatures, each base that ships one with its keys,
    and ``key -> sha256`` of the files its ``withdrawn`` table names.

    recondb publishes the architecture of every file it loads (its own
    ``tools/index_sigs.py``) in ``sigs/index.json``, keyed by the file's path
    relative to ``sigs/`` (:func:`_sig_key`); ``""`` is an architecture it does
    not state (:func:`select_signature_files`).  An earlier root's entry wins.  A
    root without an index (a project's ``flirt_sigs/``, a user's own directory)
    has none to read.  Raises :class:`ConfigError` for an index that cannot be
    read, uses an unsupported schema version, or lists a key outside
    its directory (:class:`SignatureIndexKeyError`, :func:`_index_key_inside`).
    """
    index: dict[str, str] = {}
    indexed: dict[Path, list[str]] = {}
    withdrawn: dict[str, str] = {}
    for root in dirs:
        if not root.is_dir():
            continue
        base = _sig_base(root)
        data = _read_sig_index(base)
        if data is None:
            continue
        files = data["files"]
        for key in files:  # a project's own index must not name a file outside its directory
            if not _index_key_inside(base, key):
                raise SignatureIndexKeyError(
                    f"{base.name}/index.json: key {key!r} is not a path inside its directory"
                )
        indexed[base] = list(files)
        for key, meta in files.items():
            index.setdefault(key, _indexed_arch(meta))
        table = data.get("withdrawn", {})
        for key, entry in (table if isinstance(table, dict) else {}).items():
            if isinstance(entry, dict) and isinstance(entry.get("sha256"), str):
                withdrawn.setdefault(key, entry["sha256"])
    return index, indexed, withdrawn


def signature_roots(project_root: Path) -> list[Path]:
    """The roots every FLIRT scan of a project reads: its ``flirt_sigs/`` copies, then the recondb checkout.

    `rebrew library scan-signatures`, `rebrew library identify` and `rebrew
    binary analyze` all select from these (:func:`select_signature_files`), so
    they answer from the same files; the project's copy of a directory and
    stem wins over the checkout's.
    """
    return [project_root / "flirt_sigs", _flirt_sigs_repo()]


def select_signature_files(
    dirs: list[Path],
    arch: str = "",
    *,
    unstated: list[tuple[Path, str]] | None = None,
    quiet: bool = False,
) -> list[tuple[Path, str]]:
    """``(base, key)`` of each signature file of *dirs* worth trying for *arch*; the file is ``base / key``.

    A file an index lists under another architecture is skipped; with *arch*
    ``""`` (an arch :data:`ARCH_FAMILIES` does not map) every file an index
    lists under an architecture is.  One it lists without an architecture (absent or ``""``) is not
    selected, whatever *arch* is: its ``(base, key)`` goes to *unstated* when
    given, for a caller that loads it on request and marks what it matched.
    A root with an index is not walked: the index is that checkout's list of
    what it ships, so a file it does not list is not selected and one it
    lists but the checkout lacks is reported unreadable by the parse.
    What it skips is printed, unless *quiet*.

    A file under a root without an index (a project's ``flirt_sigs/``, a
    user's own directory) is selected unless:

    - it holds exactly the bytes of a file an index withdrew, or the bytes its
      install record (:func:`_installed_copies`) holds for a key no index lists
      at all (a stock copy ``rebrew library init-signatures`` has not yet
      replaced or removed): the next root's file of that stem is selected;
    - an index lists its key under another architecture;
    - no index lists its key and its install record states another
      architecture, or none (then it is an unstated one, as above).  A file
      the install record does not name is the user's own and is selected.

    Raises :class:`ConfigError` for an index :func:`_arch_index` refuses or an
    install record :func:`_installed_copies` refuses.
    """
    index, indexed, withdrawn = _arch_index(dirs)
    stale: set[tuple[Path, str]] = set()
    dropped: set[tuple[Path, str]] = set()
    recorded: dict[str, str] = {}
    for root in dirs:
        if not root.is_dir() or (base := _sig_base(root)) in indexed:
            continue
        stale.update(
            (base, key) for key, digest in withdrawn.items() if _stock_copy(base / key, digest)
        )
        for key, record in _installed_copies(base).items():
            if key in index:
                continue
            if indexed and key not in withdrawn and _stock_copy(base / key, record["sha256"]):
                dropped.add((base, key))
            else:
                recorded.setdefault(key, str(record.get("arch", "")))
    if stale and not quiet:
        console.print(
            f"Skipped {counted(len(stale), 'withdrawn signature file')}; run "
            "'rebrew library init-signatures' to replace or remove them"
        )
    if dropped and not quiet:
        console.print(
            f"Skipped {counted(len(dropped), 'signature file')} the checkout's index no longer lists; "
            "'rebrew library init-signatures' removes them"
        )
    selected: list[tuple[Path, str]] = []
    other_arch = 0
    for base, key in _sig_entries(dirs, indexed, frozenset(stale | dropped)):
        stated = index.get(key, recorded.get(key))
        if stated == "":
            if unstated is not None:
                unstated.append((base, key))
        elif stated is None or stated == arch:
            selected.append((base, key))
        else:
            other_arch += 1
    if other_arch and not quiet:
        console.print(
            f"Architecture {arch or 'unknown'}: skipped {counted(other_arch, 'signature file')} "
            "that cannot match"
        )
    return selected


def load_signatures_for(
    dirs: list[Path], arch: str = "", *, unstated: list[tuple[Path, str]] | None = None
) -> list[Any]:
    """Parse the signatures :func:`select_signature_files` selects for *arch* from *dirs*.

    The whole library is ~12 M patterns and python-flirt builds one matcher
    for everything loaded, which does not fit in memory, hence the selection.
    """
    selected = select_signature_files(dirs, arch, unstated=unstated)
    return _parse_sig_files([base / key for base, key in selected])


def unstated_matchers(unstated: list[tuple[Path, str]]) -> list[tuple[Any, str]]:
    """A compiled matcher and the key of each file in *unstated*, for a scan that loads them on request.

    One matcher per file, so each match names the file it rests on.
    """
    parsed = _parse_each([base / key for base, key in unstated])
    return [
        (compile_signatures(sigs), key)
        for (_base, key), sigs in zip(unstated, parsed, strict=True)
        if sigs
    ]


def unstated_marks(source: str) -> dict[str, Any]:
    """The members a match from the unstated-architecture file *source* carries; none for ``""``."""
    return {"signature_file": source, "architecture_not_stated": True} if source else {}


@lru_cache(maxsize=32)
def _capstone_for_arch(arch: str, endian: str = "") -> tuple[int, int]:
    """Capstone ``(cs_arch, mode)`` for a rebrew arch string, via binary_loader."""
    from types import SimpleNamespace

    from rebrew.formats.binary_loader import capstone_config_for

    info: Any = SimpleNamespace(arch=arch, endian=endian)
    return capstone_config_for(info)


#: Probe stride per arch: a function's start alignment.  RISC functions start
#: on an instruction boundary (4 bytes; SH2 instructions are 2).  16-bit x86
#: compilers align a library member's segment to a byte or a word and pack
#: its functions without padding (39 of 198 library starts in an MSC 6.0
#: program are odd), so every byte is probed.  32- and 64-bit x86 keep 16, the
#: section alignment of the COFF objects their libraries ship.
_ARCH_STRIDE: dict[str, int] = {
    "x86_16": 1,
    "mips32": 4,
    "mips64": 4,
    "arm32": 4,
    "arm32-thumb": 2,
    "thumb": 2,
    "arm64": 4,
    "ppc32": 4,
    "ppc64": 4,
    "sh2": 2,
}


def arch_stride(arch: str) -> int:
    """Probe stride for *arch* (``_FUNC_ALIGNMENT`` when unknown)."""
    return _ARCH_STRIDE.get(arch, _FUNC_ALIGNMENT)


_X86_STOPS: frozenset[str] = frozenset(("int3", "hlt", "ud2", ".byte"))
_X86_32_ONE_BYTE_OPS: frozenset[int] = frozenset((*range(0x50, 0x60), 0x90, 0xC9))
_X86_32_MODRM_OPS: frozenset[int] = frozenset(
    (
        0x01,
        0x03,
        0x09,
        0x0B,
        0x21,
        0x23,
        0x29,
        0x2B,
        0x31,
        0x33,
        0x39,
        0x3B,
        0x85,
        0x89,
        0x8B,
        0x8D,
    )
)


def _x86_32_fast_scan(code_data: bytes, offset: int, scan_end: int) -> tuple[int | None, int]:
    """Advance *pos* through common unprefixed x86-32 instructions until a terminator.

    Returns ``(size, pos)``: *size* is the final function size when a terminator
    (``ret``/``retf``/``int3``/``hlt``/``ud2``) or *scan_end* is reached;
    otherwise *size* is ``None`` and *pos* is the first unhandled instruction
    offset for Capstone to continue from.
    """
    pos = offset
    one_byte = _X86_32_ONE_BYTE_OPS
    modrm_ops = _X86_32_MODRM_OPS
    while pos < scan_end:
        op0 = code_data[pos]
        if op0 in one_byte:
            pos += 1
            continue
        if op0 in (0xC3, 0xCB):  # ret / retf
            return pos - offset + 1, pos
        if op0 in (0xCC, 0xF4):  # int3 / hlt
            return pos - offset, pos
        if op0 in modrm_ops:
            if pos + 2 > scan_end:
                return None, pos
            modrm = code_data[pos + 1]
            mod = modrm >> 6
            rm = modrm & 7
            if mod == 3:
                if op0 == 0x8D:  # lea reg, reg is invalid
                    return None, pos
                pos += 2
                continue
            if mod == 1:
                ilen = 4 if rm == 4 else 3
                if pos + ilen > scan_end:
                    return None, pos
                pos += ilen
                continue
            if mod == 0:
                if rm == 5:
                    if pos + 6 > scan_end:
                        return None, pos
                    pos += 6
                    continue
                if rm == 4:
                    if pos + 3 > scan_end:
                        return None, pos
                    ilen = 7 if (code_data[pos + 2] & 7) == 5 else 3
                    if pos + ilen > scan_end:
                        return None, pos
                    pos += ilen
                    continue
                pos += 2
                continue
            ilen = 7 if rm == 4 else 6
            if pos + ilen > scan_end:
                return None, pos
            pos += ilen
            continue
        if op0 in (0xE8, 0xE9, 0x68) or 0xB8 <= op0 <= 0xBF or 0xA0 <= op0 <= 0xA3:
            if pos + 5 > scan_end:
                return None, pos
            pos += 5
            continue
        if 0x70 <= op0 <= 0x7F or op0 in (0xEB, 0x6A):
            if pos + 2 > scan_end:
                return None, pos
            pos += 2
            continue
        if op0 == 0x83:
            if pos + 2 > scan_end:
                return None, pos
            modrm = code_data[pos + 1]
            mod = modrm >> 6
            if mod == 3 and pos + 3 <= scan_end:
                pos += 3
                continue
            if mod == 1:
                ilen = 5 if (modrm & 7) == 4 else 4
                if pos + ilen <= scan_end:
                    pos += ilen
                    continue
            if modrm == 0x3D and pos + 7 <= scan_end:
                pos += 7
                continue
            return None, pos
        if op0 in (0xC2, 0xCA):  # ret imm16 / retf imm16
            if pos + 3 <= scan_end:
                return pos - offset + 3, pos
            return None, pos
        if op0 == 0x0F and pos + 2 <= scan_end:
            op1 = code_data[pos + 1]
            if op1 == 0x0B:  # ud2
                return pos - offset, pos
            if 0x80 <= op1 <= 0x8F and pos + 6 <= scan_end:
                pos += 6
                continue
            return None, pos
        if op0 == 0xFF and pos + 6 <= scan_end and code_data[pos + 1] in (0x15, 0x25):
            pos += 6
            continue
        return None, pos
    return scan_end - offset, pos


def find_func_size(
    code_data: bytes,
    offset: int,
    arch: str = "x86_32",
    endian: str = "",
    *,
    _cache: dict[tuple[int, str, str], int] | None = None,
) -> int:
    """Estimate function size by disassembling to the arch's terminator.

    Capstone decodes from *offset* so a ``0xC3``/``0xC2`` byte that is an
    opcode operand or ModRM (not a real ``ret``) never ends the function
    early; ``int3`` padding and unknown bytes end the scan without
    contributing.  RISC terminators are architecture-specific (``jr $ra`` with
    its delay slot, ``bx lr``, ``blr``, ``rts``).  Falls back to the byte-window
    heuristic when capstone is unavailable.

    *arch* is a rebrew arch string (``x86_32``, ``mips32``, ``arm32``, …), not
    the signature family — mis-decoding MIPS as x86 silently returns the whole
    4096-byte scan window for every function.

    *_cache*, when given, memoizes sizes by ``(offset, arch, endian)`` for
    one scan over one *code_data* buffer (the caller creates a fresh dict
    per buffer): a stride probe re-sizes a hit at a later offset, and a
    scan that never hits a terminator otherwise re-walks the same
    4096-byte window at every stride step.  Do not reuse a cache across
    different buffers.
    """
    offset = max(offset, 0)
    max_scan = min(_MAX_FUNC_SCAN, max(0, len(code_data) - offset))
    if max_scan <= 0:
        return 0
    scan_end = offset + max_scan
    if _cache is not None:
        hit = _cache.get((offset, arch, endian))
        if hit is not None:
            return hit
    result = _find_func_size_uncached(code_data, offset, arch, endian, max_scan, scan_end)
    if _cache is not None:
        _cache[offset, arch, endian] = result
    return result


def _find_func_size_uncached(
    code_data: bytes, offset: int, arch: str, endian: str, max_scan: int, scan_end: int
) -> int:
    try:
        from rebrew.binary.analysis import capstone_handle
        from rebrew.formats.binary_loader import X86_MAX_INSN_BYTES

        cs_arch, mode = _capstone_for_arch(arch, endian)
        # skipdata keeps an undecodable byte as a `.byte` pseudo-instruction
        # (capstone's default skipdata mnemonic).  Without it capstone stops
        # at that byte, the loop ends with no terminator, and the function is
        # reported as the whole 4096-byte scan window.  The handle is cached
        # per thread: a signature scan calls this once per hit, and building
        # a fresh ``Cs`` costs more than decoding a short function.
        md: Any = capstone_handle(cs_arch, mode, skipdata=True)
    except Exception as exc:
        logging.getLogger(__name__).debug("capstone skipdata setup failed: %s", exc)
        md = None
    if md is not None:
        pos = offset
        if arch == "x86_32":
            fast_size, pos = _x86_32_fast_scan(code_data, offset, scan_end)
            if fast_size is not None:
                return fast_size
        is_mips = arch.startswith("mips")
        is_ppc = arch.startswith("ppc")
        is_arm32 = arch == "arm32"
        is_thumb = arch in ("arm32-thumb", "thumb")
        is_arm64 = arch == "arm64"
        is_sh2 = arch == "sh2"
        is_fixed_width = is_mips or is_ppc or is_arm32 or is_arm64 or is_sh2
        is_x86 = not (is_fixed_width or is_thumb)
        x86_stops = _X86_STOPS
        for chunk_limit in (128, 512, max_scan):
            chunk_end = min(offset + chunk_limit, scan_end)
            if pos >= chunk_end:
                continue
            is_final = chunk_end >= scan_end
            next_pos = chunk_end
            for insn_addr, insn_size, mnemonic, operands in md.disasm_lite(
                code_data[pos:chunk_end], pos
            ):
                if (
                    not is_final
                    and not is_fixed_width
                    and insn_addr + X86_MAX_INSN_BYTES > chunk_end
                ):
                    next_pos = insn_addr
                    break
                if is_x86:
                    if mnemonic.startswith("ret"):
                        return insn_addr - offset + insn_size
                    if mnemonic in x86_stops:
                        return insn_addr - offset
                elif is_mips:
                    # Return jumps carry a delay slot belonging to the function.
                    if mnemonic in ("j", "jr"):
                        return min(insn_addr - offset + insn_size + 4, max_scan)
                elif is_arm32 or is_thumb:
                    if (
                        (mnemonic in ("pop", "pop.w") and "pc" in operands)
                        or (mnemonic in ("ldr", "ldr.w") and operands.startswith("pc, [sp]"))
                        or (mnemonic == "bx" and "lr" in operands)
                        or mnemonic in ("b", "b.w")
                    ):
                        return insn_addr - offset + insn_size
                elif is_arm64:
                    if mnemonic == "ret":
                        return insn_addr - offset + insn_size
                elif is_ppc:
                    if mnemonic in ("blr", "bctr"):
                        return insn_addr - offset + insn_size
                elif is_sh2 and mnemonic == "rts":
                    return min(insn_addr - offset + insn_size + 2, max_scan)
                next_pos = insn_addr + insn_size
            pos = next_pos
            if is_final:
                break
        return max_scan
    for i in range(offset, scan_end):
        b = code_data[i]
        if b == 0xC3:  # ret
            return i - offset + 1
        # ret imm16 (C2 xx xx): 3-byte instruction, must fit within scan window
        if b == 0xC2 and i + 2 < scan_end:
            return i - offset + 3
    return max_scan


def _hit_starts(hits: list[Any]) -> list[tuple[str, ...]]:
    """The names each matched signature gives its first byte, in the signature's order.

    A signature's names at other offsets (``:0064@ LeadUpVec``, a label of
    the module or a second entry point) name other addresses, not the match.
    """
    starts: list[tuple[str, ...]] = []
    for m in hits:
        names: dict[str, None] = {}
        for n in m.names:
            label, offset = (n[0], n[2]) if isinstance(n, tuple) else (str(n), 0)
            if label and offset == 0:
                names.setdefault(label)
        starts.append(tuple(names))
    return starts


#: The name a FLIRT signature gives a function it has no name for.  It is no name: it never
#: leads a match's names, whose first one a person and the backend read.
FLIRT_PLACEHOLDER = "?"


def _names_at_start(starts: list[tuple[str, ...]]) -> list[str]:
    """Distinct names of a match's signatures (:func:`_hit_starts`): every real name in
    sorted order, then :data:`FLIRT_PLACEHOLDER` when a signature gave it.

    python-flirt returns a match's signatures in no fixed order (two runs of one matcher
    over the same bytes listed `__allmul` and `?` both ways), so the order is made here:
    the names, and the module the first one gives, do not change between runs or with
    how the signature files were split into matchers.
    """
    names = {name for start in starts for name in start}
    real = sorted(names - {FLIRT_PLACEHOLDER})
    return real + ([FLIRT_PLACEHOLDER] if FLIRT_PLACEHOLDER in names else [])


def code_regions(info: Any) -> list[tuple[int, bytes, str]]:
    """``(va, bytes, name)`` of each region a signature scan probes, in address order.

    The sections the loader marks code: PE, ELF and Mach-O flags, NE segments
    its probe calls code.  A plain MZ image is one pseudo section, the whole
    load module, so its code comes from
    :func:`rebrew.formats.binary_loader.mz_code_spans`.  Without either,
    ``.text`` or ``__text``; empty when there is none.
    """
    from rebrew.formats.binary_loader import mz_code_spans

    if getattr(info, "format", "") == "mz":
        text = info.sections[".text"]
        return [
            (
                text.va + start,
                info.data[text.file_offset + start : text.file_offset + end],
                f"code 0x{text.va + start:x}..0x{text.va + end:x}",
            )
            for start, end in mz_code_spans(info)
        ]
    regions: list[tuple[int, bytes, str]] = []
    for name, sec in info.sections.items():
        if not getattr(sec, "is_code", False):
            continue
        end = min(sec.file_offset + sec.raw_size, len(info.data))
        if end > sec.file_offset:
            regions.append((sec.va, info.data[sec.file_offset : end], name))
    if not regions:
        for name in (".text", "__text"):
            if name in info.sections:
                sec = info.sections[name]
                end = min(sec.file_offset + sec.raw_size, len(info.data))
                regions.append((sec.va, info.data[sec.file_offset : end], name))
                break
    return sorted(regions, key=lambda region: region[0])


def same_name_overlap(
    va: int, names: list[str], reported: list[tuple[int, frozenset[str]]]
) -> bool:
    """True when a match in *reported* (address order) starts within the 32-byte lead before *va*
    and carries one of *names*.

    That is the same function seen through a sibling pattern loaded beside it (another
    memory model's, D3-data8-059), not a second function.
    """
    if not reported:
        return False
    # Address-ordered: only the open window (va - W, va) can overlap. Bisect
    # the bounds so a dense scan does not walk every earlier hit.
    lo = bisect.bisect_right(reported, va - _MIN_MATCH_WINDOW, key=lambda row: row[0])
    hi = bisect.bisect_left(reported, va, key=lambda row: row[0])
    return any(not reported[i][1].isdisjoint(names) for i in range(lo, hi))


def iter_match_offsets(code_size: int, *, stride: int = 16, min_window: int = 32) -> range:
    """Return a range of byte offsets to probe for FLIRT matches."""
    if code_size < min_window:
        return range(0)
    last_start = code_size - min_window
    return range(0, last_start + 1, stride)


def match_text(
    matcher: Any,
    code_data: bytes,
    base_va: int,
    *,
    stride: int | None = None,
    arch: str = "x86_32",
    endian: str = "",
    max_ambiguous: int = _MAX_AMBIGUOUS,
    zero_fill: list[int] | None = None,
    same_name: list[int] | None = None,
    source: str = "",
) -> list[dict[str, Any]]:
    """Scan *code_data* with a compiled FLIRT *matcher*.

    Returns one dict per match: ``{"va", "size", "name"}`` where *va* is
    ``base_va + offset``.  A match of several names has an empty ``name`` and
    lists them (:func:`_names_at_start`) as ``names``; no single name is
    taken from it.  Broad signatures (more than
    *max_ambiguous* candidate names at one offset) are skipped so library
    identification never guesses.  A hit on zero fill (an all-zero lead) is
    skipped, and its VA goes to *zero_fill* when given; so is a match that
    :func:`same_name_overlap` calls an earlier match's sibling, to *same_name*.
    Each match of a *source* file (an unstated architecture) carries
    :func:`unstated_marks`.
    Shared by ``rebrew binary analyze`` and ``rebrew library identify``.

    *stride* defaults to :func:`arch_stride` for *arch* (2 for SH2, 4 for the
    other RISC arches, 16 for x86); function sizes are decoded with the same
    architecture and *endian*
    (``"little"``/``"big"``/``""``) — MIPS ships in both byte orders.
    """
    if stride is None:
        stride = arch_stride(arch)
    return matches_at(
        offset_hits(matcher, code_data, stride=stride),
        code_data,
        base_va,
        arch=arch,
        endian=endian,
        max_ambiguous=max_ambiguous,
        zero_fill=zero_fill,
        same_name=same_name,
        source=source,
    )


_FLIRT_WINDOW = 1024
_PAD_WINDOW_BY_BYTE: tuple[bytes | None, ...] = tuple(
    bytes(_FLIRT_WINDOW)
    if b == 0x00
    else b"\xcc" * _FLIRT_WINDOW
    if b == 0xCC
    else b"\x90" * _FLIRT_WINDOW
    if b == 0x90
    else None
    for b in range(256)
)


def offset_hits(matcher: Any, code_data: bytes, *, stride: int) -> dict[int, list[tuple[str, ...]]]:
    """Each probed offset of *code_data* that a signature of *matcher* matches, with the
    names each matching signature gives its first byte (:func:`_hit_starts`).  The hits
    of several matchers over the same code merge offset by offset, and
    :func:`matches_at` filters them as one matcher's."""
    found: dict[int, list[tuple[str, ...]]] = {}
    n = len(code_data)
    win = _FLIRT_WINDOW
    match_fn = matcher.match
    startswith = code_data.startswith
    pad_by_byte = _PAD_WINDOW_BY_BYTE
    pad_cache: dict[int, list[tuple[str, ...]] | None] = {}
    for offset in iter_match_offsets(n, stride=stride, min_window=_MIN_MATCH_WINDOW):
        b0 = code_data[offset]
        pad = pad_by_byte[b0]
        if pad is not None and offset + win <= n and startswith(pad, offset):
            if b0 not in pad_cache:
                pad_hits = match_fn(pad)
                pad_cache[b0] = _hit_starts(pad_hits) if pad_hits else None
            cached = pad_cache[b0]
            if cached is not None:
                found[offset] = cached
            continue
        hits = match_fn(code_data[offset : offset + win])
        if hits:
            found[offset] = _hit_starts(hits)
    return found


def matches_at(
    found: Mapping[int, list[tuple[str, ...]]],
    code_data: bytes,
    base_va: int,
    *,
    arch: str = "x86_32",
    endian: str = "",
    max_ambiguous: int = _MAX_AMBIGUOUS,
    zero_fill: list[int] | None = None,
    same_name: list[int] | None = None,
    source: str = "",
) -> list[dict[str, Any]]:
    """:func:`match_text`'s matches from the hits :func:`offset_hits` found."""
    matches: list[dict[str, Any]] = []
    reported: list[tuple[int, frozenset[str]]] = []
    seen_vas: set[int] = set()
    size_cache: dict[tuple[int, str, str], int] = {}
    for offset in sorted(found):
        va = base_va + offset
        # startswith avoids a per-hit bytes slice on the match filter path.
        if code_data.startswith(_ZERO_LEAD, offset):
            if zero_fill is not None:
                zero_fill.append(va)
            continue
        names = _names_at_start(found[offset])
        if not names or len(names) > max_ambiguous:
            continue  # ambiguous — never guess
        if va in seen_vas:
            continue  # overlapping stride windows can report the same VA
        seen_vas.add(va)
        if same_name_overlap(va, names, reported):
            if same_name is not None:
                same_name.append(va)
            continue
        reported.append((va, frozenset(names)))
        matches.append(
            {
                "va": va,
                "size": find_func_size(code_data, offset, arch, endian, _cache=size_cache),
                "name": names[0] if len(names) == 1 else "",
                **unstated_marks(source),
                **({"names": names} if len(names) > 1 else {}),
            }
        )
    return matches


app = typer.Typer(
    help="Find known library functions in the binary by FLIRT signature.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew library scan-signatures  # Scan with default .sig files\n\n"
        "  rebrew library scan-signatures sigs/  # Use custom signature directory\n\n"
        "  rebrew library scan-signatures --json\n\n"
        "  # Only report functions ≥32 bytes\n"
        "  rebrew library scan-signatures --min-size 32\n\n"
        "Signatures come from SIG_DIR, or from flirt_sigs/ in the project and the directory in REBREW_FLIRT_SIGS_DIR."
    ),
)


@app.callback(invoke_without_command=True)
def main(
    sig_dir: Path | None = typer.Argument(None, help="Directory containing .sig/.pat files"),
    binary: Path | None = typer.Option(
        None, "--binary", help="Target binary (default: from config)"
    ),
    min_size: int = typer.Option(
        16, "--min-size", help="Minimum function size in bytes to report", min=0
    ),
    va_filter: str | None = typer.Option(
        None, "--va", help="Check one function VA (hex) instead of scanning executable sections"
    ),
    show_ambiguous: bool = typer.Option(
        False,
        "--show-ambiguous",
        help=(f"Report ambiguous matches (offsets with >{_MAX_AMBIGUOUS} candidate names) as well"),
    ),
    include_unknown_architecture: bool = typer.Option(
        False,
        "--with-unknown-arch",
        help=(
            "Also load signature files whose architecture is not stated; on a test "
            "program they added 5,525 matches, 2 of them right"
        ),
        rich_help_panel="Signature files",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Find known library functions in the binary by FLIRT signature."""
    cfg = require_config(target=target, json_mode=json_output)

    final_exe = binary or cfg.target_binary

    if flirt is None:
        error_exit(FLIRT_MISSING_MSG, json_mode=json_output)

    console.print(f"Analyzing {final_exe}…")
    info = load_binary(final_exe)
    # Two arch strings, deliberately: the *family* ("mips") selects which
    # signatures to load, while capstone and the probe stride need the native
    # arch ("mips32") and the file's byte order.
    native_arch = getattr(info, "arch", "") or ""
    native_endian = getattr(info, "endian", "") or ""
    arch = ARCH_FAMILIES.get(native_arch, "")

    try:
        sig_roots = [Path(sig_dir)] if sig_dir is not None else signature_roots(cfg.root)
        unstated: list[tuple[Path, str]] = []
        sigs = load_signatures_for(sig_roots, arch, unstated=unstated)
    except ConfigError as exc:
        error_exit(str(exc), json_mode=json_output)
    sig_sources = [str(root) for root in sig_roots]
    skipped_unknown_architecture = 0 if include_unknown_architecture else len(unstated)
    if skipped_unknown_architecture:
        console.print(
            f"[dim]Left out {counted(skipped_unknown_architecture, 'signature file')} whose "
            "architecture the index does not state; --with-unknown-arch loads them[/dim]"
        )
    if not sigs and not (include_unknown_architecture and unstated):
        if not json_output and not select_signature_files(sig_roots, arch, quiet=True):
            searched = untrusted_ident(", ".join(sig_sources))
            error_exit(
                f"no signature file for {arch or 'this binary'} in {searched}",
                hint=f"{_no_library_hint()}.",
            )
        error_exit("No signatures loaded", json_mode=json_output)

    console.print("Compiling FLIRT matching engine…")
    # Each match names the matcher's source: "" for the stated set, else the file's key.
    matchers: list[tuple[Any, str]] = []
    try:
        if sigs:
            matchers.append((compile_signatures(sigs), ""))
        if include_unknown_architecture:
            matchers += unstated_matchers(unstated)
    except SignatureFileError as exc:
        error_exit(str(exc), json_mode=json_output)

    # Every code section, not only `.text`: linkers with -ffunction-sections
    # leave `.text` itself nearly empty (U-Boot's is 376 bytes of 489 KB).
    regions = code_regions(info)
    if not regions:
        error_exit("Could not find .text section", json_mode=json_output)

    total_code = sum(len(data) for _va, data, _name in regions)
    if getattr(info, "format", "") == "mz" and total_code < info.sections[".text"].raw_size:
        console.print(
            f"MZ image: scanning {total_code:,} of {byte_size(info.sections['.text'].raw_size)} of the "
            "load module; the rest is not proven code"
        )
    sig_count = len(sigs)
    if len(regions) == 1:
        console.print(
            f"Searching for signature matches in {byte_size(total_code)} "
            f"(min function size: {byte_size(min_size)})…"
        )
    else:
        console.print(
            f"Searching for signature matches in {byte_size(total_code)} of "
            f"{counted(len(regions), 'executable section')} (min function size: {byte_size(min_size)})…"
        )

    found = 0
    skipped = 0
    skipped_zero_fill = 0
    skipped_same_name = 0
    reported: list[tuple[int, frozenset[str]]] = []
    matches_list: list[dict[str, Any]] = []
    ambiguous_list: list[dict[str, Any]] = []
    stride = arch_stride(native_arch or arch)
    max_ambiguous = _MAX_AMBIGUOUS
    # One size memo per code buffer: sibling matchers probe the same offsets.
    size_caches: dict[int, dict[tuple[int, str, str], int]] = {}

    # Guard: FLIRT signatures need at least _MIN_MATCH_WINDOW bytes to match.
    # Warning only: the shared JSON block below still emits
    # the full schema (and the --va single-function check still runs).
    if total_code < _MIN_MATCH_WINDOW:
        console.print(
            f"[yellow]warning:[/yellow] code sections too small ({byte_size(total_code)}) "
            "for FLIRT matching"
        )

    def _check_offset(
        matcher: Any,
        source: str,
        base_va: int,
        code_data: bytes,
        offset: int,
        *,
        force: bool = False,
    ) -> None:
        """Match one code-section offset against one matcher of *source* (``""``: the stated set).

        *force* bypasses the size gate — the explicit ``--va`` probe is about
        one function the user named, so a short function must not silently
        report "no match" because the scan heuristic suppressed it.
        """
        nonlocal found, skipped, skipped_zero_fill, skipped_same_name
        size_cache = size_caches.setdefault(id(code_data), {})
        hits = matcher.match(code_data[offset : offset + 1024])
        if not hits:
            return
        if code_data.startswith(_ZERO_LEAD, offset):
            skipped_zero_fill += 1
            return
        names = _names_at_start(_hit_starts(hits))
        if not names:
            return
        va = base_va + offset
        if len(names) > max_ambiguous:
            # Broad signatures (e.g. crc_len=0 patterns) can match many
            # candidates at once.  Skipped by default; --show-ambiguous keeps
            # them so the identification candidates aren't lost entirely.
            # Ambiguity is a property of the signature, not the function
            # size, so the size gate below does not apply here.
            skipped += 1
            if show_ambiguous:
                func_size = find_func_size(
                    code_data, offset, native_arch, native_endian, _cache=size_cache
                )
                ambiguous_list.append(
                    {
                        "va": f"0x{va:08x}",
                        "size": func_size,
                        "names": names[:_MAX_AMBIGUOUS_REPORT],
                        "more": len(names) > _MAX_AMBIGUOUS_REPORT,
                    }
                )
                if not json_output:
                    shown = ", ".join(names[:_MAX_AMBIGUOUS_REPORT])
                    if len(names) > _MAX_AMBIGUOUS_REPORT:
                        shown += f" and {len(names) - _MAX_AMBIGUOUS_REPORT:,} more"
                    console.print(
                        f"  [dim]0x{va:08x} ({byte_size(func_size):>7}): ambiguous: {shown}[/dim]"
                    )
            return
        func_size = find_func_size(code_data, offset, native_arch, native_endian, _cache=size_cache)
        if not force and func_size < min_size:
            return
        if same_name_overlap(va, names, reported):
            skipped_same_name += 1
            return
        reported.append((va, frozenset(names)))
        if json_output:
            matches_list.append(
                {"va": f"0x{va:08x}", "size": func_size, "names": names, **unstated_marks(source)}
            )
        else:
            marked = f" (architecture not stated: {source})" if source else ""
            console.print(f"  0x{va:08x} ({byte_size(func_size):>7}): {', '.join(names)}{marked}")
        found += 1

    if va_filter:
        # Single-function mode: check just this VA (used by `rebrew todo`
        # identify-library items).
        va_int = parse_va(va_filter, json_mode=json_output)
        for base_va, code_data, _name in regions:
            offset = va_int - base_va
            if 0 <= offset < len(code_data):
                for matcher, source in matchers:
                    _check_offset(matcher, source, base_va, code_data, offset, force=True)
                break
        else:
            spans = ", ".join(
                f"0x{base_va:x}..0x{base_va + len(code_data):x}"
                for base_va, code_data, _name in regions
            )
            error_exit(f"VA 0x{va_int:08x} is in no code section ({spans})", json_mode=json_output)
    else:
        for base_va, code_data, _name in regions:
            for offset in iter_match_offsets(
                len(code_data), stride=stride, min_window=_MIN_MATCH_WINDOW
            ):
                for matcher, source in matchers:
                    _check_offset(matcher, source, base_va, code_data, offset)

    if json_output:
        output: dict[str, Any] = {
            "binary": str(final_exe),
            "sig_dirs": sig_sources,
            "signature_count": sig_count,
            "text_size": total_code,
            "min_size": min_size,
            "match_count": found,
            "skipped_ambiguous": skipped,
            "skipped_zero_fill": skipped_zero_fill,
            "skipped_same_name_overlap": skipped_same_name,
            "skipped_unknown_architecture": skipped_unknown_architecture,
            "matches": matches_list,
            "ambiguous_matches": ambiguous_list,
        }
        if total_code < _MIN_MATCH_WINDOW:
            output["warning"] = f"code sections too small ({byte_size(total_code)})"
        json_print(output)
    else:
        console.print(f"\n{counted(found, 'match')} found")
        if skipped:
            console.print(
                f"Skipped {counted(skipped, 'ambiguous match')} (more than {max_ambiguous} candidate names)"
            )
        if skipped_zero_fill:
            console.print(f"Skipped {counted(skipped_zero_fill, 'match')} on zero fill")
        if skipped_same_name:
            console.print(
                f"Skipped {counted(skipped_same_name, 'match')} of a name already matched "
                "within the 32 bytes before them"
            )


def init_signatures(
    matched_only: bool = typer.Option(
        False,
        "--matched-only",
        help="Copy only signatures for the detected CRT linkage plus WinAPI imports",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Copy shared signatures into flirt_sigs/ and replace withdrawn stock copies."""
    cfg = require_config(target=target, json_mode=json_output)
    _init_project_sigs(cfg, json_output, matched_only=matched_only)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()

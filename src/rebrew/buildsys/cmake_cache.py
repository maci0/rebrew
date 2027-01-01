"""Conservative content-guarded object cache for ordinary CMake CL commands.

This domain retains the driver's real cwd/argv and never shares staged test
objects. Unsupported flags, preprocessing and unresolved dependencies continue
through the original uncached runner; OCI backends never reach this cache.
"""

from __future__ import annotations

import logging
import re
import threading
lazy import base64
lazy import binascii
lazy import contextlib
lazy import hashlib
lazy import io
lazy import sys
lazy import tempfile
lazy from collections.abc import Callable
lazy from dataclasses import asdict
lazy from pathlib import Path

lazy import msgspec

lazy from rebrew.c_syntax.parser import mask_msvc_syntax, parse_c_source
lazy from rebrew.compiler import toolchain
lazy from rebrew.compiler.cache import (
    CacheBackend,
    compile_cache_key,
    get_project_cache,
    include_specs,
    scan_include_closure,
)
lazy from rebrew.compiler.compile import extract_include_dirs
lazy from rebrew.compiler.toolchain import ToolchainSpec
lazy from rebrew.compiler.unshare import backend_identity
lazy from rebrew.config import ConfigError, load_compile_cache_config, source_date_epoch
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.utils import atomic_write_bytes, replace_lone_surrogates, resolved_path

log = logging.getLogger(__name__)

#: Serializes the ``redirect_stdout``/``redirect_stderr`` capture in
#: :func:`run_cached_cl`. Those context managers swap process-global
#: ``sys.stdout``/``sys.stderr``, so two concurrent cached compiles in one
#: process (parallel driver threads) restore each other's streams: one
#: compile's diagnostics land in the other's buffer (and get cached under
#: the wrong key) or leak to the real console. Same hazard as
#: ``rebrew.utils.warnings_filters_locked``.
_STDIO_CAPTURE_LOCK = threading.RLock()


class _CachedObjectRecord(msgspec.Struct, forbid_unknown_fields=True):
    """Cached compiler object bytes and diagnostics for CMake CL cache replay."""

    object: str
    sha256: str
    stdout: str
    stderr: str


# Deliberately an eligibility whitelist, not another CL command-line parser.
# Other switches still work, through the original uncached driver.
_SAFE_FLAG = re.compile(
    r"(?:c|nologo|w|W[0-4X]|O[012adgistwxy]|Ob[012]|G[dfry]|G[F]|G[es]|Gs[0-9]+|"
    r"M[DLT]|J|Za|Ze|Zp[124816]+|TC|TP|X)\Z"
)
_DEFINE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:=(?:[A-Za-z_][A-Za-z0-9_]*|"
    r"[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*))?\Z"
)
_UNSAFE_TEXT = (
    b"__DATE__",
    b"__TIME__",
    b"__TIMESTAMP__",
    b"__has_include",
    b"__pragma",
    b"_Pragma",
    b"include_next",
    b"include_alias",
    b"_asm",  # Both MSVC spellings, before mask_msvc_syntax blanks them.
    b"##",
    b"??",
    b"%:",
    b"\\\n",
    b"\\\r\n",
)


def _object_command(root: Path, args: list[str]) -> tuple[Path, Path, list[str]] | None:
    source: list[Path] = []
    outputs: list[Path] = []
    flags = iter(args)
    for arg in flags:
        option = arg[1:] if arg.startswith(("/", "-")) else ""
        if option.startswith(("Fo", "Fd", "I", "D", "U")):
            prefix = option[:2] if option.startswith(("Fo", "Fd")) else option[:1]
            value = option[len(prefix) :] or next(flags, "")
            if not value:
                return None
            if prefix in {"D", "U"}:
                # Macro bodies can inject __pragma/include_alias or synthesize
                # time builtins before a literal include. Only simple defines
                # are admitted; complex payloads remain valid uncached commands.
                raw = value.encode("utf-8", errors="surrogateescape")
                if not _DEFINE.fullmatch(value) or any(token in raw for token in _UNSAFE_TEXT):
                    return None
                if prefix == "U" and "=" in value:
                    return None
            if prefix == "Fo":
                outputs.append(Path(value))
            continue
        if option and _SAFE_FLAG.fullmatch(option):
            continue
        if not is_folded_suffix(Path(arg), ".c", ".cpp", ".cc", ".cxx") or not Path(arg).is_file():
            return None
        source.append(Path(arg))
    if not any(arg in {"/c", "-c"} for arg in args) or len(source) != 1 or len(outputs) != 1:
        return None
    output = outputs[0]
    if not is_folded_suffix(output, ".obj") or not output.parent.is_dir() or output.is_symlink():
        return None
    if output.exists() and (not output.is_file() or output.stat().st_nlink != 1):
        return None
    resolved_root = root.resolve()
    if not all(p.resolve().is_relative_to(resolved_root) for p in (output, source[0])):
        return None
    includes = [str(Path(p).resolve()) for p in extract_include_dirs(args)]
    if any(not Path(p).is_dir() or not Path(p).is_relative_to(resolved_root) for p in includes):
        return None
    return source[0], output, includes


def _ordinary_text(raw: bytes) -> bool:
    """Reject syntax the shared literal include scanner cannot certify."""
    if any(token in raw for token in _UNSAFE_TEXT):
        return False
    decoded = raw.decode("utf-8", errors="surrogateescape")
    tree, _ = parse_c_source(mask_msvc_syntax(decoded))
    if tree.root_node.has_error:
        return False
    if b"#" not in raw:
        # Trigraphs (??) and digraphs (%:) were rejected above, so without '#'
        # the AST cannot contain preproc_call or preproc_include nodes.
        return not any(include_specs(decoded))
    specs = []
    nodes = [tree.root_node]
    while nodes:
        node = nodes.pop()
        ntype = node.type
        if ntype == "preproc_call":  # pragmas/imports and unknown directives
            return False
        if ntype == "preproc_include":
            path = node.child_by_field_name("path")
            if path is None or path.type not in {"string_literal", "system_lib_string"}:
                return False
            spelling = raw[path.start_byte : path.end_byte].decode(
                "utf-8", errors="surrogateescape"
            )
            name = spelling[1:-1]
            # Keep driver admission narrower than the shared include resolver;
            # directory spellings and nested include stacks stay uncached.
            if any(char in name for char in "/\\:") or name in {".", ".."}:
                return False
            specs.append(("quote" if path.type == "string_literal" else "angle", name))
        # Skip leaves and subtrees whose byte span contains no '#' (trigraphs
        # and digraphs were already rejected above).
        if node.named_child_count and raw.find(b"#", node.start_byte, node.end_byte) != -1:
            nodes.extend(reversed(node.named_children))
    # AST/scanner disagreement (e.g. a comment between # and include) bypasses.
    return specs == list(include_specs(decoded))


def _snapshot(
    root: Path, spec: ToolchainSpec, args: list[str], source: Path, includes: list[str], image: str
) -> str | None:
    raw = source.read_bytes()
    text = raw.decode("utf-8", errors="surrogateescape")
    # One resolve serves the scan root, the contents key, and the cache key;
    # root_resolved likewise serves the per-header containment check below.
    # resolved_path() serves repeats from its lstat memo (per-TU replay).
    source_resolved = resolved_path(source)
    root_resolved = resolved_path(root)
    contents: dict[str, bytes] = {}
    unresolved: list[tuple[str, tuple[str, ...]]] = []
    paths, fallback, _, consistent = scan_include_closure(
        text,
        str(source_resolved.parent),
        tuple(includes),
        unresolved=unresolved,
        contents=contents,
    )
    if fallback or unresolved or not consistent or set(paths) != set(contents):
        return None
    # MSVC also searches ancestors of nested quoted includes. The generic
    # resolver does not model that stack, so only leaf headers are admitted.
    if any(
        any(include_specs(value.decode("utf-8", errors="surrogateescape")))
        for value in contents.values()
    ):
        return None
    contents[str(source_resolved)] = raw
    if any(
        not Path(path).is_relative_to(root_resolved) or not _ordinary_text(value)
        for path, value in contents.items()
    ):
        return None
    base = compile_cache_key(
        text,
        str(source),
        args,
        includes,
        image + backend_identity(),
        source.suffix,
        str(source_resolved.parent),
        flags_style=spec.flags_style,
        arg_style=spec.effective_arg_style,
    )
    # ``replace_lone_surrogates`` on every path string: a non-UTF-8 component
    # arrives as surrogateescape code points that ``msgspec`` refuses, and
    # this key only needs a stable spelling, never a reopened path.
    payload = {
        "base": replace_lone_surrogates(base),
        "cwd": replace_lone_surrogates(str(Path.cwd())),
        "root": replace_lone_surrogates(str(root_resolved)),
        "argv": [replace_lone_surrogates(arg) for arg in args],
        "spec": asdict(spec),
        "contents": {
            replace_lone_surrogates(path): hashlib.sha256(value).hexdigest()
            for path, value in sorted(contents.items())
        },
    }
    return (
        "cmake-cl-v1:"
        + hashlib.sha256(msgspec.json.encode(payload, order="sorted", enc_hook=str)).hexdigest()
    )


def run_cached_cl(
    root: Path, spec: ToolchainSpec, args: list[str], run: Callable[[str | None], int]
) -> int:
    """Cache only admitted single-object unshare invocations; otherwise run(None)."""
    command = None
    key = None
    cache: CacheBackend | None = None
    record = None
    image = ""
    try:
        command = _object_command(root, args)
        if (
            command is not None
            and source_date_epoch() is not None
            and spec.image
            and spec.image.endswith("-win32")
            and spec.family == "msvc"
            and spec.runtime == "wine"
            and spec.bits in (None, 32)
        ):
            source, output, includes = command
            image = toolchain.image_content_id(toolchain.unshare_image_id(spec.image or ""))
            environment = toolchain.image_environment(image) if image else None
            if environment is not None and not any(
                value for name, value in environment.items() if name.upper() in {"CL", "_CL_"}
            ):
                key = _snapshot(root, spec, args, source, includes, image)
                if key is not None:
                    cache = get_project_cache(load_compile_cache_config(root))
                    record = cache.get(key)
    except OSError, ValueError, ConfigError:
        key = None
    if key is None or cache is None or command is None:
        return run(None)
    source, output, includes = command
    replay: tuple[str, str] | None = None
    if record is not None:
        try:
            saved = msgspec.json.decode(record, type=_CachedObjectRecord)
            data = base64.b64decode(saved.object, validate=True)
            if not data or hashlib.sha256(data).hexdigest() != saved.sha256:
                raise ValueError("invalid cached object")
            # One re-snapshot after staging (not also before): the publish-time
            # check still refuses a stale restore, and the include-closure walk
            # is not paid twice on the common cache-hit path.
            with tempfile.TemporaryDirectory(prefix=".rebrew-cl-", dir=output.parent) as directory:
                candidate = Path(directory) / output.name
                atomic_write_bytes(candidate, data)
                if _snapshot(root, spec, args, source, includes, image) == key:
                    candidate.replace(output)
                    replay = (saved.stdout, saved.stderr)
        except (OSError, ValueError, KeyError, TypeError, binascii.Error) as exc:
            # Corrupt cache record: fall through to a live compile, but say
            # so: a silent pass makes "cache hit, wrong object" and "cache
            # corrupt, recompiled" indistinguishable in the build log.
            log.warning(
                "cmake object cache record for %s ignored (%s); compiling live",
                output,
                exc,
            )
    if replay is not None:
        sys.stdout.write(replay[0])
        sys.stderr.write(replay[1])
        return 0
    stdout, stderr = io.StringIO(), io.StringIO()
    try:
        before = output.stat() if output.exists() else None
        before_data = output.read_bytes() if before is not None else None
    except OSError:
        return run(image)
    # The lock covers the flush writes too: releasing it at redirect exit
    # would let a peer's capture install itself as ``sys.stdout`` before
    # this thread's ``finally`` writes, landing this compile's output in
    # the peer's buffer.
    with _STDIO_CAPTURE_LOCK:
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                rc = run(image)
        finally:
            sys.stdout.write(stdout.getvalue())
            sys.stderr.write(stderr.getvalue())
    if rc == 0:
        try:
            after = output.stat()
            data = output.read_bytes()
            if (
                data
                and (
                    before is None
                    # A stat identity tie does not prove the compiler left
                    # the output alone: a same-size rewrite inside one
                    # coarse tick shares (mtime, ctime, ino, size).  The
                    # pre-compile bytes decide in that case.
                    or (after.st_mtime_ns, after.st_ctime_ns, after.st_ino, after.st_size)
                    != (before.st_mtime_ns, before.st_ctime_ns, before.st_ino, before.st_size)
                    or data != before_data
                )
                and _snapshot(root, spec, args, source, includes, image) == key
            ):
                saved_record = _CachedObjectRecord(
                    object=base64.b64encode(data).decode("ascii"),
                    sha256=hashlib.sha256(data).hexdigest(),
                    stdout=stdout.getvalue(),
                    stderr=stderr.getvalue(),
                )
                cache.put(key, msgspec.json.encode(saved_record))
        except (OSError, ValueError) as exc:
            # Cache write is best-effort (run succeeded), but a persistent
            # failure (read-only cache dir) silently disables caching for
            # every later compile; log it so the operator can tell
            # "no cache hits" from "cache unwritable".
            log.warning("cmake object cache write skipped for %s: %s", output, exc)
    return rc

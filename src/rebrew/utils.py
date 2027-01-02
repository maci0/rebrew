"""utils.py — the leaf helpers every other rebrew module can depend on.

This module depends only on ``rebrew.errors`` and ``rebrew.theme`` within Rebrew. The map below
groups its commonly used helpers by purpose.

- **Text and identifiers**: ``strip_bidi_format``, ``html_safe_text``, ``escape_log_text``, ``csv_safe_cell``, ``strip_body``,
  ``strip_comment_blocks``, ``strip_generated_timestamp``, ``filename_component``,
  ``is_safe_c_ident``, ``within_char_limit``, ``c_comment_safe``, ``pe_name_token``, ``fold_ident``,
  ``ascii_slug``, ``preset_module_key``, ``library_module_keys``, ``names_library``, ``toml_safe``,
  ``parse_int_literal``, ``parse_c_integer_literal``, ``clamped_nonneg_int``,
  ``source_newline``,
  ``safe_shlex_split``, ``shell_quote``, ``untrusted_literal`` / ``untrusted_text`` /
  ``untrusted_ident``
- **Source and config reading**: ``read_source_text`` / ``read_compile_source``
  (with the LRU memo and its ``clear_source_text_memo`` reset),
  ``resolved_path`` (a stat-keyed ``Path.resolve`` memo),
  ``last_change_ns`` (the later of a file's mtime and ctime),
  ``split_source_lines`` / ``join_source_lines``,
  ``detect_source_encoding``, ``read_toml_text``, ``load_tomllib``,
  ``load_toml_for_write`` / ``load_toml_for_write_strict``, ``read_json_text``
- **Atomic and locked writes**: ``atomic_write_text`` / ``atomic_write_bytes``,
  ``publish_new_file``, ``atomic_write_locked``, ``unlink_readonly``, ``remove_tree``,
  ``file_lock`` / ``file_handle_lock`` / ``try_file_handle_lock``,
  ``preserve_corrupt``, ``source_backup`` / ``SOURCE_BACKUP_DIRNAME`` (the
  pre-run copy of a source a sweep rewrites in place)
- **Subprocesses**: ``run_process_group`` (process-tree teardown, timeout,
  captured pipes), ``argv_operand`` (a path operand that a tool's option
  parser cannot read as a flag), ``git_text`` (checked ``git -C`` stdout, the one
  ``_git`` the source-check commands share), ``interruptible_pool``
  (leaving the pool does not wait on the queue), ``watch_files``,
  ``exit_for_signal`` / ``holding_signal_exit`` (a signal exit waits until a
  starting child's ``Popen`` is held)
- **Host environment**: ``available_cpus``, ``xdg_cache_home``, ``container_runtime`` / ``DEFAULT_CONTAINER_RUNTIME`` /
  ``CONTAINER_RUNTIMES``, ``find_install_tool``, ``sha256_file`` / ``md5_file`` / ``files_equal``,
  ``SOURCE_CHECKOUT`` (the contributor checkout, ``None`` in an install),
  ``posix_child`` / ``posix_rel_nfc`` / ``posix_dir_prefix``,
  ``rel_display_path``
- **Presentation helpers**: ``TerminalTable`` (width-aware reports), ``console`` (the stderr sink every module imports,
  so target strings are scrubbed once and for all), ``BYTES_PER_MIB``,
  ``clip_span`` / ``clip_spans_batch``,
  ``merged_span_bytes``, ``same_byte_count``, ``numpy_module`` / ``set_numpy_module`` / ``numpy_module_state`` / ``restore_numpy_module_state``, ``floor_pct``, ``close_response``, ``decode_http_body``,
  ``retry_backoff_delay``, ``retry_log_detail``
  (plus ``RETRYABLE_HTTP_STATUS``, ``RETRY_LOG_MESSAGE_CHARS``)

Keep domain rules with their owners. Metadata documents and locking live in
``rebrew.metadata.document`` and ``rebrew.metadata.locking``. Compiler scratch
placement lives in ``rebrew.compiler.temp_dirs``. Identifier normalization
is shared here.
"""

import contextlib
import functools
lazy import bisect
lazy import codecs
lazy import copy
lazy import datetime as dt
lazy import errno
lazy import hashlib
lazy import ipaddress
lazy import logging
lazy import math
lazy import os

try:
    import fcntl
except ImportError:
    fcntl = None
import re
import threading
from collections import OrderedDict
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, Self, override
lazy import shlex
lazy import signal
lazy import stat
lazy import subprocess
lazy import sys
lazy import time
lazy import tomllib
lazy import unicodedata
lazy import weakref
lazy from collections.abc import Callable, Collection, Generator, Iterable, Sequence
lazy from string import Formatter as _StringFormatter

lazy import httpx
lazy import tomlkit
lazy from cachetools import LRUCache
lazy from rich.console import Console
lazy from rich.errors import MarkupError
lazy from rich.markup import escape as rich_escape
lazy from rich.theme import Theme
lazy from tomlkit import TOMLDocument
lazy from tomlkit.exceptions import InternalParserError, ParseError

lazy from rebrew.errors import ConfigError
lazy from rebrew.theme import RICH_STYLES
lazy from rebrew.utils_runtime import (
    ContextThreadPoolExecutor,
    hanging_text,
)
lazy from rebrew.utils_runtime import (
    TerminalTable as TerminalTable,
)


class _LazyLogger:
    """Defer ``logging`` import (and ``traceback``) until a log record is actually emitted."""

    __slots__ = ("_inner", "_lock", "_name")

    def __init__(self, name: str) -> None:
        self._name = name
        self._inner: Any = None
        self._lock = threading.Lock()

    def _get(self) -> Any:
        with self._lock:
            if self._inner is None:
                self._inner = logging.getLogger(self._name)
            return self._inner

    def __getattr__(self, attr: str) -> Any:
        return getattr(self._get(), attr)


logger: Any = _LazyLogger(__name__)

_NUMPY_CHECKED = False
_NUMPY_MOD: Any = None
#: Serializes reads and writes of ``os.environ`` made by rebrew itself.
#: ``dict(os.environ)`` and ``os.environ.items()`` iterate the live mapping:
#: a peer thread publishing a new key between items raises ``KeyError`` /
#: ``RuntimeError: dictionary changed size during iteration`` in CPython and
#: can tear a paired publish (``XAUTHORITY`` + display) read across two keys.
#: Writers that mutate the process environment (the Xvfb display/cookie pair,
#: the ops child's scrub) publish under this lock and readers that copy the
#: whole mapping snapshot under it, so a copy is one generation. Single-key
#: ``os.environ.get`` reads stay unlocked: they cannot tear or raise.
_PROCESS_ENV_LOCK = threading.RLock()


def process_env_snapshot() -> dict[str, str]:
    """One-generation copy of ``os.environ`` for a child process.

    Copying the live mapping unlocked raises when a peer publishes between
    items and can tear a paired publish; snapshot under
    :data:`_PROCESS_ENV_LOCK` instead. Writers in this process publish
    through :func:`publish_process_env` (or hold the same lock), so the copy
    cannot straddle a rebrew publish.
    """
    with _PROCESS_ENV_LOCK:
        return dict(os.environ)


def publish_process_env(updates: dict[str, str]) -> None:
    """Publish *updates* into ``os.environ`` as one locked section.

    Every write lands before the lock releases, so a concurrent
    :func:`process_env_snapshot` sees either all of them or none — the
    paired ``XAUTHORITY``/display publish cannot tear.
    """
    with _PROCESS_ENV_LOCK:
        os.environ.update(updates)


@contextlib.contextmanager
def process_env_locked() -> Generator[None]:
    """Hold :data:`_PROCESS_ENV_LOCK` across a multi-step ``os.environ`` rewrite.

    For rewrites :func:`publish_process_env` cannot express (clear +
    repopulate, single-key deletes): an unlocked intermediate state races a
    peer's :func:`process_env_snapshot` into a ``KeyError``/torn copy.
    """
    with _PROCESS_ENV_LOCK:
        yield


#: Guards the (_NUMPY_CHECKED, _NUMPY_MOD) pair on every read and write:
#: publishing the flag before the module (or racing two probes) would leave
#: a peer on the pure-Python lane for the process life, and an unlocked
#: check-then-read of the pair has the same failure under free-threading.
#: Tests preset the pair through :func:`set_numpy_module` to force a lane.
_NUMPY_PROBE_LOCK = threading.Lock()


def set_numpy_module(mod: Any) -> None:
    """Preset the cached numpy probe result (``None`` forces the pure-Python lane).

    Tests use this to pin a lane without importing numpy; production code
    reads through :func:`numpy_module`.
    """
    global _NUMPY_CHECKED, _NUMPY_MOD
    with _NUMPY_PROBE_LOCK:
        _NUMPY_CHECKED = True
        _NUMPY_MOD = mod


def numpy_module_state() -> tuple[bool, Any]:
    """Return ``(checked, module)`` for the cached probe, read under the probe lock.

    Callers that preset the probe for a lane-pinned run save this pair and
    restore it with :func:`restore_numpy_module_state`.
    """
    with _NUMPY_PROBE_LOCK:
        return (_NUMPY_CHECKED, _NUMPY_MOD)


def restore_numpy_module_state(state: tuple[bool, Any]) -> None:
    """Restore a pair saved by :func:`numpy_module_state`, unchecked included."""
    global _NUMPY_CHECKED, _NUMPY_MOD
    checked, mod = state
    with _NUMPY_PROBE_LOCK:
        _NUMPY_CHECKED = checked
        _NUMPY_MOD = mod


def numpy_module() -> Any:
    """Return the numpy module, or ``None`` when it does not import.

    Imported lazily on first call (numpy costs ~70ms) and probed once;
    a non-``ImportError`` failure propagates without caching, so a later
    call retries instead of freezing the failure for the process life.

    The unlocked ``if _NUMPY_CHECKED: return _NUMPY_MOD`` fast path is
    intentionally absent: under free-threading that check-then-read can
    observe ``CHECKED=True`` before ``_NUMPY_MOD`` is visible and pin the
    pure-Python lane for the process life. Reading both under the probe
    lock is the barrier; after the first probe the critical section is
    two loads.
    """
    global _NUMPY_CHECKED, _NUMPY_MOD
    with _NUMPY_PROBE_LOCK:
        if not _NUMPY_CHECKED:
            try:
                import numpy as np
            except ImportError:
                _NUMPY_MOD = None
            else:
                _NUMPY_MOD = np
            _NUMPY_CHECKED = True
        return _NUMPY_MOD


#: Connect-stage ``httpx`` failures, built on first use: resolving the
#: exception tuple at import dragged httpx (~70ms) into every ``rebrew``
#: startup, including commands that never touch the network.
_NEVER_SENT_HTTP_CACHE: tuple[type[BaseException], ...] | None = None
#: Guards every read and the lazy build in :func:`_never_sent_http`: parallel
#: workers (LLM seeding, decomp.me retries) all reach it before any of them
#: caches, and an unlocked check-then-set publishes racing tuples. The lock
#: is also the free-threading acquire barrier after the first publish: an
#: unlocked warm-path load can observe the reference before the tuple body
#: is visible.
_NEVER_SENT_HTTP_LOCK = threading.Lock()


def _never_sent_http() -> tuple[type[BaseException], ...]:
    global _NEVER_SENT_HTTP_CACHE
    # No unlocked warm path (same shape as :func:`numpy_module`): the lock
    # release that publishes the tuple is the barrier every reader needs.
    with _NEVER_SENT_HTTP_LOCK:
        if _NEVER_SENT_HTTP_CACHE is None:
            _NEVER_SENT_HTTP_CACHE = (
                httpx.ConnectError,
                httpx.ConnectTimeout,
                httpx.PoolTimeout,
                httpx.ProxyError,
            )
        return _NEVER_SENT_HTTP_CACHE


#: A C89 identifier: ASCII only.  ``str.isidentifier()`` follows Python's
#: Unicode rules and accepts ``café`` or ``名前``, which MSVC6-era compilers
#: reject.  Names from linker output, BinSync, or the CLI are external text.
_C_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_RUNTIME_NAME_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")

#: A PE import/export name as a single linker token.  Import-descriptor and
#: name-table strings are raw bytes from the target binary, decoded latin-1 and
#: cut only at a NUL, so a newline or quote in a crafted import survives into
#: the generated scaffolding.  Generated C reaches a compiler, so anything
#: outside the token set becomes ``_`` rather than being emitted verbatim.
#: Space is inside the set: a C++ import name may carry one, and a space
#: cannot end a line or leave a quoted directive.
_PE_NAME_RE = re.compile(r"[^A-Za-z0-9_.@?$ ]+")
_PE_NAME_MAX_CHARS = 255

#: Path components are one filesystem entry: no separators, no drive letters,
#: no leading dot or dash.  200 chars leaves room under the usual 255-byte
#: NAME_MAX once a suffix such as ``.best.c`` is appended.
_FILENAME_COMPONENT_RE = re.compile(r"[^A-Za-z0-9._@-]+")
_FILENAME_COMPONENT_MAX_CHARS = 200
#: DOS device names Windows reserves in *every* case and with *any* suffix:
#: ``NUL``, ``NUL.json`` and ``nul.best.c`` all address the null device, so a
#: write silently succeeds and the bytes are discarded.  Matched against the
#: part before the first dot, which is what Win32's name parser reads.
RESERVED_WINDOWS_STEMS = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"{prefix}{n}" for prefix in ("COM", "LPT") for n in range(1, 10)}
)
#: Characters Win32 forbids in a file name part (``:`` opens an NTFS ADS or a
#: drive spec; ``< > " | ? *`` are rejected outright).  A retained-snapshot
#: path is written to disk verbatim, so a part carrying one cannot round-trip
#: on a Windows checkout and is refused at validation instead.
_WINDOWS_FORBIDDEN_NAME_CHARS = frozenset('<>:"|?*')


def portable_path_parts(path: str) -> tuple[str, ...]:
    """Split a ``/``-joined retained path into parts, rejecting unportable names.

    Returns the parts when *path* is a relative ``/``-joined path whose every
    part is portable, else an empty tuple.  A part is portable when it is not
    ``""``/``"."``/``".."``, carries no control character or backslash, does
    not end in a space or dot (Win32 strips both, so ``"foo "`` and ``"foo."``
    address ``"foo"``), carries no ``< > : " | ? *`` character, and its stem
    before the first dot is not a DOS device name (:data:`RESERVED_WINDOWS_STEMS`).
    Invisible format characters (:data:`_BIDI_FORMAT_CHARS`: zero-width
    space/joiners, bidi overrides and isolates, word joiner, BOM, soft
    hyphen, tag characters) and lone surrogates are not portable either: a
    retained path is an identity written to disk and compared bytewise, so
    ``a\\u200bb.c`` and ``ab.c`` would be two names that render as one, and a
    surrogateescape byte name cannot encode as UTF-8 at the next boundary.
    Callers that also bound depth/length/NFC check those separately.
    """
    if not path or "\\" in path:
        return ()
    parts = path.split("/")
    for part in parts:
        if (
            part in ("", ".", "..")
            or part.endswith((" ", "."))
            # No control, format or surrogate character is printable, so only a part
            # with some other unprintable character needs the walk.
            or (
                not part.isprintable()
                and (
                    any(
                        ord(c) < 32 or 127 <= ord(c) <= 159 or 0xD800 <= ord(c) <= 0xDFFF
                        for c in part
                    )
                    or not _BIDI_FORMAT_CHARS.isdisjoint(part)
                )
            )
            or not _WINDOWS_FORBIDDEN_NAME_CHARS.isdisjoint(part)
            or part.partition(".")[0].upper() in RESERVED_WINDOWS_STEMS
        ):
            return ()
    return tuple(parts)


#: Mode :func:`atomic_write_text` creates its temp file with, and thus
#: installs at the target path.  Owner read/write only for a non-secret file
#: rebrew owns; a writer holding a credential passes something tighter.
_DEFAULT_FILE_MODE = 0o644

#: Invisible reordering / hiding characters: the bidi embeddings, overrides and
#: isolates, the left-to-right and right-to-left marks, the zero-width
#: space/joiners, the word joiner, the soft hyphen, the BOM, the Arabic
#: letter mark, and the tag characters.  They occupy no glyph, so
#: ``sub_A\u202etxt`` renders as ``sub_txt_A`` and a status column beside a
#: hostile symbol name can be made to read as something else.  Symbol names
#: reach a display surface from a target binary, BinSync state, or an import
#: table, so every surface that prints one drops them.  U+061C is a bidi
#: mark like U+200E/U+200F; the tag characters (U+E0001, U+E0020-U+E007F)
#: are invisible like the zero-width set.
_BIDI_FORMAT_CHARS = frozenset(
    "\u00ad"  # soft hyphen
    "\u061c"  # Arabic letter mark (bidi)
    "\u180e"  # mongolian vowel separator
    "\u200b\u200c\u200d"  # zero-width space / non-joiner / joiner
    "\u200e\u200f"  # left-to-right / right-to-left mark
    "\u202a\u202b\u202c\u202d\u202e"  # embeddings, overrides, pop
    "\u2060\u2061\u2062\u2063\u2064"  # word joiner, invisible operators
    "\u2066\u2067\u2068\u2069"  # isolates
    "\ufeff"  # zero-width no-break space (BOM)
    "\U000e0001"  # language tag (invisible, Cf)
    # Tag characters U+E0020-U+E007F: invisible, category Cf.
    + "".join(chr(code) for code in range(0xE0020, 0xE0080))
)
_BIDI_FORMAT_TABLE = {ord(char): None for char in _BIDI_FORMAT_CHARS}


def _compact_char_class(chars: str | frozenset[str]) -> str:
    """Compress sorted codepoints into regex character ranges (e.g. U+E0020-U+E007F)."""
    codes = sorted({ord(ch) for ch in chars})
    parts: list[str] = []
    i = 0
    while i < len(codes):
        start = end = codes[i]
        while i + 1 < len(codes) and codes[i + 1] == end + 1:
            i += 1
            end = codes[i]
        if end - start >= 2:
            parts.append(f"{re.escape(chr(start))}-{re.escape(chr(end))}")
        else:
            for code in range(start, end + 1):
                parts.append(re.escape(chr(code)))
        i += 1
    return "[" + "".join(parts) + "]"


#: On non-ASCII text, find a formatting character before paying for translation.
#: Ranges keep the compiled regex compact (17.6x faster than expanding the 96
#: U+E0020..U+E007F tag codepoints into individual literal opcodes).
_BIDI_FORMAT_SEARCH = re.compile(_compact_char_class(_BIDI_FORMAT_CHARS))


def strip_bidi_format(value: str) -> str:
    """*value* with the invisible reordering and hiding characters removed."""
    # Every stripped character is non-ASCII.
    if str.isascii(value) or _BIDI_FORMAT_SEARCH.search(value) is None:
        return value
    return value.translate(_BIDI_FORMAT_TABLE)


#: C0/C1 controls except tab/newline/CR, as escapes for HTML text: a
#: symbol carrying BEL or a bidi override renders as something else and
#: is misread aloud (WCAG 1.3.1, 4.1.2). Tab/newline are collapsible
#: whitespace in HTML, unlike every other control.
_HTML_CONTROL_CHARS = {
    code: f"\\x{code:02x}"
    for code in (*range(0x20), *range(0x7F, 0xA0))
    if code not in (ord("\t"), ord("\n"), ord("\r"))
}


#: Bidi drops and control escapes in one ``translate`` pass for
#: :func:`html_safe_text` (one C scan instead of strip-then-translate).
_HTML_SAFE_TABLE = {**_BIDI_FORMAT_TABLE, **_HTML_CONTROL_CHARS}


def html_safe_text(value: str) -> str:
    """*value* safe to embed as HTML text or attribute value.

    Bidi-format and zero-width characters are dropped; C0/C1 controls
    other than tab/newline render as ``\\xNN``. Markup escaping stays
    with the template engine / ``html.escape`` caller.
    """
    return value.translate(_HTML_SAFE_TABLE)


#: Control characters escaped in log text, plus backslash.
_LOG_CONTROL_CHARS = {code: f"\\x{code:02x}" for code in (*range(0x20), *range(0x7F, 0xA0))}
_LOG_CONTROL_CHARS[ord("\\")] = "\\\\"


#: Personal data in retained log/error text: an email address, a URL query or
#: fragment (search terms, tokens), or a home-directory path naming the user.
#: A bare ``user@host`` (no dotted TLD) is an address too: ``alice@localhost``
#: and ``bob@127.0.0.1`` name a person/host pair a retained log must not keep.
#: A decorated x86 symbol is not: an all-digit "host" (stdcall ``_WndProc@16``,
#: fastcall ``@f@8``, also before a ``.`` or ``-`` ending the token) or a name
#: after ``?`` or ``@`` (MSVC C++ ``?f@@YAHH@Z``). Neither is a name at an address
#: (``g_x@0x404040``), an ELF import (``f@plt``, ``memcpy@@GLIBC_2.14``) or an
#: image digest (``rebrew/x@sha256:…``). A chained ``a@b@evil`` tail
#: (folded into the pattern below) and a ``user@[ipv6]`` literal stay personal too.
@functools.lru_cache(maxsize=1)
def _log_personal_regexes() -> tuple[
    re.Pattern[str],
    re.Pattern[str],
    re.Pattern[str],
    re.Pattern[str],
    re.Pattern[str],
]:
    """Compile URL/email log-redaction patterns lazily on first use."""
    email_re = re.compile(
        r"(?<![A-Za-z0-9._%+\-?@])@?[A-Za-z0-9._%+\-]+@+"
        r"(?!(?:[0-9]+|0x[0-9A-Fa-f]+|plt)[.\-]*(?![A-Za-z0-9.\-]))"
        r"(?!sha(?:256|512):|[A-Z][A-Z0-9]*_[0-9])"
        r"[A-Za-z0-9.\-]+(?:\.[A-Za-z0-9\-]+)?"
        r"(?:@+[A-Za-z0-9.\-]+(?:\.[A-Za-z0-9\-]+)?)*"
    )
    url_re = re.compile(r"https?://[^\s'\"<>\\]+", re.IGNORECASE)
    mailto_re = re.compile(r"mailto:[^\s'\"<>\\]+", re.IGNORECASE)
    any_url_re = re.compile(r"(?<=://)[^\s'\"<>]*")
    email_bracket_re = re.compile(r"[A-Za-z0-9._%+\-]+@\[[^\]\s'\"]+\]")
    return (url_re, any_url_re, mailto_re, email_bracket_re, email_re)


@functools.lru_cache(maxsize=1)
def _log_home_path_re() -> re.Pattern[str]:
    """Compile the home-path log-redaction regex lazily on first use."""
    return re.compile(
        r"(?<![\w.~/-])(?:[A-Za-z]:)?/+(?:home|Users|users)(?:/\.?)+[^/\s'\"\\]+((?:/[^\s'\"]*)?)"
        r"|(?<![\w.~/-])(?:[A-Za-z]:)?\\+(?:home|Users|users)(?:\\\.?)+[^\\\s'\"]+((?:\\[^\s'\"]*)?)"
        r"|(?<![\w.~/-])~/home(?:/\.?)+[^/\s'\"\\]+((?:/[^\s'\"]*)?)"
        r"|(?<![\w.~/^-])(?<!::)~(?!~)[^/\s'\"\\]+((?:[\\/][^\s'\"]*)?)"
        r"|(?<![\w.~/^-])(?<!::)~(?!~)((?:[\\/][^\s'\"]*)?)"
        r"|(?<![\w.~/-])/[^/\s'\"]+/+(?:home|Users)(?:/\.?)+[^/\s'\"\\]+((?:/[^\s'\"]*)?)"
        r"|\\+(?:home|Users|users)(?:\\\.?)+[^\\\s'\"]+((?:\\[^\s'\"]*)?)",
        re.IGNORECASE,
    )


def _bare_url(match: re.Match[str]) -> str:
    url = match.group(0)
    end = min(
        (pos for pos in (url.find("?"), url.find("#")) if pos != -1),
        default=len(url),
    )
    url = url[:end]
    # Drop URL userinfo (``user:pass@``): it names the caller and carries a
    # credential; scheme, host, and path stay for diagnosis.
    authority_end = url.find("/", url.find("://") + 3)
    authority = url if authority_end == -1 else url[:authority_end]
    if "@" in authority:
        scheme, _, host = authority.partition("://")
        authority = f"{scheme}://{host.rsplit('@', 1)[-1]}"
        url = authority + ("" if authority_end == -1 else url[authority_end:])
    return url.rstrip("/")


def _home_repl(match: re.Match[str]) -> str:
    # ``or`` chain, not ``match.lastgroup``: a prefixed/home-tail alternative
    # whose tail group did not participate (bare ``/home/<user>``) must fall
    # through to the placeholder, never to a participating empty string.
    return (
        match.group(1)
        or match.group(2)
        or match.group(3)
        or match.group(4)
        or match.group(5)
        or match.group(6)
        or match.group(7)
        or "[redacted-home]"
    )


_URL_SEP_PCT = r"(?:/|%2[fF]|%5[cC]|\\\\)"
_PCT_HOME_WORD = (
    r"(?:h|%48|%68)(?:o|%4[fF]|%6[fF])(?:m|%4[dD]|%6[dD])(?:e|%45|%65)"
    r"|(?:u|%55|%75)(?:s|%53|%73)(?:e|%45|%65)(?:r|%52|%72)(?:s|%53|%73)"
)


@functools.lru_cache(maxsize=1)
def _log_url_home_regexes() -> tuple[
    re.Pattern[str], re.Pattern[str], re.Pattern[str], re.Pattern[str]
]:
    """Compile URL home-segment redaction patterns lazily on first use."""
    return (
        re.compile(r"/+(?:home|Users|users)(?:/\.?)+[^/\s'\"\\?#]+", re.IGNORECASE),
        re.compile(
            _URL_SEP_PCT
            + r"+(?:"
            + _PCT_HOME_WORD
            + r")(?:"
            + _URL_SEP_PCT
            + r"+\.?)+[^/\s'\"\\?#]+",
            re.IGNORECASE,
        ),
        re.compile(r"/(?:~|%7[eE])[^/\s'\"\\?#]+"),
        re.compile(r"\\+(?:home|Users|users)(?:\\\.?)+[^\\\s'\"]+", re.IGNORECASE),
    )


def _redact_home_in_url(match: re.Match[str] | str) -> str:
    url = match if isinstance(match, str) else match.group(0)
    url = url.split("?", 1)[0].split("#", 1)[0]
    scheme_end = url.find("://")
    authority_at = scheme_end + 3 if scheme_end != -1 else 0
    authority_end = url.find("/", authority_at)
    authority = url[authority_at:] if authority_end == -1 else url[authority_at:authority_end]
    if "@" in authority:
        host = authority.rsplit("@", 1)[-1]
        url = url[:authority_at] + host + ("" if authority_end == -1 else url[authority_end:])
    home_re, home_pct_re, tilde_re, home_win_re = _log_url_home_regexes()
    url = home_re.sub("", url)
    url = home_pct_re.sub("", url)
    url = tilde_re.sub("", url)
    return home_win_re.sub("", url)


def redact_log_personal_data(text: str) -> str:
    """*text* with email addresses, URL queries, and home paths removed.

    Retained logs and remote-error messages quote request-derived and
    response-derived text; an email, a ``?q=search`` query, or
    ``/home/<user>/...`` identifies or relates to a person and must not
    survive verbatim. URLs keep scheme, host, and path; home paths keep the
    tail after the user-name component, or ``[redacted-home]`` alone.
    """
    # Cheap guards: most log lines carry none of the markers, and the five
    # regex scans below cost more than the rest of the formatting combined.
    # Each guard names a literal every pattern it skips requires.
    if "://" in text or "@" in text:
        url_re, any_url_re, mailto_re, email_bracket_re, email_re = _log_personal_regexes()
        # URLs first: a non-http(s) URL's userinfo (``ssh://alice@host``)
        # contains ``@``, so the email pass running first split it into
        # halves and left the user name verbatim (``ssh://alice:``).
        text = url_re.sub(_bare_url, text)
        text = url_re.sub(lambda m: _redact_home_in_url(m.group(0)), text)
        # Any non-http(s) URL-ish token (``file:///...``) keeps its home segment
        # only through the same substitution.
        text = any_url_re.sub(lambda m: _redact_home_in_url(m.group(0)), text)
        text = mailto_re.sub(lambda m: m.group(0).split("?", 1)[0].split("#", 1)[0], text)
        text = email_bracket_re.sub("[redacted-email]", text)
        text = email_re.sub("[redacted-email]", text)
    if "/" in text or "\\" in text or "~" in text:
        text = _log_home_path_re().sub(_home_repl, text)
    return text


def escape_log_text(text: str) -> str:
    """One-line, terminal-safe form of request-derived text for a log stream.

    Strips bidi-format characters and escapes control characters: a path or
    Host carrying a newline or bidi override must not forge a second log
    line or reorder the first. Personal data (emails, URL queries, home
    paths) is redacted first so it never reaches the retained log.
    """
    return strip_bidi_format(redact_log_personal_data(text)).translate(_LOG_CONTROL_CHARS)


#: Leading characters spreadsheets also skip before a formula trigger:
#: every Unicode ``Zs`` space (NBSP, em/en, ideographic, ...), the BOM, and
#: the zero-width format characters a binary-derived name can carry. Excel
#: trims NBSP/em-space before ``=`` and most parsers drop a leading BOM, so
#: ``"\u00a0=1+1"`` evaluated where ``" =1+1"`` is quoted inert. Any other
#: ``str.isspace()`` character (NEL, line/paragraph separators, file/range
#: separators) or ``Cf`` format character a binary-derived name can carry
#: is skipped the same way by :func:`csv_safe_cell` at runtime, matching
#: the documented rule over every Unicode whitespace/format character.
_CSV_LEADING_SKIP = " \t\r\n\v\f\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u202f\u205f\u3000\ufeff\u200b\u200c\u200d\u2060"


def _csv_skips(ch: str) -> bool:
    return (
        ch in _CSV_LEADING_SKIP
        or ch.isspace()
        or unicodedata.category(ch) == "Cf"
        or (ord(ch) < 0x20 and ch not in "\t\n")
        or ord(ch) == 0x7F
    )


def csv_safe_cell(value: str) -> str:
    """*value* neutralized against spreadsheet formula execution.

    A leading formula trigger (after any leading spaces, which spreadsheets
    strip) gets a single-quote prefix -- the conventional CSV-injection
    defense: the cell displays the quote plus the original text and never
    evaluates. Applied to every cell, not just names, so a caller list or a
    kind token cannot smuggle the trigger in either. Non-string input (a
    numeric index) passes through unchanged.
    """
    if isinstance(value, str) and value:
        if value[0] in "\t\r":
            return "'" + value
        index = 0
        while index < len(value) and _csv_skips(value[index]):
            index += 1
        if index < len(value) and value[index] in "=+-@":
            return "'" + value
    return value


#: C0/C1 controls except tab and newline, rendered as ``\xNN``.  Error text
#: carries remote response bodies and binary-derived names; a raw ESC would
#: let them drive the terminal (OSC title/clipboard writes, screen clears).
_TERMINAL_CONTROL_CHARS = {
    code: f"\\x{code:02x}"
    for code in (*range(0x20), *range(0x7F, 0xA0))
    if code not in (ord("\t"), ord("\n"))
}


def untrusted_literal(value: object) -> str:
    """*value* as terminal-safe text with its own characters left alone.

    Same stripping as :func:`untrusted_text` (no invisible bidi or zero-width
    formatting characters, C0/C1 controls other than tab/newline shown as
    ``\\xNN``) but without Rich markup escaping, for a block printed with
    ``markup=False``: an LLM prompt preview or a C snippet, where ``a[i]`` and
    ``[bold]`` are the text under review and escaping them would misreport it.
    Personal data (emails, URL queries, home paths) is redacted first:
    terminal output is routinely captured and retained, so a binary- or
    remote-derived name must not carry it verbatim there either.
    """
    return strip_bidi_format(redact_log_personal_data(str(value))).translate(
        _TERMINAL_CONTROL_CHARS
    )


#: Line separators and tab, rendered as ``\xNN`` on top of
#: :data:`_TERMINAL_CONTROL_CHARS`.  An identifier is one line, so a name
#: carrying a newline would otherwise print a second line of its own into a
#: verdict block, where it reads as another result row.  U+2028/U+2029 are
#: line/paragraph separators (``str.splitlines`` splits on them too), so a
#: name carrying one would do the same; they escape like ``\n``.
_LINE_BREAK_CHARS = {
    ord("\n"): r"\x0a",
    ord("\r"): r"\x0d",
    ord("\t"): r"\x09",
    0x2028: r"\u2028",
    0x2029: r"\u2029",
}


def visible_line(value: object) -> str:
    """*value* as one line of a file: control and line-break characters read ``\\xNN``.

    Invisible reordering characters are dropped. Nothing is redacted: a report
    file states what the binary holds.
    """
    return (
        strip_bidi_format(str(value))
        .translate(_TERMINAL_CONTROL_CHARS)
        .translate(_LINE_BREAK_CHARS)
    )


def untrusted_ident(value: object) -> str:
    """*value* as one line of literal terminal text.

    :func:`untrusted_text` for a symbol, module, section, file, or status
    printed in a table cell or a one-line verdict: markup is escaped, invisible
    and control characters are rendered as ``\\xNN``, and so is a line break,
    because a name carrying one prints a fabricated extra line into the block
    an analyst reads verdicts out of.
    """
    return rich_escape(untrusted_literal(value).translate(_LINE_BREAK_CHARS))


def untrusted_text(value: object) -> str:
    """*value* as literal terminal text.

    Rich markup is escaped, invisible bidi and zero-width formatting characters
    are dropped, and C0/C1 controls other than tab/newline are rendered as
    ``\\xNN``.  Use for any string derived from a target binary, a project file,
    or a remote service: ``[bold]`` in an import name would otherwise restyle
    the table, a raw ESC would drive the terminal (OSC title/clipboard writes,
    screen clears), and a right-to-left override would reorder a neighbouring
    column to read as a different name or status.
    """
    cleaned = untrusted_literal(value)
    if "[" not in cleaned and "\\" not in cleaned:
        return cleaned
    return rich_escape(cleaned)


if TYPE_CHECKING:

    class _TargetSafeConsole(Console):
        def disable_color(self) -> None: ...
        def redetect_color_system(self) -> None: ...


#: A line that is bold from end to end is a heading.
_HEADING_RE = re.compile(r"\[bold\](?:(?!\[/).)+\[/(?:bold)?\]", re.DOTALL)


class _Spacing:
    """One blank line before a heading or titled table, none first and none doubled.

    Whether a section opens the output depends on what a command printed before
    it, which the function that prints the section cannot know. The state
    belongs to the stream, so a console that outlives a redirected stderr
    starts over with the new one.
    """

    __slots__ = ("_file", "blank")

    def __init__(self) -> None:
        self._file: Any = None
        self.blank = True

    def arrange(
        self, file: Any, objects: tuple[Any, ...], end: str
    ) -> tuple[bool, tuple[Any, ...]]:
        """``(blank line first, objects to print)``; no objects left means print nothing."""
        if file is not self._file:
            self._file = file
            self.blank = True
        if not objects:
            objects = ("",)
        first = objects[0]
        section = False
        if isinstance(first, str):
            text = first.lstrip("\n")
            section = len(text) != len(first) or _HEADING_RE.fullmatch(text) is not None
            if not text and len(objects) == 1:
                printed, self.blank = not self.blank, True
                return False, ("",) if printed else ()
            objects = (text, *objects[1:])
        elif type(first).__name__ == "Control":  # a cursor move of a live display
            return False, objects
        elif getattr(first, "title", None) is not None:
            section = True
        gap = section and not self.blank
        last = objects[-1]
        self.blank = end == "\n" and isinstance(last, str) and last.endswith("\n")
        return gap, objects


_TARGET_SAFE_CONSOLE_CLS: type[Any] | None = None
#: Guards every read and the lazy class publish: verify/GA/ops workers
#: materialize the shared stderr console concurrently, and an unlocked
#: check-then-store races under free-threaded builds (two class objects
#: published). The lock is also the acquire barrier after the first
#: publish: an unlocked warm-path load can observe the class reference
#: before its body is visible.
_TARGET_SAFE_CONSOLE_CLS_LOCK = threading.Lock()


def _get_target_safe_console_cls() -> type[Any]:
    """Build ``_TargetSafeConsole`` on first use so importing ``utils`` avoids ``rich.console``."""
    global _TARGET_SAFE_CONSOLE_CLS
    # No unlocked warm path (same shape as :func:`numpy_module`): the lock
    # release that publishes the class is the barrier every reader needs.
    with _TARGET_SAFE_CONSOLE_CLS_LOCK:
        if _TARGET_SAFE_CONSOLE_CLS is not None:
            return _TARGET_SAFE_CONSOLE_CLS

        class _TargetSafeConsole(Console):
            """Console a hostile target string cannot crash or hijack.

            Rich interprets bracketed binary-derived names as markup. Strip terminal
            controls and invisible formatting before printing. If markup parsing
            fails, retry with literal text. Use :func:`untrusted_text` at call sites
            to keep surrounding trusted markup styled.
            """

            def disable_color(self) -> None:
                """Turn color off, clearing Rich's cached color-system verdict."""
                self.no_color = True
                self._color_system = None  # rich internal, cleared via this owner

            def redetect_color_system(self) -> None:
                """Re-run Rich color detection (after ``FORCE_COLOR`` is un-forced)."""
                self._color_system = self._detect_color_system()  # rich internal

            def _hang(self, objects: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[Any, ...]:
                """A string wider than the terminal, wrapped below its own text column."""
                if (
                    len(objects) != 1
                    or not isinstance(objects[0], str)
                    or not self.is_terminal
                    or kwargs.keys() - {"style", "markup", "highlight", "emoji", "end"}
                    or max(map(len, objects[0].split("\n"))) <= self.width
                ):
                    return objects
                shown = {k: kwargs[k] for k in ("markup", "highlight", "emoji") if k in kwargs}
                return (hanging_text(self.render_str(objects[0], **shown), self.width),)

            @override
            def print(self, *objects: Any, **kwargs: Any) -> None:  # (rich API)
                spacing = self.__dict__.setdefault("_spacing", _Spacing())
                gap, objects = spacing.arrange(self.file, objects, kwargs.get("end", "\n"))
                if not objects:
                    return
                if gap:
                    super().print()
                scrubbed = tuple(
                    untrusted_literal(obj) if isinstance(obj, str) else obj for obj in objects
                )
                try:
                    super().print(*self._hang(scrubbed, kwargs), **kwargs)
                except MarkupError:
                    # The offending markup is a hostile (or malformed) tag inside the
                    # data, not rebrew's own styling. Re-emit without markup: the tags
                    # show as the literal text they are, and a table cell's row
                    # survives instead of taking the whole command down.
                    kwargs.pop("markup", None)
                    kwargs.pop("highlight", None)
                    super().print(*scrubbed, markup=False, highlight=False, **kwargs)

        _TARGET_SAFE_CONSOLE_CLS = _TargetSafeConsole
        return _TARGET_SAFE_CONSOLE_CLS


_SIMPLE_RICH_MARKUP_RE = re.compile(r"\[/?[a-z][a-z0-9_ ]*\]")
_LAZY_CONSOLE_SLOTS = ("_color_disabled", "_pending_themes", "_real", "_lock", "_spacing")


class _LazyConsole:
    """Deferred stderr console that avoids importing ``rich`` until first output."""

    __slots__ = _LAZY_CONSOLE_SLOTS

    def __init__(self) -> None:
        super().__setattr__("_real", None)
        super().__setattr__("_pending_themes", [])
        super().__setattr__("_color_disabled", False)
        super().__setattr__("_spacing", _Spacing())
        # Serializes materialize against push_theme/disable_color: workers share
        # the process stderr console, and an unlocked check-then-build would
        # clear pending themes on one console while another wins ``_real``.
        super().__setattr__("_lock", threading.Lock())

    def _materialize(self) -> Any:
        with self._lock:
            real = self._real
            if real is not None:
                return real
            cls = _get_target_safe_console_cls()
            width = _console_width_from_env()
            # Token theme at construction (pending themes push on top):
            # output before ``rebrew.cli`` pushes its theme must not fall
            # back to stock Rich names.
            theme = Theme(RICH_STYLES)
            real = (
                cls(
                    stderr=True,
                    highlight=False,
                    width=width,
                    height=_CONSOLE_ENV_HEIGHT,
                    theme=theme,
                )
                if width is not None
                else cls(stderr=True, highlight=False, theme=theme)
            )
            for pending in self._pending_themes:
                real.push_theme(pending() if callable(pending) else pending)
            self._pending_themes.clear()
            if self._color_disabled:
                real.disable_color()
            real._spacing = self._spacing
            super().__setattr__("_real", real)
            return real

    def push_theme(self, theme: Any, *, inherit: bool = True) -> None:
        # Snapshot under the lock, then call into Rich outside it: Rich must
        # not re-enter ``_materialize`` while this non-reentrant lock is held.
        with self._lock:
            real = self._real
            if real is None and inherit:
                self._pending_themes.append(theme)
                return
        if real is not None:
            real.push_theme(theme() if callable(theme) else theme, inherit=inherit)
            return
        self._materialize().push_theme(theme() if callable(theme) else theme, inherit=False)

    def disable_color(self) -> None:
        with self._lock:
            real = self._real
            if real is None:
                super().__setattr__("_color_disabled", True)
                return
        real.disable_color()

    def redetect_color_system(self) -> None:
        with self._lock:
            real = self._real
        if real is not None:
            real.redetect_color_system()

    def _fast_print(self, *objects: Any, **kwargs: Any) -> None:
        """Fast-path simple non-TTY stderr lines without importing ``rich``."""
        with self._lock:
            real = self._real
            color_disabled = self._color_disabled
        if real is not None:
            type(real).print(real, *objects, **kwargs)
            return
        if (
            (not kwargs or (len(kwargs) == 1 and "style" in kwargs))
            and len(objects) == 1
            and type(objects[0]) is str
            and not os.environ.get("FORCE_COLOR")
            and _console_width_from_env() is None
        ):
            is_tty = True
            if not color_disabled:
                try:
                    is_tty = bool(sys.stderr.isatty())
                except AttributeError, ValueError, OSError:
                    is_tty = False
            if color_disabled or not is_tty:
                raw = untrusted_literal(objects[0])
                if "\\[" not in raw:
                    plain = _SIMPLE_RICH_MARKUP_RE.sub("", raw) if "[" in raw else raw
                    if "[" not in plain and "]" not in plain:
                        gap, shown = self._spacing.arrange(sys.stderr, objects, "\n")
                        if shown:
                            line = plain.lstrip("\n")
                            sys.stderr.write(f"\n{line}\n" if gap else f"{line}\n")
                        return
        self._materialize().print(*objects, **kwargs)

    # `with` looks these up on the type, so __getattr__ cannot forward them; rich's
    # Live and Progress enter their console.
    def __enter__(self) -> Any:
        return self._materialize().__enter__()

    def __exit__(self, *exc: object) -> None:
        self._materialize().__exit__(*exc)

    def __getattr__(self, name: str) -> Any:
        # Dunders describe the proxy, not the console: forwarding `__dict__` let
        # pytest's monkeypatch read the real console's and delete `width` on undo.
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        if name == "print" and self._real is None:
            return self._fast_print
        return getattr(self._materialize(), name)

    @override
    def __setattr__(self, name: str, value: Any) -> None:
        if name in _LAZY_CONSOLE_SLOTS:
            super().__setattr__(name, value)
        else:
            setattr(self._materialize(), name, value)

    @override
    def __delattr__(self, name: str) -> None:
        if name in _LAZY_CONSOLE_SLOTS:
            super().__delattr__(name)
        else:
            delattr(self._materialize(), name)


#: Every module's user-facing stderr output goes through this one console, so
#: the guard covers the whole CLI rather than only commands that remembered
#: :func:`untrusted_text`. Import it instead of constructing a bare
#: ``_TargetSafeConsole(stderr=True)``.
console: Any = _LazyConsole()


#: Names that keep their capital at the start of an error or a warning.
_PROPER_NAMES = frozenset(
    {
        "Borland",
        "C",
        "Capstone",
        "Delphi",
        "Detect",
        "Docker",
        "Ghidra",
        "Git",
        "Kuna",
        "Linux",
        "Python",
        "Qt",
        "Rich",
        "Rizin",
        "Unicorn",
        "Visual",
        "Watcom",
        "Windows",
        "Wine",
        "Xtensa",
    }
)


#: What ``str(OSError)`` adds to the reason: the number before it and the path after it.
_OS_ERROR_RE = re.compile(r"\[Errno \d+\] ([^:\n)]+)(?:: (['\"])(.+?)\2)?")


@functools.cache
def _os_reason_re() -> re.Pattern[str]:
    """An operating system reason without its number, after a colon."""
    reasons = {os.strerror(number) for number in errno.errorcode}
    return re.compile(
        rf"(?<=: )(?:{'|'.join(re.escape(r) for r in sorted(reasons, key=len, reverse=True))})(?![a-z])"
    )


#: Validator wording that a wrong command-line value can bring.
_VALIDATOR_WORDS = (
    (re.compile(r"(?<=: )Value error, "), ""),
    (re.compile(r"(?<=: )Input should be ([^,\n]+), unable to parse[^\n]*"), r"must be \1"),
    (re.compile(r"(?<=: )Input should be "), "must be "),
)


def _plain_os_error(match: re.Match[str]) -> str:
    """The reason in lower case, after the path when the text before does not name it."""
    reason = match[1][0].lower() + match[1][1:]
    path = match[3]
    return reason if not path or path in match.string[: match.start()] else f"{path}: {reason}"


def error_text(text: str) -> str:
    """*text* as it follows ``error:`` or ``warning:`` on a terminal.

    An ordinary first word starts in lower case, an operating system error is its
    reason with the path once, and a refused value reads ``must be ...``.
    """
    if not console.is_terminal:
        return text
    text = _OS_ERROR_RE.sub(_plain_os_error, text)
    text = _os_reason_re().sub(lambda match: match[0][0].lower() + match[0][1:], text)
    for pattern, words in _VALIDATOR_WORDS:
        text = pattern.sub(words, text)
    word = re.match(r"[A-Z][a-z]*(?:-[a-z]+)*(?=[ ,:])", text)
    if word is None or word[0].partition("-")[0] in _PROPER_NAMES:
        return text
    return text[0].lower() + text[1:]


#: Every stdout console ``make_stdout_console`` handed out that is still
#: alive, so one ``disable_color`` call silences color on stderr and stdout
#: together. Weak: a strong list here pinned every short-lived console a
#: caller built and dropped (``--version`` per invocation in a long-lived
#: host) for the process life, growing without bound. A console a caller
#: still holds stays registered and is silenced; a dropped one is gone.
STDOUT_CONSOLES: weakref.WeakSet[Any] = weakref.WeakSet()

#: Guards :data:`STDOUT_CONSOLES` registration against a concurrent
#: ``disable_color`` walk: a console registered mid-walk would otherwise
#: keep color after ``--no-color`` was applied (check-then-act race).
#: Callers snapshot the list under this lock, then disable outside it.
_STDOUT_CONSOLES_LOCK = threading.Lock()

#: Set once ``disable_color`` ran, so consoles registered afterwards are
#: born disabled instead of racing the walk. Guarded by the lock above.
_STDOUT_COLOR_DISABLED = False


def _console_width_from_env() -> int | None:
    """Positive ``COLUMNS`` for Rich, or ``None`` to keep Rich's auto-detect.

    Rich's ``Console(stderr=True)`` ignores ``COLUMNS`` when it believes stderr
    is a tty and uses the ioctl size instead. A host ``COLUMNS=0`` or a narrow
    captured tty then wraps error lines mid-phrase. Honour a positive
    ``COLUMNS`` at construction so tests (and ``COLUMNS``-aware shells) get
    the width they asked for.

    Callers must also pass ``height`` (Rich's dumb-terminal default is 25):
    with ``TERM=dumb``, Rich returns 80x25 whenever ``_height`` is unset, even
    if ``width=`` was given.
    """
    raw = os.environ.get("COLUMNS", "")
    # ASCII digits only (``"²".isdigit()`` passes but ``int()`` raises), and
    # bound significant digits before ``int()``: a digit string past
    # ``sys.get_int_max_str_digits()`` raises ValueError instead of keeping
    # Rich's auto-detect. A width with more significant digits than any
    # terminal (say 10**6) is a typo spelling, not a width to honour.
    significant = raw.lstrip("0") if raw.isascii() else raw
    if raw.isascii() and raw.isdigit() and len(significant) <= 6:
        width = int(significant or "0")
        if width > 0:
            return width
    return None


#: Height paired with :func:`_console_width_from_env` so Rich honours ``width=``
#: under ``TERM=dumb`` (see that helper's docstring).
_CONSOLE_ENV_HEIGHT = 25


def make_stdout_console() -> _TargetSafeConsole:
    """A piped-data stdout console with the same color-reset surface as ``console``.

    Registered in :data:`STDOUT_CONSOLES` so ``disable_color`` (which reaches
    only ``console``) also strips ANSI from piped stdout: ``--version`` and
    ``skills show`` must honor ``--no-color``/``NO_COLOR`` like stderr output.
    """
    width = _console_width_from_env()
    # Carry the token theme at construction: a fresh console otherwise
    # renders stock Rich names (``bold green`` = ANSI green), so piped
    # output drifted from the themed stderr console by construction site.
    theme = Theme(RICH_STYLES)
    instance = (
        _get_target_safe_console_cls()(
            highlight=False, width=width, height=_CONSOLE_ENV_HEIGHT, theme=theme
        )
        if width is not None
        else _get_target_safe_console_cls()(highlight=False, theme=theme)
    )
    with _STDOUT_CONSOLES_LOCK:
        if _STDOUT_COLOR_DISABLED:
            instance.disable_color()
        STDOUT_CONSOLES.add(instance)
    return instance


def snapshot_stdout_consoles() -> list[_TargetSafeConsole]:
    """Every registered stdout console, marked disabled for future registrations.

    Pairs with ``make_stdout_console``'s lock: consoles registered after
    this snapshot are born disabled, so the snapshot is the whole set the
    caller still has to silence.
    """
    global _STDOUT_COLOR_DISABLED
    with _STDOUT_CONSOLES_LOCK:
        _STDOUT_COLOR_DISABLED = True
        return list(STDOUT_CONSOLES)


#: Bytes per mebibyte.  Every byte figure rebrew sizes, caps, or displays is
#: binary (1024-based), so the unit is MiB, not the decimal MB.  A project's
#: ``[cache] size_limit_mib`` and every size cap and MiB readout convert
#: through this one constant.
BYTES_PER_MIB = 1024 * 1024

#: Immutable leaves of parsed TOML/JSON documents; shared rather than copied.
_TOML_TIME_TYPES: frozenset[type] = frozenset({dt.datetime, dt.date, dt.time})
_PLAIN_SCALARS: frozenset[type] = frozenset({str, int, float, bool, type(None), bytes})


def clone_plain(value: Any) -> Any:
    """Deep copy of parsed metadata: exact ``dict``/``list`` trees are rebuilt.

    Immutable scalars (and ``datetime``/``date``/``time``, which TOML parses to)
    are shared. Any other object, including a tomlkit container, goes through
    :func:`copy.deepcopy`, so its type is kept. Equal to ``copy.deepcopy`` by
    value; unlike it, a ``dict`` or ``list`` referenced twice is copied twice,
    which parsed documents never contain.
    """
    kind = type(value)
    if kind is dict:
        scalars = _PLAIN_SCALARS
        return {
            key: item if type(item) in scalars else clone_plain(item) for key, item in value.items()
        }
    if kind is list:
        scalars = _PLAIN_SCALARS
        return [item if type(item) in scalars else clone_plain(item) for item in value]
    if kind in _PLAIN_SCALARS or kind in _TOML_TIME_TYPES:
        return value
    return copy.deepcopy(value)


def plural(count: int, noun: str) -> str:
    """*noun* in the number *count* takes: ``file``/``files``, ``match``/``matches``."""
    if count == 1:
        return noun
    if noun.endswith(("s", "x", "ch", "sh")):
        return f"{noun}es"
    if noun.endswith("y") and noun[-2:-1] not in set("aeiou"):
        return f"{noun[:-1]}ies"
    return f"{noun}s"


def when(stamp: str) -> str:
    """An ISO 8601 *stamp* as ``2026-12-27 14:03 UTC``; any other text unchanged."""
    from datetime import UTC, datetime

    try:
        moment = datetime.fromisoformat(stamp)
    except ValueError:
        return stamp
    if moment.tzinfo is None:
        return f"{moment:%Y-%m-%d %H:%M}"
    return f"{moment.astimezone(UTC):%Y-%m-%d %H:%M} UTC"


def counted(count: int, noun: str) -> str:
    """*count* with its noun, as a reader would write it: ``1 file``, ``1,391 files``."""
    return f"{count:,} {plural(count, noun)}"


def counted_kinds(counts: Iterable[tuple[int, str]]) -> str:
    """The kinds that occur, each counted: ``28 functions, 1 global``, or ``nothing``."""
    return ", ".join(counted(count, noun) for count, noun in counts if count) or "nothing"


def agree(count: int, one: str, many: str) -> str:
    """The verb form *count* takes: ``agree(n, "has", "have")``."""
    return one if count == 1 else many


def bytes_differ(count: int) -> str:
    """*count* as a clause: ``1 byte differs``, ``14 bytes differ``."""
    return f"{count:,} byte differs" if count == 1 else f"{count:,} bytes differ"


def byte_size(count: object) -> str:
    """*count* bytes in the one spelling reports use: ``17 B``, ``1,391 B``.

    A value that is no integer (an unknown ``?``) keeps its own text.
    """
    return f"{count:,} B" if isinstance(count, int) else f"{count} B"


def format_name(fmt: str) -> str:
    """The name a person reads for the binary format *fmt*: ``ELF``, ``Mach-O``."""
    return "Mach-O" if fmt == "macho" else fmt.upper()


def truncate_text(text: str, max_chars: int, *, mark: str = "") -> str:
    """*text* cut at *max_chars* code points without splitting a grapheme cluster.

    ``text[:max_chars]`` can end in the middle of a combining sequence
    (``e`` + U+0301), a ZWJ emoji sequence, a variation selector, or a
    base + combining mark pair, leaving a dangling mark or a broken emoji
    that renders as ``�`` or a stray ZWJ. Back off while the next code
    point would continue the cluster. Regional indicators (a flag is two
    of them) and emoji skin-tone modifiers (category ``Sk``, not a
    combining mark) continue a cluster too, as do tag characters
    (U+E0020-U+E007F, subdivision flags) and Hangul Jamo vowels/trailing
    consonants (category Lo, U+1160-U+11FF), so a cut there backs off as
    well rather than leaving a lone regional indicator or a bare base.
    A CRLF pair is one cluster (UAX #29 GB3), so a cut between CR and LF
    backs off too.  ZWNJ (U+200C, category Cf) is grapheme Extend, a
    Prepend code point (GB9b) binds to what follows, and an Indic conjunct
    (GB9c: consonant + linker such as virama U+094D, ccc=9, + consonant)
    is one aksara, so cuts in those sequences back off too rather than
    leaving a dangling virama or a bare prepend.  A non-positive
    *max_chars* yields the empty string: ``text[:max_chars]``
    with a negative bound would silently drop the tail instead.  *mark*
    ends a text that was cut, inside the bound.
    """
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    if mark:
        return truncate_text(text, max_chars - len(mark)).rstrip() + mark
    cut = text[:max_chars]
    if cut[-1].isascii() and text[max_chars].isascii():
        if cut[-1] == "\r" and text[max_chars] == "\n":
            return cut[:-1]
        return cut
    while cut and len(cut) < len(text):
        nxt = text[len(cut)]
        prev = cut[-1]
        if (
            unicodedata.category(nxt) in ("Mn", "Mc", "Me")
            or nxt in {"\u200c", "\u200d"}
            or "\ufe00" <= nxt <= "\ufe0f"
            or "\U0001f3fb" <= nxt <= "\U0001f3ff"
            or "\U000e0020" <= nxt <= "\U000e007f"
            or _hangul_continues(prev, nxt)
            or any(lo <= ord(prev) <= hi for lo, hi in _PREPEND_RANGES)
            or _indic_conjunct_continues(cut, nxt)
            or (prev == "\r" and nxt == "\n")
            # An odd RI run at the cut is a lone indicator (flags pair
            # from the run's start), whether the next code point continues
            # it or closes the cluster: back off to the last complete flag.
            or ("\U0001f1e6" <= prev <= "\U0001f1ff" and _ri_run(cut) % 2 == 1)
        ) or prev == "\u200d":
            cut = cut[:-1]
        else:
            break
    return cut


def tail_text(text: str, max_chars: int) -> str:
    """Last *max_chars* code points of *text*, without heading a split cluster.

    The tail counterpart ``truncate_text`` gives heads: a slice such as
    ``text[-400:]`` can start inside a grapheme cluster, leaving a leading
    combining mark (``"e\\u0301" + "x"*399`` tails to ``"\\u0301xxx…"``), a
    lone regional indicator, or a ZWJ at the head.  Drop the partial
    cluster at the head: leading code points that continue a cluster
    (combining marks, ZWJ/ZWNJ, variation selectors, skin tones, tag
    characters, Hangul V/T jamo, a regional indicator, the LF of a split
    CRLF) come off with any cluster they head into the kept range.  A
    non-positive *max_chars* yields the empty string, matching
    :func:`truncate_text`.
    """
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    cut_start = len(text) - max_chars
    # The dropped prefix decides whether the head continues a cluster:
    # a regional indicator is only partial when an odd run precedes it
    # (flags pair from the run's start), and an LF is partial only after
    # a CR.  Walk forward from the cut while the kept head still joins
    # the dropped cluster; each step re-checks the new head plainly.
    pos = cut_start
    dropped_ri = False
    while pos < len(text):
        nxt = text[pos]
        prev = text[pos - 1] if pos else ""
        if "\U0001f1e6" <= nxt <= "\U0001f1ff":
            if dropped_ri:
                # The indicator dropped just before completed a pair
                # whose first half was cut off, so this one starts a
                # new pair: keep it with its partner when that partner
                # is in the kept range (a whole flag), else drop the
                # lone indicator rather than head the tail with it.
                if pos + 1 < len(text) and "\U0001f1e6" <= text[pos + 1] <= "\U0001f1ff":
                    break
                dropped_ri = False
                pos += 1
                continue
            # Partial when it pairs with a dropped indicator (odd run
            # before it): the second half of a cut flag goes.
            if prev and "\U0001f1e6" <= prev <= "\U0001f1ff" and _ri_run(text[:pos]) % 2 == 1:
                dropped_ri = True
                pos += 1
                continue
            break
        dropped_ri = False
        if nxt == "\n" and prev == "\r":
            pos += 1
            continue
        if start_continues_cluster(prev, nxt, text[:pos]):
            pos += 1
            # A ZWJ joins the next emoji into the same cluster, so a
            # head dropped through a ZWJ takes that emoji with it.
            if nxt == "\u200d" and pos < len(text) and not text[pos].isascii():
                pos += 1
                while pos < len(text) and start_continues_cluster(
                    text[pos - 1], text[pos], text[:pos]
                ):
                    pos += 1
            continue
        break
    return text[pos:]


def start_continues_cluster(prev: str, nxt: str, before: str) -> bool:
    """Whether *nxt* continues the grapheme cluster ending *before*.

    Mirrors the continuation checks in :func:`truncate_text`: combining
    marks, ZWJ/ZWNJ, variation selectors, skin tones, tag characters,
    Hangul Jamo V/T, a Prepend head, an Indic conjunct after a linker,
    and the LF of a CRLF pair.
    """
    if not prev:
        return False
    return (
        prev == "\u200d"
        or unicodedata.category(nxt) in ("Mn", "Mc", "Me")
        or nxt in {"\u200c", "\u200d"}
        or "\ufe00" <= nxt <= "\ufe0f"
        or "\U0001f3fb" <= nxt <= "\U0001f3ff"
        or "\U000e0020" <= nxt <= "\U000e007f"
        or _hangul_continues(prev, nxt)
        or any(lo <= ord(prev) <= hi for lo, hi in _PREPEND_RANGES)
        or _indic_conjunct_continues(before, nxt)
        or (prev == "\r" and nxt == "\n")
    )


#: Grapheme-cluster Prepend code points (UAX #29 GB9b): no break after
#: one. Category misses them (Cf, or Lo for meat signs), so they are
#: listed by range. The set is the stable core: Arabic number signs,
#: Syriac abbreviation mark, Kaithi/Shorthand format signs, Malayalam
#: dot reph.
_PREPEND_RANGES = (
    (0x0600, 0x0605),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x0D4E, 0x0D4E),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x111C2, 0x111C3),
    (0x1BCA0, 0x1BCA3),
)


def _indic_conjunct_continues(cut: str, nxt: str) -> bool:
    """Whether *nxt* continues an Indic conjunct ending *cut* (GB9c).

    A linker (virama/halanta: combining class 9, category Mn/Mc) joins
    the consonant before it to the consonant after it, with Extend code
    points allowed between. ``Mn``/``Mc`` already keeps a cut before the
    linker; this keeps a cut after it from leaving the dangling virama
    (``ka`` + U+094D) when the next consonant would complete the aksara.
    """
    if unicodedata.category(nxt) not in ("Lo", "Lm", "Lt", "Lu", "Ll"):
        return False
    idx = len(cut) - 1
    while idx >= 0 and unicodedata.category(cut[idx]) in ("Mn", "Mc"):
        idx -= 1
    if idx < 0 or idx == len(cut) - 1:
        return False
    return unicodedata.combining(cut[idx + 1]) == 9


def _hangul_continues(prev: str, nxt: str) -> bool:
    """Whether *nxt* continues a Hangul Jamo cluster started by *prev*.

    Hangul Jamo medial vowels (U+1160-U+11FF, category Lo) and trailing
    consonants (U+11A8-U+11FF) are not combining marks, so the Mn/Mc/Me
    check misses them: truncating ``각`` (L+V+T) at one or two code
    points would leave a bare choseong or choseong+jungseong that
    renders as a broken syllable.  UAX #29 GB6-GB8: L x (L|V|LV|LVT),
    (LV|V) x (V|T), (LVT|T) x T.  Precomposed LV/LVT syllables are
    U+AC00-U+D7A3.
    """
    o_prev, o_nxt = ord(prev), ord(nxt)
    if not (0x1100 <= o_prev <= 0x11FF or 0xAC00 <= o_prev <= 0xD7A3):
        return False
    if 0x1100 <= o_prev <= 0x115F:  # L
        return 0x1100 <= o_nxt <= 0x11FF or 0xAC00 <= o_nxt <= 0xD7A3
    if 0x1160 <= o_prev <= 0x11FF:  # V or T
        # V (U+1160-U+11A7) continues with V or T; T (U+11A8-U+11FF) only with T.
        return 0x1160 <= o_nxt <= 0x11FF if o_prev <= 0x11A7 else 0x11A8 <= o_nxt <= 0x11FF
    # Precomposed LV (no trailing) or LVT (with trailing)
    if (o_prev - 0xAC00) % 28 == 0:  # LV
        return 0x1160 <= o_nxt <= 0x11FF
    return 0x11A8 <= o_nxt <= 0x11FF  # LVT


def _ri_run(text: str) -> int:
    """Trailing regional indicators in *text* (a flag is a run of two)."""
    run = 0
    for ch in reversed(text):
        if not "\U0001f1e6" <= ch <= "\U0001f1ff":
            break
        run += 1
    return run


def remove_identity(items: list[Any], item: Any) -> None:
    """Remove *item* from *items* by identity, not equality.

    Dataclass and handler equality would match an equal-but-distinct entry,
    so removal must be identity-based.
    """
    for index, candidate in enumerate(items):
        if candidate is item:
            del items[index]
            return


def clip_span(starts: list[int], va: int, size: int) -> int:
    """*size* cut so ``va + size`` does not pass the next of the sorted *starts*.

    A discoverer that misses a function start reports the previous entry
    running through it; summing such sizes counts the neighbour twice.
    """
    i = bisect.bisect_right(starts, va)
    return min(size, starts[i] - va) if i < len(starts) else size


def clip_spans_batch(starts: list[int], vas: list[int], sizes: list[int]) -> list[int]:
    """Vectorized batch equivalent of ``[clip_span(starts, v, s) for v, s in zip(vas, sizes)]``."""
    n = len(vas)
    if n == 0:
        return []
    if len(sizes) != n:
        # Match the scalar ``zip(..., strict=True)`` contract before the
        # NumPy path can raise a less specific IndexError on a boolean index.
        raise ValueError("vas and sizes must have the same length")
    if n >= MERGED_SPAN_NP_THRESHOLD and starts:
        np = numpy_module()
        if np is not None:
            try:
                starts_arr = np.asarray(starts, dtype=np.int64)
                vas_arr = np.asarray(vas, dtype=np.int64)
                sizes_arr = np.asarray(sizes, dtype=np.int64)
                idx = np.searchsorted(starts_arr, vas_arr, side="right")
                has_next = idx < starts_arr.size
                clipped = sizes_arr.copy()
                if np.any(has_next):
                    # An int64 gap wraps negative at opposite extremes
                    # (I64MAX - I64MIN -> -1), which would clip a size to a
                    # negative extent. The exact gap there exceeds every
                    # int64 size, so it never binds: keep the size unclipped.
                    gaps = starts_arr[idx[has_next]] - vas_arr[has_next]
                    clipped[has_next] = np.where(
                        gaps < 0, sizes_arr[has_next], np.minimum(sizes_arr[has_next], gaps)
                    )
                return [int(x) for x in clipped.tolist()]
            except OverflowError, ValueError:
                pass
    n_starts = len(starts)
    bisect_right = bisect.bisect_right
    return [
        min(size, starts[i] - va) if (i := bisect_right(starts, va)) < n_starts else size
        for va, size in zip(vas, sizes, strict=True)
    ]


_SAME_BYTE_SCALAR = 32
_SAME_BYTE_CHUNK = 16 * 1024 * 1024


def same_byte_count(left: bytes, right: bytes) -> int:
    """Count positions where *left* and *right* hold the same byte.

    Counts over the common prefix. A same byte is a zero byte in the XOR
    of the two buffers, so the big-int XOR plus ``bytes.count`` runs over
    whole words in C: measured faster than a Python zip walk at every
    size from 10 bytes up (~10x at 511), so below _SAME_BYTE_SCALAR the
    one-shot XOR runs directly instead of the walk. At and above it the
    shared probe NumPy lane runs, and without NumPy the chunked big-int
    XOR fallback runs. Chunking caps one pass at _SAME_BYTE_CHUNK so a
    huge buffer never materializes two full views or one giant int.
    """
    n = min(len(left), len(right))
    if n == 0:
        return 0
    if left is right:
        return n
    if n < _SAME_BYTE_SCALAR:
        xor = int.from_bytes(left[:n], "little") ^ int.from_bytes(right[:n], "little")
        return xor.to_bytes(n, "little").count(0)
    np = numpy_module()
    if np is not None:
        total = 0
        for offset in range(0, n, _SAME_BYTE_CHUNK):
            chunk = min(_SAME_BYTE_CHUNK, n - offset)
            a_arr = np.frombuffer(left, dtype=np.uint8, count=chunk, offset=offset)
            b_arr = np.frombuffer(right, dtype=np.uint8, count=chunk, offset=offset)
            total += int(np.count_nonzero(a_arr == b_arr))
        return total
    total = 0
    for offset in range(0, n, _SAME_BYTE_CHUNK):
        chunk = min(_SAME_BYTE_CHUNK, n - offset)
        xor = int.from_bytes(left[offset : offset + chunk], "little") ^ int.from_bytes(
            right[offset : offset + chunk], "little"
        )
        total += xor.to_bytes(chunk, "little").count(0)
    return total


#: Ranges from which the numpy lane pays for importing numpy, usually by a
#: command that needs it for nothing else.
MERGED_SPAN_NP_THRESHOLD = 65_536


def merged_span_bytes(ranges: list[tuple[int, int]], section: tuple[int, int] | None = None) -> int:
    """Total bytes of the union of the ``(start, end)`` *ranges*.

    Overlapping and empty ranges count once, so two names for one address do
    not inflate a coverage figure.  With *section* ``(va, size)`` the union is
    clipped to it, which keeps a size that runs past the section from reporting
    coverage above 100%.
    """
    n = len(ranges)
    if n == 0:
        return 0
    if n >= MERGED_SPAN_NP_THRESHOLD:
        np = numpy_module()
        if np is not None:
            import itertools

            try:
                arr = np.fromiter(
                    itertools.chain.from_iterable(ranges),
                    dtype=np.int64,
                    count=2 * n,
                ).reshape(-1, 2)
                starts = arr[:, 0]
                ends = arr[:, 1]
                if section is not None:
                    section_va, section_size = section
                    limit = section_va + section_size
                    # Ensure section bounds fit int64 before vectorized clip.
                    if -(1 << 63) <= section_va < (1 << 63) and -(1 << 63) <= limit < (1 << 63):
                        np.maximum(starts, np.int64(section_va), out=starts)
                        np.minimum(ends, np.int64(limit), out=ends)
                    else:
                        raise OverflowError
                valid = ends > starts
                if not np.any(valid):
                    return 0
                starts = starts[valid]
                ends = ends[valid]
                del arr, valid
                if np.any(starts[1:] < starts[:-1]):
                    order = np.argsort(starts, kind="quicksort")
                    starts = starts[order]
                    ends = ends[order]
                    del order
                np.maximum.accumulate(ends, out=ends)
                span_total = int(ends[-1]) - int(starts[0])
                # Reuse the private sorted starts for the uncovered gaps.
                # Compare signed coordinates before subtracting unsigned.
                # Disjoint gaps sum to at most the envelope (2**64 - 1),
                # even when a gap crosses zero or exceeds INT64_MAX.
                np.maximum(starts[1:], ends[:-1], out=starts[1:])
                gaps = starts[1:].view(np.uint64)
                gaps -= ends[:-1].view(np.uint64)
                return span_total - int(gaps.sum())
            except OverflowError, ValueError:
                pass
    if section is not None:
        section_va, section_size = section
        if section_size <= 0:
            return 0
        limit = section_va + section_size
        spans = [
            span
            for span in ranges
            if span[0] < span[1] and span[1] > section_va and span[0] < limit
        ]
    else:
        spans = [span for span in ranges if span[0] < span[1]]
    if not spans:
        return 0
    spans.sort()
    it = iter(spans)
    current_start, current_end = next(it)
    first_start = current_start
    total = 0
    for start, end in it:
        if start > current_end:
            total += current_end - current_start
            current_start, current_end = start, end
        elif end > current_end:
            current_end = end
    total += current_end - current_start
    if section is not None:
        # Every retained span intersects the section, so only the outer
        # edges of the merged union can extend past its bounds.
        total -= max(0, section_va - first_start) + max(0, current_end - limit)
    return total


def available_cpus() -> int:
    """CPUs this process may run on, not the host's.

    ``os.cpu_count()`` ignores affinity (taskset/cgroup cpuset), so a
    pinned process would spawn more threads than cores. Prefer
    ``os.process_cpu_count()`` (affinity and quota, Python 3.13+), then
    ``sched_getaffinity``, then ``cpu_count``. A report of 0 or ``None``
    from any rung falls through to the next; the last rung is 1.
    """
    process_cpu_count = getattr(os, "process_cpu_count", None)
    count: int | None = process_cpu_count() if process_cpu_count is not None else None
    if count:
        return int(count)
    if hasattr(os, "sched_getaffinity"):
        try:
            affinity = len(os.sched_getaffinity(0))
        except OSError:
            affinity = 0
        if affinity:
            return affinity
    return os.cpu_count() or 1


#: Percent returned when the exact share is past float range: far above
#: 100%, so a report shows saturation instead of crashing on ``inf``.
_PCT_SATURATED = float(10**6)


def floor_pct(part: float, whole: float, decimals: int = 1) -> float:
    """``100 * part / whole`` rounded down to *decimals* places; 0.0 when *whole* is 0.

    Progress and match figures must not round up: to nearest, 2809 of 2810
    matched reads "100.0%" with one function still unmatched.
    """
    if not whole or isinstance(part, bool) or isinstance(whole, bool):
        return 0.0
    # Reject non-finite floats without letting math.isfinite raise
    # OverflowError on huge ints (e.g. byte counts > 2**1024 from a
    # corrupt size field): int/int division is exact, so such inputs
    # must still yield a correct percent instead of crashing a report.
    try:
        if not math.isfinite(part) or not math.isfinite(whole):
            return 0.0
    except OverflowError:
        # part or whole is an int too large for float; the ratio below
        # (int/int true division) stays finite and exact.
        pass
    if part <= 0 or whole < 0:
        return 0.0
    # *decimals* is a display precision, not a magnitude: only the
    # precisions every caller uses (0-2) are meaningful. A huge value
    # makes ``10**decimals`` an enormous int (OverflowError on float
    # conversion, or a hang building it); a negative one floors to tens
    # instead of decimal places; a non-int raises in ``10**`` or silently
    # truncates. Clamp to the supported range instead of trusting it.
    if isinstance(decimals, bool) or not isinstance(decimals, int):
        return 0.0
    decimals = max(0, min(decimals, 6))
    # Integral counts floor exactly in integers: the float path's inner
    # round(..., 6) cannot tell a share one scaled ulp below the next
    # tenth from exact at large denominators (3000/3000001 is
    # 0.09999996...%, floored 0.0, but the float product rounds up to
    # 0.1).  A share above 100% floors the same way; only a quotient
    # past float range saturates, like the float-overflow path below.
    if isinstance(part, int) and isinstance(whole, int):
        scaled_units = (100 * part * 10**decimals) // whole
        try:
            result_int: float = scaled_units / float(10**decimals)
            return result_int
        except OverflowError:
            # The exact percent is past float range: saturate like the
            # float-overflow path below instead of raising.
            return _PCT_SATURATED
    scale = float(10**decimals)
    # Floor exact rationals, not a float product: the old
    # ``floor(round(100 * ratio * scale, 6))`` lifted a share just below a
    # boundary to it. A float reads as the decimal its shortest repr names:
    # a share ``k / n`` computed in float, or a percent stored through
    # JSON, sits up to an ulp below that decimal, and flooring the binary
    # value read 7/10 as 69.9% and a stored 99.6 as 99.5. Ints stay exact;
    # a quotient past float range saturates.
    from decimal import Decimal

    try:
        # Decimal(repr(...)).as_integer_ratio() is the same shortest-repr
        # rational Fraction(repr(...)) built, without Fraction's gcd
        # normalization per call (measured ~6x on this lane).
        num_n, num_d = (
            Decimal(repr(float(part))).as_integer_ratio() if isinstance(part, float) else (part, 1)
        )
        den_n, den_d = (
            Decimal(repr(float(whole))).as_integer_ratio()
            if isinstance(whole, float)
            else (whole, 1)
        )
        units = (num_n * 100 * (10**decimals) * den_d) // (num_d * den_n)
    except OverflowError, ZeroDivisionError, ValueError:
        return _PCT_SATURATED if part > 0 else 0.0
    try:
        result: float = units / scale
    except OverflowError:
        return _PCT_SATURATED
    if not math.isfinite(result):
        # The percent overflowed float (ratio > ~1e306, e.g. 1e308/1):
        # the share is far above 100%; saturate instead of crashing a
        # status report on floor(inf).
        return _PCT_SATURATED if result > 0 else 0.0
    return result


def floor_places(value: float, places: int = 4) -> float:
    """*value* floored to *places* decimal places on its shortest repr.

    ``math.floor(value * 10**places) / 10**places`` floors the binary
    product, so a value whose decimal sits exactly on a boundary can drop
    a whole unit: ``1.005`` floored to 4dp reads ``1.0049``. Measurements
    arrive as decimals (a LIEF float's shortest repr round-trips through
    JSON), so floor that decimal in integers instead, like the float lane
    of :func:`floor_pct`. Zero normalizes ``-0.0`` to ``0.0``.
    """
    from decimal import Decimal

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    if isinstance(value, float) and not math.isfinite(value):
        return 0.0
    if isinstance(places, bool) or not isinstance(places, int) or places < 0:
        return 0.0
    # *places* is a display precision, not a magnitude: clamp like
    # :func:`floor_pct` (callers use 2/4/6). An unbounded value makes
    # ``10**places`` an enormous int and the Fraction scaling below
    # hangs instead of flooring.
    places = min(places, 6)
    scale = 10**places
    try:
        # Same shortest-repr rational as Fraction(Decimal(repr(value))),
        # skipping Fraction's per-call gcd normalization.
        num_n, num_d = Decimal(repr(value)).as_integer_ratio()
        units = (num_n * scale) // num_d
        return units / scale if units else 0.0
    except OverflowError, ValueError:
        # A huge int past float range (corrupt confidence/score row):
        # ``units / scale`` raises OverflowError, and ``repr`` of an int
        # past the digit limit raises ValueError. Unmeasured, like the
        # non-finite lane above, instead of crashing the report.
        return 0.0


def is_safe_c_ident(name: str) -> bool:
    """True when *name* can be emitted verbatim as a C identifier."""
    return _C_IDENT_RE.match(name) is not None


def within_char_limit(text: str, limit: int) -> bool:
    """True when *text* fits *limit* characters, counted in NFC code points.

    The documented unit at every limit site is "characters", but ``len``
    counts code points of the spelling as given, so one text passes NFC
    and fails NFD (``"é" * 2000`` vs ``"e\\u0301" * 2000``). Counting the
    NFC form makes the verdict spelling-independent without rewriting
    the stored text. ASCII needs no normalize pass.
    """
    if text.isascii():
        return len(text) <= limit
    return len(unicodedata.normalize("NFC", text)) <= limit


def c_comment_safe(text: str) -> str:
    """Make *text* safe to embed inside a generated ``/* ... */`` comment.

    Every string a generated source carries from the analyzed binary is
    attacker-controlled: Ghidra symbol names, PE section names, annotation
    notes.  A ``*/`` in any of them closes the enclosing comment early and
    puts the rest of the line into the header body as C, which ``rebrew test``
    then compiles.  Splitting ``*/`` keeps the text readable while defusing
    the breakout; other non-printable characters become spaces.
    """
    text = text.replace("*/", "* /")
    if text.isprintable():
        return text
    return "".join(" " if not ch.isprintable() else ch for ch in text)


def pe_name_token(name: str | None) -> str:
    """Render a PE import/export name as a single linker-safe token.

    A PE name is attacker-controlled whenever the target binary is: it comes
    from the import descriptor or the hint/name table, so a crafted binary
    can carry a newline, quote, or brace.  Those reach generated C, which
    ``rebrew build layout`` compiles and links, so a newline would end the
    enclosing comment and compile its remainder as top-level C.  Substituting
    every byte outside the token set keeps the import present (the IAT slot
    ordering the scaffolding exists to force is preserved) while making the
    rest inert.  A name that is entirely out-of-set collapses to ``_``.
    """
    if not name:
        return ""
    # NFC first: the substitution deletes non-ASCII either way, but a
    # different amount per spelling, so without it "café" (NFC) and
    # "cafe\u0301" (NFD) – the same DLL named from a PE import table and
    # from a .pat file on a decomposing volume – land as "caf_" and
    # "cafe_" in two different tokens. filename_component does the same.
    # ASCII is already NFC (PE import names are almost always ASCII).
    if not name.isascii():
        name = unicodedata.normalize("NFC", name)
    # No strip: a leading underscore is ordinary in MSVC import names, and
    # the substitution already guarantees a non-empty result.
    return _PE_NAME_RE.sub("_", name)[:_PE_NAME_MAX_CHARS]


_CHECKOUT = Path(__file__).resolve().parents[2]
#: The rebrew source checkout (editable install), or None for a wheel install,
#: where ``parents[2]`` is the interpreter's ``lib/python3.X`` and must be
#: neither searched for vendored tools nor written to.
SOURCE_CHECKOUT: Path | None = _CHECKOUT if (_CHECKOUT / "pyproject.toml").is_file() else None

# Process-lifetime source text memo keyed by (resolved path, mtime_ns, size, inode, ctime_ns).
# verify/test/catalog re-read the same tree multiple times per run; a bounded
# LRU collapses those duplicate syscalls without pinning unbounded content.
# Guarded: verify -j N reads the same sources from worker threads.
_SourceMemoKey = tuple[str, int, int, int, int]
_SourceMemoValue = tuple[str, str, bytes]
_SOURCE_TEXT_MEMO: OrderedDict[_SourceMemoKey, _SourceMemoValue] = OrderedDict()
# The 8192-entry limit fits repeat whole-tree scans.
# The byte limit also bounds large generated sources, including raw bytes.
_SOURCE_TEXT_MEMO_MAX = 8192
_SOURCE_TEXT_MEMO_MAX_BYTES = 64 * BYTES_PER_MIB
_SOURCE_TEXT_MEMO_BYTES = 0
_SOURCE_TEXT_MEMO_LOCK = threading.Lock()
# resolved path -> its live memo keys, so a write invalidates in O(1)
# instead of scanning the whole LRU.
_SOURCE_TEXT_MEMO_BY_PATH: dict[str, set[_SourceMemoKey]] = {}

#: A file whose mtime is this fresh may sit on a coarse stat tick (some
#: filesystems granulate timestamps to 4 ms or 2 s), so an equal-size
#: rewrite can share ``(mtime, ctime, size, ino)`` with the bytes a memo
#: holds.  This is git's racily-clean rule: stat-keyed memos may only be
#: *published* for a file older than the window, never trusted inside it.
#: Duplicated here because ``utils`` is the leaf layer.
_RACY_NS = 2_000_000_000

#: (wall, monotonic) pair from the first :func:`is_racy_stat` call (or the
#: last detected step).  One tuple behind one lock: ``verify -j N`` calls
#: :func:`is_racy_stat` from every worker, and two globals would publish a
#: torn pair (new wall, old monotonic) that reads as a clock step -- or
#: hides a real one -- until the next call re-anchors.
_RACY_ANCHOR: tuple[int, int] | None = None
_RACY_ANCHOR_LOCK = threading.Lock()


def is_racy_stat(mtime_ns: int) -> bool:
    """True when *mtime_ns* is fresh enough that a same-stat rewrite hides.

    A future mtime (clock skew, restored timestamps) also counts: the
    difference goes negative, which is inside every window.  A forward
    wall-clock step (NTP/manual) is the dangerous direction: it inflates
    ``now - mtime`` past the window and would certify a file written in
    the same tick as stable.  ``time.time_ns`` cannot distinguish a real
    hour of age from a stepped clock, so a monotonic anchor bounds it:
    the process records its wall/monotonic pair at import and re-anchors
    whenever the two diverge beyond the window, counting every
    post-anchor file as racy until monotonic time passes the window.
    """
    try:
        now_ns = time.time_ns()
    except Exception:  # a broken clock must not serve stale bytes
        # ``logger`` stamps records with ``time.time_ns()``, so reporting a
        # broken wall clock through it would raise again and break the
        # fail-closed return; the racy verdict is the signal here.
        return True
    global _RACY_ANCHOR
    try:
        mono_ns = time.monotonic_ns()
    except Exception as exc:  # logging stamps with wall time, which is known-good here
        logger.warning("monotonic clock unreadable; treating stat as racy: %s", exc)
        return True
    racy_ns = _RACY_NS
    # Steady-state lock-free fast path: ``_RACY_ANCHOR`` is an immutable
    # 2-tuple, so a reference read never observes a torn pair. Only initial
    # anchor creation or a detected clock step acquires ``_RACY_ANCHOR_LOCK``.
    anchor = _RACY_ANCHOR
    if anchor is not None:
        wall0, mono0 = anchor
        dmono = mono_ns - mono0
        diff = (now_ns - wall0) - dmono
        if -racy_ns <= diff <= racy_ns:
            if dmono < racy_ns and mtime_ns >= wall0:
                return True
            return now_ns - mtime_ns < racy_ns
    # The anchor check, step detection, and re-anchor are one compound
    # read-modify-write on the pair: a worker that snapshotted the pair
    # before a step must not re-anchor over (or be judged by) a peer's
    # newer anchor, so the verdict is computed under the lock from the
    # pair as it stands now, and a step re-anchors only if the pair this
    # call diverged from is still current.
    with _RACY_ANCHOR_LOCK:
        anchor = _RACY_ANCHOR
        if anchor is None:
            _RACY_ANCHOR = (now_ns, mono_ns)
            return now_ns - mtime_ns < racy_ns
        wall0, mono0 = anchor
        dmono = mono_ns - mono0
        diff = (now_ns - wall0) - dmono
        # Wall advanced more/less than monotonic since the anchor by more
        # than the window: a step happened.  Re-anchor; files stamped
        # after the old anchor may be same-tick rewrites a step hid.
        if diff > racy_ns or diff < -racy_ns:
            _RACY_ANCHOR = (now_ns, mono_ns)
            return True
        if dmono < racy_ns and mtime_ns >= wall0:
            return True
        return now_ns - mtime_ns < racy_ns


class BoundedLRU[K, V]:
    """Thread-safe bounded LRU cache backed by ``cachetools.LRUCache``.

    Replaces repeated hand-rolled ``OrderedDict`` + ``threading.Lock`` +
    eviction loops across the codebase.  Optional *getsizeof* bounds retained
    bytes/chars instead of entry count.
    """

    def __init__(
        self,
        maxsize: int,
        *,
        getsizeof: Callable[[V], int] | None = None,
    ) -> None:
        self._maxsize = maxsize
        self._getsizeof = getsizeof
        # Eager: lazy ``_cache is None`` construction raced concurrent first
        # ``put``/``replace_where`` callers (check-then-act published two
        # caches; the loser's inserts were orphaned). One published instance
        # before the object escapes ``__init__`` needs no lock to publish.
        self._cache: LRUCache[K, V] = LRUCache(maxsize=maxsize, getsizeof=getsizeof)
        self.lock = threading.Lock()

    def get(self, key: K, default: V | None = None) -> V | None:
        """Cached value for *key*, or *default*; thread-safe."""
        with self.lock:
            try:
                return self._cache[key]
            except KeyError:
                return default

    def put(self, key: K, value: V) -> None:
        """Store *value*; silently drops when the size bound is exceeded."""
        with self.lock, contextlib.suppress(ValueError):
            self._cache[key] = value

    def clear(self) -> None:
        """Drop every entry; thread-safe."""
        with self.lock:
            self._cache.clear()

    def replace_where(self, key: K, value: V, predicate: Callable[[K], bool]) -> V:
        """Return existing *key* if present, else drop matching keys and store *value*."""
        with self.lock:
            cache = self._cache
            if key in cache:
                return cache[key]
            for old in [k for k in cache if predicate(k)]:
                cache.pop(old, None)
            with contextlib.suppress(ValueError):
                cache[key] = value
            return value


# ``(spelling, mtime_ns, size, ino, ctime_ns)`` -> resolved path.  The stat
# is from ``lstat``, so a content edit or a symlink retarget misses and
# resolves again.  That changed-final-component case is what header and
# source identity need.  Sized like the source-text memo: at 2048 a
# 5.5k-file tree evicted every entry before its next pass and re-resolved
# each source.
_RESOLVED_PATHS: BoundedLRU[tuple[str, int, int, int, int], Path] = BoundedLRU(
    _SOURCE_TEXT_MEMO_MAX
)


_CONCRETE_PATH_TYPE: type[Path] = type(Path())


def _resolve_posix_str(raw: str) -> str:
    """Resolve an absolute normalized POSIX path string using ``_RESOLVED_PATHS``."""
    try:
        st = os.lstat(raw)
    except OSError:
        return os.fspath(Path(raw).resolve())
    key = (raw, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    racy = is_racy_stat(st.st_mtime_ns)
    if not racy:
        hit = _RESOLVED_PATHS.get(key)
        if hit is not None:
            return os.fspath(hit)
    if (st.st_mode & 0o170000) != 0o120000:
        parent_str, _, name = raw.rpartition("/")
        if name and name not in {".", ".."}:
            if not parent_str:
                resolved_str = raw
            else:
                parent_res = _resolve_posix_str(parent_str)
                resolved_str = f"/{name}" if parent_res == "/" else f"{parent_res}/{name}"
            if not racy:
                _RESOLVED_PATHS.put(key, Path(resolved_str))
            return resolved_str
    resolved_obj = Path(raw).resolve()
    if not racy:
        _RESOLVED_PATHS.put(key, resolved_obj)
    return os.fspath(resolved_obj)


def resolved_path(path: Path) -> Path:
    """Return *path* resolved, memoized on its spelling and ``lstat`` identity.

    The key is ``(spelling, mtime_ns, size, ino, ctime_ns)``.  A relative
    spelling includes the current directory.  ``OSError`` from ``lstat``
    falls through to ``Path.resolve()`` and is not memoized.  The memo
    stores the resolved path, not file bytes: callers that need to notice a
    content edit still ``stat`` the result.

    Inside the racily-clean window the ``lstat`` identity can repeat for a
    different resolution (a same-size symlink retarget in one coarse tick,
    or a link whose mtime was restored): never serve or publish a hit
    there, the same rule the source-text memo applies — a stale resolved
    path would key source/header identity on the wrong file for the rest
    of the process.
    """
    if os.name == "posix" and type(path) is _CONCRETE_PATH_TYPE:
        raw = os.fspath(path)
        if raw.startswith("/") and "//" not in raw and (not raw.endswith("/") or len(raw) == 1):
            try:
                st = os.lstat(raw)
            except OSError:
                return path.resolve()
            key = (raw, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
            racy = is_racy_stat(st.st_mtime_ns)
            if not racy:
                hit = _RESOLVED_PATHS.get(key)
                if hit is not None:
                    return hit
            if (st.st_mode & 0o170000) != 0o120000:
                parent_str, _, name = raw.rpartition("/")
                if name and name not in {".", ".."}:
                    if not parent_str:
                        resolved_str = raw
                    else:
                        parent_res = _resolve_posix_str(parent_str)
                        resolved_str = f"/{name}" if parent_res == "/" else f"{parent_res}/{name}"
                    resolved = path if resolved_str == raw else Path(resolved_str)
                    if not racy:
                        _RESOLVED_PATHS.put(key, resolved)
                    return resolved
            resolved = path.resolve()
            if not racy:
                _RESOLVED_PATHS.put(key, resolved)
            return resolved
    try:
        st = path.lstat()
    except OSError:
        return path.resolve()
    spelling = str(path) if path.is_absolute() else f"{Path.cwd()}\0{path}"
    key = (spelling, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    racy = is_racy_stat(st.st_mtime_ns)
    if not racy:
        hit = _RESOLVED_PATHS.get(key)
        if hit is not None:
            return hit
    if (
        not stat.S_ISLNK(st.st_mode)
        and path.name
        and path.name not in (".", "..")
        and path.parent != path
    ):
        resolved = resolved_path(path.parent) / path.name
    else:
        resolved = path.resolve()
    if not racy:
        _RESOLVED_PATHS.put(key, resolved)
    return resolved


def path_identity(path: Path) -> dict[str, Any]:
    """Capture the resolved path and every raw symlink target in its chain."""
    from collections import deque

    path = path.absolute()
    remaining = deque(path.parts[1:])
    current = Path(path.anchor)
    links: list[tuple[str, str]] = []
    while remaining:
        part = remaining.popleft()
        if part == "..":
            current = current.parent
            continue
        candidate = current / part
        if candidate.is_symlink():
            target_text = os.readlink(candidate)  # ruff: ignore[os-readlink] -- symlink walk stays on os.path, not Path
            target = Path(target_text)
            links.append((str(candidate), target_text))
            if len(links) > 40:
                raise ValueError(f"{path}: symlink chain is too deep")
            if target.is_absolute():
                current = Path(target.anchor)
                remaining.extendleft(reversed(target.parts[1:]))
            else:
                remaining.extendleft(reversed(target.parts))
        else:
            current = candidate
    return {"resolved": str(path.resolve()), "links": links}


def path_is_relative_to(path: Path, other: Path) -> bool:
    """Whether *path* is *other* or a path under it.

    Compares ``parts`` instead of walking ``parents`` and building a path
    per ancestor; a verify of a few hundred sources asks this of every
    source directory, and the walk is the cost.  A caller passing a
    ``str`` gets *other* reinterpreted in *path*'s flavour, so its case
    rules apply; a caller passing a path of another flavour gets it
    converted first.  An empty *other* is ``.``: every relative path sits
    under it, and an absolute path does not.
    """
    if getattr(other, "parser", None) is not path.parser:
        other = path.with_segments(os.fspath(other))
    path_parts = path.parts
    other_parts = other.parts
    count = len(other_parts)
    if count == 0:
        return not path.anchor
    if len(path_parts) < count:
        return False
    head = path_parts[:count]
    if head == other_parts:
        return True
    fold = path.parser.normcase
    return all(fold(left) == fold(right) for left, right in zip(head, other_parts, strict=True))


def _memo_forget(memo_key: _SourceMemoKey) -> None:
    """Unlink *memo_key*'s path from the index, dropping an emptied entry."""
    keys = _SOURCE_TEXT_MEMO_BY_PATH.get(memo_key[0])
    if keys is not None:
        keys.discard(memo_key)
        if not keys:
            del _SOURCE_TEXT_MEMO_BY_PATH[memo_key[0]]


def _memo_cost(value: _SourceMemoValue) -> int:
    """Retained characters for one entry: text plus the raw bytes beside it."""
    return len(value[0]) + len(value[2])


def _memo_evict_oldest() -> None:
    """Drop the LRU tail, keeping the retained-byte count accurate."""
    global _SOURCE_TEXT_MEMO_BYTES
    oldest, value = _SOURCE_TEXT_MEMO.popitem(last=False)
    _SOURCE_TEXT_MEMO_BYTES -= _memo_cost(value)
    _memo_forget(oldest)


def _memo_drop(memo_key: _SourceMemoKey) -> None:
    """Remove one entry from the source text memo and its path index."""
    global _SOURCE_TEXT_MEMO_BYTES
    dropped = _SOURCE_TEXT_MEMO.pop(memo_key, None)
    if dropped is not None:
        _SOURCE_TEXT_MEMO_BYTES -= _memo_cost(dropped)
    _memo_forget(memo_key)


def _memo_store(memo_key: _SourceMemoKey, value: _SourceMemoValue) -> None:
    """Insert an entry, evicting the LRU tail until count and bytes fit."""
    global _SOURCE_TEXT_MEMO_BYTES
    if memo_key in _SOURCE_TEXT_MEMO:
        _SOURCE_TEXT_MEMO.move_to_end(memo_key)
        return
    cost = _memo_cost(value)
    while len(_SOURCE_TEXT_MEMO) >= _SOURCE_TEXT_MEMO_MAX and _SOURCE_TEXT_MEMO:
        _memo_evict_oldest()
    while _SOURCE_TEXT_MEMO_BYTES + cost > _SOURCE_TEXT_MEMO_MAX_BYTES and _SOURCE_TEXT_MEMO:
        _memo_evict_oldest()
    _SOURCE_TEXT_MEMO[memo_key] = value
    _SOURCE_TEXT_MEMO_BYTES += cost
    _SOURCE_TEXT_MEMO_BY_PATH.setdefault(memo_key[0], set()).add(memo_key)


#: Comment opener of the stamp line both generated headers carry.
_GENERATED_STAMP_PREFIX = "* Generated:"


_CONTAINER_RUNTIME_RE = re.compile(r"^[a-zA-Z0-9_\-\./\\:]+$")
DEFAULT_CONTAINER_RUNTIME = "docker"
#: Bare runtime names rebrew knows how to drive.  Anything else is a typo
#: (``dockre``, ``Podmam``) that would otherwise surface as a spawn failure
#: from deep inside a compile; a value carrying a path separator is passed
#: through as a path to a runtime binary instead of being name-checked.
CONTAINERD_SHIMS = {
    "edera": ("io.containerd.edera.v2", ""),
    "sbx": ("io.containerd.nerdbox.v1", "erofs"),
}
CONTAINER_RUNTIMES = ("docker", "podman", "nerdctl", *CONTAINERD_SHIMS)
COMPILER_EXECUTION_BACKENDS = ("docker", "podman", "unshare", "host", *CONTAINERD_SHIMS)
EXECUTION_BACKEND_ERROR = "compiler.execution_backend must be one of " + ", ".join(
    COMPILER_EXECUTION_BACKENDS
)


def join_under(root: str, text: str) -> str:
    """Join a path, treating a single leading foreign separator as relative.

    Host-absolute and drive-qualified paths keep their own location.
    """
    # A drive path is absolute on every host.  normpath does not see it as
    # one where the host separator is "/", and would glue it onto the root.
    if len(text) >= 2 and text[1] == ":":
        return os.path.normpath(text)
    foreign = "/" if os.sep == "\\" else "\\"
    if text.startswith(foreign) and not text.startswith(foreign * 2):
        return os.path.normpath(root.rstrip("/\\") + os.sep + text.lstrip("/\\"))
    # Path(root) / text keeps a foreign separator as a literal name, which is
    # the bug this helper replaces; os.path.join folds the host separator.
    return os.path.normpath(os.path.join(root, text))  # ruff: ignore[os-path-join] -- keep os.path join for symlink-safe roots


_LINK_OUT_RE = re.compile(r"/out:[^ ]+", re.IGNORECASE)
_LINK_PDB_RE = re.compile(r"/pdb:[^ ]+", re.IGNORECASE)
#: cmd.exe command separators/redirects that split a bare pasted argument
#: even without spaces.  ``%`` is deliberately absent: quoting does not stop
#: ``%VAR%`` expansion, and a lone ``%`` (no closing partner) is literal.
_CMD_METACHAR_RE = re.compile(r"[&|^<>]")


def link_command_template(command_text: str) -> str:
    """CMake ``link.txt`` text with ``/out:`` and ``/pdb:`` bound to scratch names.

    Shared by the BSS-calibration and link-sweep link finders so the two
    rewrites cannot drift: both match case-insensitively and append the
    ``{options}`` placeholder the caller substitutes with its probe flags.

    Brace fields other than the two substitution placeholders are refused:
    callers run ``template.format(out=..., options=...)`` on the result, and
    a field such as ``{0.__class__}`` (or a stray ``{}``) in a cloned
    project's ``build/`` tree would otherwise crash that format lookup.
    Doubled braces stay literal text through ``str.format``.
    """
    text = _LINK_OUT_RE.sub("/out:{out}", command_text)
    text = _LINK_PDB_RE.sub("/pdb:{out}.pdb", text)
    template = f"{text} {{options}}"
    fields = {name for _, name, _, _ in _StringFormatter().parse(template) if name is not None}
    if not fields <= {"out", "options"}:
        raise ValueError(
            "link command names unsupported placeholders: "
            + ", ".join(sorted(fields - {"out", "options"}))
            + " (only {out} and {options} are substituted; double literal braces)"
        )
    return template


def _host_absolute(text: str) -> bool:
    """True when *text* is absolute on this host, without building a ``Path``.

    POSIX absolute is a leading ``/``.  Windows absolute is a drive
    (``C:\\``, ``C:/``) or a UNC path (``\\\\server\\share``).  A relative
    spelling is neither, on either host.
    """
    if not text:
        return False
    if os.sep == "/":
        return text.startswith("/")
    return text.startswith("\\\\") or (len(text) >= 3 and text[1] == ":" and text[2] in "/\\")


def _is_absolute_runtime_path(runtime: str) -> bool:
    """True when *runtime* is an absolute path on any supported platform.

    Recognize both POSIX and Windows absolute spellings so config
    validation gives the same result on either platform.
    """
    if runtime.startswith("/"):
        return True
    if ("/" in runtime or "\\" in runtime) and (
        runtime.startswith("\\\\")
        or (len(runtime) >= 3 and runtime[1] == ":" and runtime[2] in "/\\")
    ):
        return True
    return Path(runtime).is_absolute()


def posix_rel_nfc(path_str: str, base_str: str) -> str:
    """POSIX-relative path of *path_str* under *base_str*, NFC-normalized.

    Uses :func:`posix_child` when *path_str* is under *base_str*; otherwise
    falls back to ``os.path.relpath``. Non-ASCII results are NFC-normalized so
    metadata keys match across NFD/NFC volumes.
    """
    child = posix_child(path_str, base_str)
    rel = (
        (child or ".")
        if child is not None
        else os.path.relpath(path_str, base_str).replace(os.sep, "/")
    )
    return rel if rel.isascii() else unicodedata.normalize("NFC", rel)


def posix_dir_prefix(res_parent: str, root_str: str, cache: dict[str, str]) -> str:
    """Cached ``rel/`` prefix for a resolved parent directory under *root_str*."""
    cached = cache.get(res_parent)
    if cached is not None:
        return cached
    rel = posix_rel_nfc(res_parent, root_str)
    prefix = "" if rel == "." else f"{rel}/"
    cache[res_parent] = prefix
    return prefix


def resolved_parent_str(path_str: str, dir_cache: dict[str, str]) -> tuple[str, str]:
    """Resolve *path_str*'s parent directory once per spelling, returning ``(resolved_parent, filename)``.

    Split on the host separator, resolve the parent through
    :func:`resolved_path` memoized in *dir_cache*, and return the basename
    unmodified: callers NFC-normalize the filename only when it is non-ASCII.
    An empty parent (a bare filename) resolves to ``""`` without a stat.
    """
    parent_str, _, fname = path_str.rpartition(os.sep)
    res_parent = dir_cache.get(parent_str)
    if res_parent is None:
        res_parent = os.fspath(resolved_path(Path(parent_str))) if parent_str else ""
        dir_cache[parent_str] = res_parent
    return res_parent, fname


def posix_child(text: str, root: str) -> str | None:
    """The part of *text* under *root*, or ``None`` when it is not a child.

    Accept absolute path spellings and return the descendant with forward
    slashes. An empty string means the paths name the same location.
    Without a direct prefix match, return None for the caller to resolve.
    """
    # Fast-path POSIX absolute paths (99.9% of calls in binding/todo loops);
    # non-slash paths fall through so Windows spellings and monkeypatched
    # ``_host_absolute`` behave identically.
    if os.sep == "/" and text.startswith("/") and root.startswith("/"):
        if text == root:
            return ""
        if not text.startswith(root):
            return None
        root_len = len(root)
        if root[-1] == "/":
            tail = text[root_len:]
        elif len(text) > root_len and text[root_len] == "/":
            tail = text[root_len + 1 :]
        else:
            return None
        return tail.replace("\\", "/") if "\\" in tail else tail
    # String test, not Path.is_absolute: this runs once per source in the
    # binding and todo loops, and building two Path objects per row was the
    # cost the slice exists to avoid.  A UNC path and a drive path count;
    # a relative spelling returns None and the caller walks.
    if not _host_absolute(text) or not _host_absolute(root):
        return None
    if text == root:
        return ""
    if os.name != "posix" and os.path.normcase(text) == os.path.normcase(root):
        return ""
    # Slice the original spelling only.  normcase can change length (macOS
    # NFD), so a folded prefix match would cut the child at the wrong
    # offset, and a case-only difference falls through to the walk.
    # The separator is the one the path uses, not the host's: a Windows path
    # compared on a POSIX host (a config exported elsewhere, a test) still
    # slices, and the child comes back with forward slashes either way.
    if not text.startswith(root):
        return None
    root_len = len(root)
    if root.endswith(("/", "\\")):
        tail = text[root_len:]
    elif len(text) > root_len and text[root_len] in ("/", "\\"):
        tail = text[root_len + 1 :]
    else:
        return None
    return tail.replace("\\", "/") if "\\" in tail else tail


def xdg_cache_home() -> Path:
    """Find the user cache directory, ignoring relative environment settings.

    Prefer XDG_CACHE_HOME, then the Windows convention LOCALAPPDATA, then
    ~/.cache. Raise OSError if the account has no home directory.
    """
    xdg = Path(os.environ.get("XDG_CACHE_HOME", "").strip())
    if xdg.is_absolute():
        return xdg
    local_appdata = Path(os.environ.get("LOCALAPPDATA", "").strip())
    if local_appdata.is_absolute():
        return local_appdata
    with contextlib.suppress(RuntimeError):
        return Path.home() / ".cache"
    raise OSError(
        "no home directory to resolve ~/.cache from: set XDG_CACHE_HOME to an absolute path"
    )


def container_backend(runtime: str | None = None) -> str:
    """Resolve the selected backend before mapping it to its frontend.

    Configurable via ``REBREW_CONTAINER_RUNTIME`` so podman (crun-backed,
    daemonless) or nerdctl can be used instead of dockerd — same knob the Go
    port honors.  Defaults to ``docker``.  Empty / whitespace-only values
    are treated as unset (``os.environ.get`` alone would return ``""`` and
    break every ``docker``/``podman`` invocation).  A bare name outside
    :data:`CONTAINER_RUNTIMES` raises here rather than at exec time.

    Pass *runtime* to validate a candidate value without reading (or writing)
    the process environment; ``rebrew.config.env_knob_errors`` uses that to
    report a mistyped variable through ``rebrew cfg effective``.

    Raises :class:`rebrew.errors.ConfigError`, which is also a ``ValueError``:
    the compile call sites do not guard this call, so a bare ``ValueError``
    escaped as a traceback from the middle of a build instead of the CLI's
    error message.
    """

    if runtime is None:
        runtime = os.environ.get("REBREW_CONTAINER_RUNTIME", DEFAULT_CONTAINER_RUNTIME)
    runtime = runtime.strip() or DEFAULT_CONTAINER_RUNTIME
    if not _CONTAINER_RUNTIME_RE.fullmatch(runtime):
        raise ConfigError(f"REBREW_CONTAINER_RUNTIME={runtime!r} contains invalid characters")
    if "/" in runtime or "\\" in runtime:
        # A path must be absolute: a relative value like ./evil resolves
        # against the project cwd and lets a cloned tree redirect every
        # container run to a binary it ships.
        if not _is_absolute_runtime_path(runtime):
            raise ConfigError(
                f"REBREW_CONTAINER_RUNTIME={runtime!r} must be an absolute path "
                "or one of " + ", ".join(CONTAINER_RUNTIMES)
            )
    elif runtime not in CONTAINER_RUNTIMES:
        raise ConfigError(
            f"REBREW_CONTAINER_RUNTIME={runtime!r} is not a known container runtime "
            f"({', '.join(CONTAINER_RUNTIMES)}); set a path to the binary to use another one"
        )
    return runtime


def container_runtime(runtime: str | None = None) -> str:
    """Return the local container frontend executable for the selected backend."""
    backend = container_backend(runtime)
    return "nerdctl" if backend in CONTAINERD_SHIMS else backend


def container_oci_runtime(runtime: str | None = None) -> str:
    """Return the optional OCI runtime name passed to the container frontend."""
    if runtime is None:
        runtime = os.environ.get("REBREW_OCI_RUNTIME", "")
    runtime = runtime.strip()
    if runtime and not _RUNTIME_NAME_RE.fullmatch(runtime):
        raise ConfigError("REBREW_OCI_RUNTIME must be a runtime name registered with the frontend")
    return runtime


def find_install_tool(rel: str | Path) -> Path | None:
    """Resolve *rel* (a project-relative ``tools/...`` path) against the
    rebrew install's own vendored tree, or None when absent.

    Used by the config/compile layers so vendored toolchains (MSVC, Watcom,
    Delphi, diec) resolve out of the box; a project-local ``tools/`` symlink
    (via ``rebrew init --link-tools-from``) still takes precedence because
    callers check the project path first.
    """
    if SOURCE_CHECKOUT is None:
        return None
    p = SOURCE_CHECKOUT / rel
    return p if p.exists() else None


#: Stat-fingerprint memo for :func:`sha256_file`: batch callers hash the
#: same target binary once per record (type-metadata, native-identity),
#: re-reading megabytes per row. Keyed on ``(ino, mtime_ns, ctime_ns, size)``
#: like the TOML memo; inside the racily-clean window (:func:`is_racy_stat`)
#: a hit is never trusted (the file is re-hashed), so a same-size rewrite
#: sharing the fingerprint cannot serve stale bytes. Non-racy hits are
#: trusted without re-reading. Bounded, oldest-first eviction so a
#: long-lived process cannot grow it without limit.
_SHA256_FILE_CACHE_MAX = 64
_SHA256_FILE_CACHE_LOCK = threading.Lock()
_SHA256_FILE_CACHE: OrderedDict[Path, tuple[tuple[int, int, int, int], str]] = OrderedDict()


def sha256_file(path: Path, *, _st: os.stat_result | None = None) -> str:
    """Streamed SHA-256 hex digest of *path*'s bytes.

    Stat-keyed memo: repeat hashes of an unchanged file (the target binary
    is hashed once per type record / native-identity row) return the memo
    without re-reading, except inside the racily-clean window where the
    digest is recomputed and compared. A rewrite (new inode or changed
    stat) misses. Unreadable paths raise ``OSError`` as before and are
    never memoized.

    *_st* is the caller's already-taken stat of *path* (a fingerprint walk
    that must stat each input exactly once passes it instead of re-statting
    here); the memo is trusted/published only when that stat is not racy.
    """
    st: os.stat_result | None = _st
    if st is None:
        try:
            st = path.stat()
        except OSError:
            st = None
    fingerprint: tuple[int, int, int, int] | None = None
    if st is not None:
        fingerprint = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
        with _SHA256_FILE_CACHE_LOCK:
            hit = _SHA256_FILE_CACHE.get(path)
            if hit is not None and hit[0] != fingerprint:
                del _SHA256_FILE_CACHE[path]
                hit = None
        # Freshness is judged on the later of mtime/ctime: a same-size
        # rewrite that restores an aged mtime still bumps ctime to now, and
        # on a coarse-tick filesystem that ctime can equal the publish-time
        # ctime, so the (ino, mtime, ctime, size) key alone cannot tell the
        # bytes apart. Callers that age mtime with ``os.utime`` publish
        # nothing (ctime stays fresh) and re-hash — correct, if slower.
        if hit is not None and not is_racy_stat(max(fingerprint[1], fingerprint[2])):
            with _SHA256_FILE_CACHE_LOCK:
                # LRU refresh: keep hot binaries resident under churn.
                if _SHA256_FILE_CACHE.get(path) is hit:
                    _SHA256_FILE_CACHE.move_to_end(path)
            return hit[1]
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    if fingerprint is not None:
        # Publish only when the file still carries the fingerprint we
        # hashed (a concurrent rewrite must not pin stale bytes), and
        # never publish inside the racy window.
        try:
            after = path.stat() if _st is None else _st
        except OSError:
            after = None
        if (
            after is not None
            and (after.st_ino, after.st_mtime_ns, after.st_ctime_ns, after.st_size) == fingerprint
            and not is_racy_stat(max(fingerprint[1], fingerprint[2]))
        ):
            with _SHA256_FILE_CACHE_LOCK:
                peer = _SHA256_FILE_CACHE.get(path)
                if peer is None or peer[0] == fingerprint:
                    if (
                        len(_SHA256_FILE_CACHE) >= _SHA256_FILE_CACHE_MAX
                        and path not in _SHA256_FILE_CACHE
                    ):
                        _SHA256_FILE_CACHE.popitem(last=False)
                    _SHA256_FILE_CACHE[path] = (fingerprint, digest)
    return digest


def sha256_file_or_none(path: Path, *, _st: os.stat_result | None = None) -> str | None:
    """Streamed SHA-256 hex digest of *path*, or ``None`` when unreadable.

    Stamp-keyed caches add this digest only for racy-stat files, where an
    equal-size rewrite inside one stat tick must not read as unchanged.
    """
    try:
        return sha256_file(path, _st=_st)
    except OSError:
        return None


def source_stamp(path: Path) -> list[int] | None:
    """Stat fingerprint ``[mtime_ns, size, ino, ctime_ns]`` for *path*, or ``None``."""
    try:
        stat = path.stat()
    except OSError:
        return None
    return [stat.st_mtime_ns, stat.st_size, stat.st_ino, stat.st_ctime_ns]


def files_equal(left: Path, right: Path) -> bool:
    """Whether two files hold identical bytes, without loading either whole.

    Size first (one stat each, the common unequal case), then chunked
    compare: a whole-image ``read_bytes() == read_bytes()`` pins two full
    copies in memory to answer a yes/no question.  Raises ``OSError`` like
    the reads it replaces; callers that probe existence check first.
    """
    left_stat = left.stat()
    if left == right:
        return True
    if left_stat.st_size != right.stat().st_size:
        return False
    with left.open("rb") as a, right.open("rb") as b:
        while True:
            ca, cb = a.read(1024 * 1024), b.read(1024 * 1024)
            if ca != cb:
                return False
            if not ca:
                return True


def md5_file(path: Path) -> str:
    """MD5 hex digest of a file, matching BinSync's ``binary_hash``.

    IDA (``retrieve_input_file_md5().hex()``), Ghidra (``executableMD5``),
    Binary Ninja (``md5(bv.file.raw)``), and declib's file loader all hash the
    raw binary bytes, so this reproduces the value a BinSync state dir stores.
    """
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, lambda: hashlib.md5(usedforsecurity=False)).hexdigest()


# Try UTF-8, plausible Shift-JIS, and CP1252 before the Latin-1 fallback.
# Latin-1 preserves every byte, including bytes undefined in CP1252.
_SOURCE_ENCODINGS = ("utf-8", "shift_jis", "cp1252")

#: UTF-16/32 BOMs a Windows editor (Notepad) writes: FF FE / FE FF (UTF-16)
#: and their four-byte UTF-32 forms.  Checked longest-first so the UTF-32
#: LE BOM is not read as UTF-16 LE plus a NUL.  Without this a UTF-16
#: source falls through to cp1252 — NULs and mojibake that round-trip
#: byte-for-byte but hide every marker, anchor and function signature.
_UTF_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"),
    (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"),
    (codecs.BOM_UTF16_BE, "utf-16"),
)


#: Japanese ranges a Shift-JIS decode can yield, including half-width
#: katakana (U+FF61–U+FF9F, from single bytes 0xA1–0xDF), checked in C by
#: the regex engine instead of a per-character Python scan: this ran over
#: every non-UTF-8 file read, so a copy with no Japanese paid a full scan.
@functools.lru_cache(maxsize=1)
def _shift_jis_mark_re() -> re.Pattern[str]:
    return re.compile(r"[぀-ヿ一-鿿豈-﫿＀-￯。、〜「」]")


def _looks_shift_jis(text: str) -> bool:
    """Check for characters consistent with Japanese after a Shift-JIS decode.

    Some byte pairs decode as both Shift-JIS and CP1252. This heuristic
    favors Shift-JIS when the decoded text contains Japanese script,
    punctuation, or width forms.
    """
    return _shift_jis_mark_re().search(text) is not None


@functools.lru_cache(maxsize=1)
def _cp932_nec_regexes() -> tuple[re.Pattern[bytes], re.Pattern[str]]:
    return (
        re.compile(rb"[\x87-\x9f][\x40-\x7e\x80-\xfc]"),
        re.compile(r"[①-⓿Ⅰ-ⅿ㌀-㍿㈀-㏿]"),
    )


def _maybe_cp932_nec(data: bytes) -> str | None:
    """``"cp932"`` when *data* decodes to an NEC special, else None."""
    leader_re, special_re = _cp932_nec_regexes()
    if leader_re.search(data) is None:
        return None
    try:
        decoded932 = data.decode("cp932")
    except UnicodeDecodeError:
        return None
    return "cp932" if special_re.search(decoded932) else None


def _decodes_strictly(data: bytes, encoding: str) -> bool:
    """True when *data* decodes strictly under *encoding*."""
    try:
        data.decode(encoding)
    except UnicodeDecodeError:
        return False
    return True


@functools.lru_cache(maxsize=1)
def _cp1252_undefined_re() -> re.Pattern[bytes]:
    return re.compile(rb"[\x81\x8d\x8f\x90\x9d]")


def detect_source_encoding(data: bytes) -> str:
    """Return the encoding *data* is in: UTF-8 when it decodes cleanly,
    otherwise Shift-JIS, else CP1252, else Latin-1.

    Reading a legacy-encoded source as UTF-8 with ``errors="replace"`` and
    writing it back permanently replaces every non-ASCII byte with U+FFFD;
    detecting the real encoding on read lets write-backs round-trip
    byte-for-byte.  Ordering note: cp1252 is tried last; shift_jis is
    stricter and catches Japanese sources first, but only once
    :func:`_looks_shift_jis` confirms the decoded text is actually Japanese.

    A UTF-8 BOM answers ``utf-8-sig`` rather than ``utf-8``: plain UTF-8
    keeps U+FEFF as the text's first character, which hides a leading
    ``/* ADDRESS: ... */`` anchor from the line-anchored parser, while
    ``utf-8-sig`` strips it on read and re-emits it on write-back.

    A UTF-16/32 BOM answers ``utf-16``/``utf-32`` (the BOM selects the
    byte order on read and is re-emitted on write-back; a big-endian
    file re-encodes little-endian, same text) when the payload decodes
    strictly under it; a corrupt payload falls through like the UTF-8
    case, so no later strict decode can crash on the returned name.
    """
    # ASCII is valid UTF-8 and carries no BOM: skip the full decode the
    # loop below would spend only to return "utf-8" (the same fast path
    # signature/struct parsers take before calling here).
    if data.isascii():
        return "utf-8"
    for bom, enc in _UTF_BOMS:
        if data.startswith(bom):
            try:
                data.decode(enc)
            except UnicodeDecodeError:
                break
            else:
                return enc
    if data.startswith(codecs.BOM_UTF8):
        try:
            data.decode("utf-8-sig")
        except UnicodeDecodeError:
            pass
        else:
            return "utf-8-sig"
        # BOM + legacy bytes: fall through on the payload so a strict
        # decode under the detected encoding cannot crash. Decoding the
        # full bytes under that encoding reads the BOM as its legacy
        # glyphs, which encode back to the same BOM bytes on write-back.
        # The payload-only detection must therefore be re-checked
        # against the full bytes: EF BB BF is not a valid Shift-JIS
        # lead sequence, so a Japanese payload detected on the stripped
        # bytes would still crash a strict decode of the file. Only an
        # encoding that decodes the full bytes may be returned; cp1252
        # and latin-1 accept every file whose payload only they accept,
        # unless an undefined cp1252 byte forces latin-1 below.
        payload = data[len(codecs.BOM_UTF8) :]
        for enc in _SOURCE_ENCODINGS:
            try:
                decoded = payload.decode(enc)
            except UnicodeDecodeError:
                continue
            if enc == "shift_jis" and not _looks_shift_jis(decoded):
                continue
            if enc == "cp1252":
                nec = _maybe_cp932_nec(payload)
                if nec is not None:
                    if _decodes_strictly(data, nec):
                        return nec
                    continue
            if _decodes_strictly(data, enc):
                return enc
        if _cp1252_undefined_re().search(payload) is None:
            return "cp1252"
        return "latin-1"
    for enc in _SOURCE_ENCODINGS:
        try:
            decoded = data.decode(enc)
        except UnicodeDecodeError:
            continue
        if enc == "shift_jis" and not _looks_shift_jis(decoded):
            continue
        if enc == "cp1252":
            # NEC-special bytes only cp932 decodes; a cp932 decode
            # yielding one outranks cp1252 mojibake for the same bytes.
            nec = _maybe_cp932_nec(data)
            if nec is not None:
                return nec
        return enc
    # Only a CP1252 undefined byte (0x81, 0x8D, 0x8F, 0x90, 0x9D) gets here.
    # Latin-1 maps every byte to one code point, so the write-back encodes to
    # the same bytes; a cp1252 decode would yield U+FFFD, which cp1252 cannot
    # encode (write-back raises UnicodeEncodeError).  0x80-0x9F then read as
    # C1 controls instead of CP1252 glyphs.
    return "latin-1"


def split_source_lines(text: str, *, keepends: bool = False) -> list[str]:
    """*text* split into lines on ``\\n`` only, terminators dropped.

    ``str.splitlines`` also breaks on VT, FF, NEL (U+0085), LS (U+2028) and
    PS (U+2029).  Those code points are legal inside a C string literal and a
    C comment — text pasted from a web page or a spreadsheet carries them —
    and :func:`read_source_text` hands back a UTF-8 source with them intact,
    so a write-back that joins the result with ``"\\n"`` turns each of them
    into a newline and corrupts the file.  Only ``\\n`` ends a line in C
    source.

    Trailing-newline handling matches ``splitlines``: a final ``"\\n"``
    produces no empty last element, so ``"\\n".join(split_source_lines(t))``
    plus that terminator reproduces a ``\\n``-only file byte for byte.

    *keepends* returns each line with its own ``"\\n"`` (a CRLF line keeps its
    ``"\\r"``) for an edit path that splices a line in and rejoins with
    ``"".join``, where the terminator has to survive the round trip.
    """
    if keepends:
        # C-speed split on "\n" only (splitlines would also break on
        # VT/FF/NEL/LS/PS); re-attach the terminator each piece lost.
        parts = text.split("\n")
        trailing_newline = bool(parts) and not parts[-1]
        if trailing_newline:
            parts.pop()
        if not parts:
            return []
        lines = [part + "\n" for part in parts]
        if not trailing_newline:
            lines[-1] = parts[-1]
        return lines
    lines = text.split("\n")
    if lines and not lines[-1]:
        lines.pop()
    return lines


def join_source_lines(original: str, lines: list[str]) -> str:
    """*lines* joined with ``\\n``, keeping *original*'s trailing newline.

    The pair for :func:`split_source_lines`.  A writer that always appends
    ``"\\n"`` adds a terminator to a file that had none, which shows up as
    unrelated churn in every later diff.
    """
    text = "\n".join(lines)
    return text + "\n" if original.endswith("\n") else text


def binary_fingerprint(binary: str | Path) -> str:
    """``mtime_ns:size:ino:ctime_ns`` for *binary*, or ``""`` when unreadable.

    The one cheap change detector the analysis caches key on: a recompile
    that rewrites the file changes mtime or inode even when the bytes are
    identical, and a copy of the same bytes gets its own inode.  Change time
    catches an in-place rewrite whose mtime was restored (``touch -r``, a
    build that preserves timestamps): mtime, size and inode stay put, but
    the bytes are not the ones the cached analysis describes.  A fresh
    binary may sit on a coarse stat tick where even ctime cannot separate
    the rewrite from the original, so its content hash joins the
    fingerprint while it is fresh; outside the window the stat identity
    alone decides (a fingerprint minted fresh differs from its aged form,
    which is a miss, never a wrong hit).
    """
    path = Path(binary)
    try:
        st = path.stat()
    except OSError:
        return ""
    fingerprint = f"{st.st_mtime_ns}:{st.st_size}:{st.st_ino}:{st.st_ctime_ns}"
    if is_racy_stat(st.st_mtime_ns):
        try:
            fingerprint += f":{sha256_file(path)}"
        except OSError as exc:
            # No hash suffix would read exactly like an aged fingerprint,
            # so a same-tick rewrite could hit a cache minted for other
            # bytes. The marker keeps the key distinct (metadata rule).
            logger.debug("binary fingerprint: cannot hash %s: %s", path, exc)
            fingerprint += ":unreadable"
    return fingerprint


def last_change_ns(st: os.stat_result) -> int:
    """Latest change instant in *st*: the later of ``mtime_ns`` and ``ctime_ns``.

    A freshness check that compares only mtimes misses an in-place rewrite
    whose mtime was restored (``cp -p``, ``git checkout`` of a restored file,
    a build that preserves timestamps) even though its bytes changed.  On
    Windows ``ctime`` is the creation instant, so the maximum stays mtime.
    """
    return max(st.st_mtime_ns, st.st_ctime_ns)


def stat_identity(path: Path) -> tuple[int, int, int, int]:
    """``(mtime_ns, ctime_ns, size, ino)`` for *path*, all 0 when unreadable."""
    try:
        st = path.stat()
    except OSError:
        return (0, 0, 0, 0)
    return (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)


def read_compile_source(filepath: Path) -> str:
    """Read *filepath* for a compile/GA round-trip (lossless byte identity).

    Uses ``utf-8`` + ``surrogateescape`` so a cp1252/Shift-JIS source keeps
    every on-disk byte as a code point that
    ``Path.write_text(..., errors="surrogateescape")`` can write back
    unchanged.  :func:`read_source_text` is for annotation/edit paths that
    need a real Unicode decode (and must pass the detected encoding on
    write-back); feeding its output into a UTF-8-only compile staging
    rewrite turns ``Caf\\xe9`` into UTF-8 ``Caf\\xc3\\xa9`` and breaks
    byte-identical string literals under MSVC.  ``newline=""`` disables
    universal-newline translation, so a CRLF source keeps its CR bytes on
    Windows (where the default would collapse them to LF and a later
    write-back would silently change line endings).
    """
    return filepath.read_text(encoding="utf-8", errors="surrogateescape", newline="")


def source_newline(text: str) -> str:
    """The line ending *text* uses, for text spliced into it.

    The first terminator decides, so a file whose head is LF and tail is CRLF
    (already mixed) is treated as the LF file it mostly is.  Written lines
    must use the result: a hardcoded ``"\\n"`` separator leaves a CRLF source
    with one LF-terminated line, and the next read/rewrite propagates the
    mixture through the whole file.
    """
    idx = text.find("\n")
    if idx > 0 and text[idx - 1] == "\r":
        return "\r\n"
    return "\n"


def read_source_text(filepath: Path) -> tuple[str, str]:
    """Read *filepath* tolerantly, returning ``(text, detected_encoding)``.

    Pass the returned encoding to :func:`atomic_write_text` when writing the
    file back so legacy-encoded sources are not corrupted by a UTF-8 write.
    A source with an undefined CP1252 byte (0x81/0x8D/0x8F/0x90/0x9D) that is
    not Shift-JIS either reads as Latin-1, so it still round-trips.

    Bounded path+mtime memo: verify/test/catalog often re-scan the same
    tree several times per run (prepare_entries, build_name_to_va,
    scan_globals).  A content-digest parse memo still re-reads every file;
    this layer skips the syscall+decode when the inode metadata is unchanged.
    """
    resolved_str = ""
    st: os.stat_result | None = None
    racy = False
    if os.name == "posix" and type(filepath) is _CONCRETE_PATH_TYPE:
        raw = os.fspath(filepath)
        if raw.startswith("/") and "//" not in raw and (not raw.endswith("/") or len(raw) == 1):
            try:
                st_l = os.lstat(raw)
            except OSError:
                data = filepath.read_bytes()
                if data.isascii():
                    return data.decode("utf-8"), "utf-8"
                encoding = detect_source_encoding(data)
                return data.decode(encoding, errors="replace"), encoding
            if (st_l.st_mode & 0o170000) != 0o120000:
                lkey = (raw, st_l.st_mtime_ns, st_l.st_size, st_l.st_ino, st_l.st_ctime_ns)
                racy = is_racy_stat(st_l.st_mtime_ns)
                if not racy:
                    hit_path = _RESOLVED_PATHS.get(lkey)
                    if hit_path is not None:
                        resolved = hit_path
                        resolved_str = os.fspath(hit_path)
                        st = st_l
                if st is None:
                    parent_str, _, name = raw.rpartition("/")
                    if name and name not in {".", ".."}:
                        if not parent_str:
                            resolved_str = raw
                        else:
                            parent_res = _resolve_posix_str(parent_str)
                            resolved_str = (
                                f"/{name}" if parent_res == "/" else f"{parent_res}/{name}"
                            )
                        resolved = filepath if resolved_str == raw else Path(resolved_str)
                        if not racy:
                            _RESOLVED_PATHS.put(lkey, resolved)
                        st = st_l
    if st is None:
        resolved = resolved_path(filepath)
        resolved_str = os.fspath(resolved)
        try:
            st = resolved.stat()
        except OSError:
            # Fall through to a direct read so the caller's OSError path matches
            # the pre-cache behaviour (missing file, permission, etc.).
            data = filepath.read_bytes()
            if data.isascii():
                return data.decode("utf-8"), "utf-8"
            encoding = detect_source_encoding(data)
            return data.decode(encoding, errors="replace"), encoding
        # A fresh file may sit on a coarse stat tick: an equal-size rewrite then
        # shares this key while its bytes differ, so no memo entry is trusted
        # inside the window (git's racily-clean rule) and none is published
        # under a fresh stat either — the next call re-reads until the file
        # ages out.  Outside the window the stat key is trusted, as before.
        racy = is_racy_stat(st.st_mtime_ns)
    memo_key = (resolved_str, st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    if racy:
        with _SOURCE_TEXT_MEMO_LOCK:
            stale = _SOURCE_TEXT_MEMO.get(memo_key)
            if stale is not None:
                _memo_drop(memo_key)
    else:
        with _SOURCE_TEXT_MEMO_LOCK:
            hit = _SOURCE_TEXT_MEMO.get(memo_key)
            if hit is not None:
                # Refresh LRU order: move-to-end so hot sources stay.
                _SOURCE_TEXT_MEMO.move_to_end(memo_key)
                return hit[0], hit[1]
    data = resolved.read_bytes()
    if data.isascii():
        encoding = "utf-8"
        text = data.decode("utf-8")
    else:
        encoding = detect_source_encoding(data)
        text = data.decode(encoding, errors="replace")
    if not racy:
        with _SOURCE_TEXT_MEMO_LOCK:
            _memo_store(memo_key, (text, encoding, data))
    return text, encoding


def clear_source_text_memo() -> None:
    """Drop every cached source body and its path index.

    The resolved-path memo is keyed on ``lstat`` identity and holds paths, not
    bodies, so it cannot serve a stale source after an edit; ``resolved_path``
    keeps its own bound.
    """
    global _SOURCE_TEXT_MEMO_BYTES
    with _SOURCE_TEXT_MEMO_LOCK:
        _SOURCE_TEXT_MEMO.clear()
        _SOURCE_TEXT_MEMO_BYTES = 0
        _SOURCE_TEXT_MEMO_BY_PATH.clear()


def cached_source_bytes(
    filepath: Path, mtime_ns: int, size: int, ino: int, ctime_ns: int
) -> bytes | None:
    """File bytes just read by :func:`read_source_text`, or ``None``."""
    return cached_resolved_source_bytes(str(resolved_path(filepath)), mtime_ns, size, ino, ctime_ns)


def cached_resolved_source_bytes(
    path: str, mtime_ns: int, size: int, ino: int, ctime_ns: int
) -> bytes | None:
    """Read memoized source bytes for a path the caller already resolved.

    A fresh *mtime_ns* may sit on a coarse stat tick, where the identity
    hides an equal-size rewrite. Drop the entry so the caller re-reads.
    """
    key = (path, mtime_ns, size, ino, ctime_ns)
    if is_racy_stat(mtime_ns):
        with _SOURCE_TEXT_MEMO_LOCK:
            _memo_drop(key)
        return None
    # The immutable bytes remain valid after releasing the memo lock.
    with _SOURCE_TEXT_MEMO_LOCK:
        hit = _SOURCE_TEXT_MEMO.get(key)
        return hit[2] if hit is not None else None


def read_source_bytes_text(path: Path) -> tuple[bytes, str, str]:
    """One read -> ``(raw_bytes, text, encoding)`` for race guards needing both.

    Decodes strictly with the detected encoding; on UTF-8 this equals
    :func:`read_source_text`.  Publishes the same memo entry
    ``read_source_text`` would (unless racily clean), so a following
    ``read_source_text``/``read_source_bindings`` reuses it instead of
    re-reading.  Callers use it where a second ``read_bytes`` plus a lossy
    re-decode of the same file would otherwise be needed.
    """
    raw = path.read_bytes()
    if raw.isascii():
        # ASCII decodes identically under UTF-8: one decode serves both
        # the detection pass and the text (see detect_source_encoding).
        encoding, text = "utf-8", raw.decode("utf-8")
    else:
        encoding = detect_source_encoding(raw)
        text = (
            raw.decode(encoding, errors="replace") if encoding != "utf-8" else raw.decode(encoding)
        )
    resolved = resolved_path(path)
    try:
        st = resolved.stat()
    except OSError:
        return raw, text, encoding
    if not is_racy_stat(st.st_mtime_ns):
        key = (str(resolved), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
        with _SOURCE_TEXT_MEMO_LOCK:
            _memo_store(key, (text, encoding, raw))
    return raw, text, encoding


def read_toml_text(path: Path) -> str:
    """Read a TOML file as text, tolerating a leading UTF-8 BOM.

    Windows editors (Notepad, some IDEs) write ``EF BB BF``; decoding with
    plain ``utf-8`` leaves U+FEFF as the first character, and both
    ``tomllib`` and ``tomlkit`` then reject the file.  ``utf-8-sig`` strips
    the BOM so a BOM-prefixed ``rebrew-project.toml`` still loads.

    ``newline=""`` keeps a CRLF file's CRs: round-trip writers re-emit the
    text they parsed, and a universal-newline read rewrote a CRLF store as
    LF on the next edit (callers that compare against a freshly rendered
    LF canonical text rely on the same distinction; see
    :meth:`rebrew.metadata.files.TomlStore.text`).
    """
    return path.read_text(encoding="utf-8-sig", newline="")


#: Characters allowed in a bare TOML key; anything else must be quoted.
BARE_TOML_KEY_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-")

#: Every surrogate code point, for the :func:`toml_safe` membership test.
_SURROGATE_CHARS = frozenset(chr(code) for code in range(0xD800, 0xE000))
#: What a surrogate becomes in stored text (see :func:`toml_safe`).
_REPLACEMENT_CHAR = "�"
#: ``str.translate`` table replacing every surrogate with U+FFFD, and the
#: probe that finds one in C instead of a per-character Python membership
#: test over the whole string (metadata values are mostly clean).
_SURROGATE_TABLE = {ord(ch): _REPLACEMENT_CHAR for ch in _SURROGATE_CHARS}
_SURROGATE_SEARCH = re.compile(r"[\ud800-\udfff]")
#: ``toml_safe`` string work in one ``translate`` pass: C0 controls other
#: than tab/newline (CR included) drop, surrogates become U+FFFD. One C
#: pass replaces the per-character Python loop over every metadata string.
_TOML_UNSAFE_TABLE: dict[int, str | None] = {
    code: None for code in range(0x20) if code not in (ord("\t"), ord("\n"))
}
_TOML_UNSAFE_TABLE.update(_SURROGATE_TABLE)


def replace_lone_surrogates(value: str) -> str:
    """*value* with every surrogate code point replaced by U+FFFD.

    Strict UTF-8 encoders (``msgspec.json.encode``, ``str.encode("utf-8")``)
    refuse lone surrogates, which ``surrogateescape`` disk names and legacy
    source reads carry for bytes that are not valid UTF-8.  Replacing (not
    dropping) keeps the byte's position, matching :func:`toml_safe`.  ASCII
    text is unchanged and needs no scan.
    """
    if value.isascii() or _SURROGATE_SEARCH.search(value) is None:
        return value
    return value.translate(_SURROGATE_TABLE)


def toml_safe(value: Any) -> Any:
    """Strip control characters from strings before TOML serialization.

    Walk tables and arrays too: locals/comments contain nested strings.
    Sanitization must not merge distinct table keys; a collision raises
    before the owning writer replaces the store.

    tomlkit>=0.15 emits some controls (e.g. ESC) as ``\\e``, which is
    not valid TOML and fails the next parse — a Ghidra comment or note
    carrying one would corrupt the whole metadata file, key or value.  This
    runs on both: :func:`rebrew.metadata.document.build_metadata_doc` sends every
    qualified key through it too, because a target name carrying a control
    character writes a key no reader can parse back.  Tab/newline survive
    (valid TOML escapes); other C0 controls are dropped.  C1 controls
    (U+0080-U+009F) survive too: TOML does not forbid them, and tomllib
    reads them back unchanged.

    A surrogate is replaced with U+FFFD, not dropped.  A legacy cp1252 or
    Shift-JIS source read by :func:`read_compile_source` yields lone
    surrogates (U+DC80-U+DCFF) for bytes that are not valid UTF-8, and a
    symbol name, Ghidra comment, or note copied out of one carries them here.
    tomlkit writes such a code point through as itself rather than escaping it,
    so the value reaches ``atomic_write_locked`` unchanged and its ``utf-8``
    encode raises ``UnicodeEncodeError`` — the whole write aborts and the
    field is lost with it.  Dropping the character instead would make
    ``"Café"`` and ``"Cafe"`` the same stored note; U+FFFD keeps the
    position of the byte that was there.
    """
    if isinstance(value, dict):
        safe: dict[Any, Any] = {}
        for key, item in value.items():
            clean_key = toml_safe(key)
            if clean_key in safe:
                raise ValueError(f"TOML keys collide after sanitization: {key!r}")
            safe[clean_key] = toml_safe(item)
        return safe
    if isinstance(value, (list, tuple)):
        return [toml_safe(item) for item in value]
    if not isinstance(value, str):
        return value
    return value.translate(_TOML_UNSAFE_TABLE)


def load_tomllib(path: Path) -> dict[str, Any]:
    """Parse *path* with :mod:`tomllib`, tolerating a UTF-8 BOM.

    Prefer this over ``tomllib.load`` on a binary handle: CPython's tomllib
    does not strip a BOM from bytes either, so ``open(..., \"rb\")`` alone
    still fails on Notepad-saved configs.
    """
    return _load_tomllib_cached(path)


#: Stat-fingerprint memo for :func:`load_tomllib`: ``load_config`` re-reads
#: ``rebrew-project.toml`` once per target (plus again from its own validate
#: helpers), so a multi-target run parsed the same file N+1 times.  Keyed on
#: ``(ino, mtime_ns, ctime_ns, size)`` like the metadata-doc cache, so an
#: atomic-rename rewrite (new inode) or any in-place edit (ctime/size change)
#: misses.  Inside the racily-clean window (:func:`is_racy_stat`) a same-size
#: rewrite can share the fingerprint, so the hit is validated against a
#: content hash of the bytes the parse came from (same rule as
#: ``metadata_fingerprint``).  Bounded FIFO like that cache.
_TOML_CACHE_MAX = 64
_TOML_CACHE_LOCK = threading.Lock()

#: Serializes every ``warnings.catch_warnings`` block in this package.
#: ``warnings.filters`` and ``showwarning`` are process-global, so two
#: overlapping blocks restore each other's snapshots and one thread's
#: ``simplefilter`` is silently lost (or its warnings escape) for the
#: other.  Reentrant because a block may nest (e.g. a catalog read inside
#: an outer suppression) on the same thread; distinct threads serialize.
_WARNINGS_FILTERS_LOCK = threading.RLock()


@contextlib.contextmanager
def warnings_filters_locked() -> Generator[None]:
    """Hold :data:`_WARNINGS_FILTERS_LOCK` for one ``catch_warnings`` block."""
    with _WARNINGS_FILTERS_LOCK:
        yield


_TOML_CACHE: OrderedDict[Path, tuple[tuple[int, int, int, int], str, dict[str, Any]]] = (
    OrderedDict()
)


def _toml_fingerprint(path: Path) -> tuple[int, int, int, int] | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


def _load_tomllib_cached(path: Path) -> dict[str, Any]:
    racy_text: str | None = None
    fingerprint = _toml_fingerprint(path)
    if fingerprint is not None:
        with _TOML_CACHE_LOCK:
            hit = _TOML_CACHE.get(path)
            if hit is not None and hit[0] != fingerprint:
                # Drop only the stale entry we rejected; leave a peer's
                # fresher publish for the next lookup (same shape as
                # walk_up_to_root / COFF memo).
                del _TOML_CACHE[path]
                cached = None
            else:
                cached = hit
        if cached is not None:
            # Clone and (on a racy stamp) re-hash outside the lock:
            # ``clone_plain`` walks the whole document and a content-hash
            # re-read is I/O; holding ``_TOML_CACHE_LOCK`` across either
            # starved ``verify -j`` / status workers that share this memo
            # (same shape as the library-metadata cache).
            if not is_racy_stat(fingerprint[1]):
                isolated: dict[str, Any] = clone_plain(cached[2])
                return isolated
            # Racily clean: the fingerprint cannot distinguish a
            # same-size rewrite; only the bytes can.
            racy_text = read_toml_text(path)
            if (
                hashlib.sha256(racy_text.encode("utf-8", errors="surrogateescape")).hexdigest()
                == cached[1]
            ):
                isolated = clone_plain(cached[2])
                assert isinstance(isolated, dict)
                return isolated
    text = racy_text if racy_text is not None else read_toml_text(path)
    result = tomllib.loads(text)
    if fingerprint is not None and _toml_fingerprint(path) == fingerprint:
        digest = hashlib.sha256(text.encode("utf-8", errors="surrogateescape")).hexdigest()
        stored = clone_plain(result)
        with _TOML_CACHE_LOCK:
            peer = _TOML_CACHE.get(path)
            # Do not clobber a peer with a different fingerprint: a slow
            # load that passed its live-stat check before a rewrite can
            # finish after a peer published the fresher parse and would
            # otherwise pin the memo on the stale generation (a concurrent
            # reader that still holds the old fingerprint then hits and
            # serves those bytes while disk already moved on).
            if peer is None or peer[0] == fingerprint:
                if len(_TOML_CACHE) >= _TOML_CACHE_MAX and path not in _TOML_CACHE:
                    _TOML_CACHE.popitem(last=False)
                _TOML_CACHE[path] = (fingerprint, digest, stored)
    return result


def read_json_text(path: Path) -> str:
    """Read a JSON file as text, tolerating a leading UTF-8 BOM.

    The JSON counterpart of :func:`read_toml_text`.  ``json.loads`` rejects a
    string whose first character is U+FEFF (``Unexpected UTF-8 BOM``), and
    several of the files read this way come from outside rebrew: a Ghidra
    export, ``compile_commands.json`` from an external build tool, a
    hand-kept residue baseline.  A Windows editor that adds ``EF BB BF`` to
    one of them turns a readable file into a parse error, which several
    callers report as "corrupt" and drop.

    ``newline=""`` keeps a CRLF file's CRs, as in :func:`read_toml_text`:
    a caller that compares the text against its canonical rendering must
    see CRLF drift, not a universal-newline-collapsed match.
    """
    return path.read_text(encoding="utf-8-sig", newline="")


def fsync_path(path: Path) -> None:
    """Best-effort ``fsync`` of an openable file or directory path.

    A filesystem that refuses the open or the sync (some container overlay
    mounts, Windows without ``O_RDONLY`` on a directory) must not fail an
    otherwise successful write. The failure is logged: a silently skipped
    fsync reads as durable when the write may not survive a crash.

    Windows cannot open a directory for sync at all, so the parent-dir
    sync after every atomic replace would warn on every write; the file
    sync (``FlushFileBuffers``) is the durability Windows offers here.
    """
    if os.name == "nt" and path.is_dir():
        return
    fd: int | None = None
    try:
        fd = os.open(path, os.O_RDONLY)
        os.fsync(fd)
    except OSError as exc:
        logger.warning(
            "fsync of %s failed (%s: %s); write may not be durable", path, type(exc).__name__, exc
        )
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def make_writable_for_replace(filepath: Path) -> bool:
    """Chmod *filepath* writable so a Windows replace can displace it.

    Returns False when the target is absent, a symlink (never followed: the
    replace displaces the link itself), already writable, or not chmod-able.
    Only the owner write bit is added; the replacement inode carries the
    caller's final mode.
    """
    try:
        if filepath.is_symlink() or not filepath.is_file():
            return False
        mode = filepath.stat().st_mode
        if mode & 0o200:
            return False
        Path(filepath).chmod(mode | 0o200)
    except OSError:
        return False
    return True


@contextlib.contextmanager
def _atomic_replace(filepath: Path, *, durable: bool = True) -> Generator[Path]:
    """Yield a sibling temp path that is published onto *filepath* on a clean exit.

    An exception removes the temp file and propagates. Process death before
    replacement can leave the sibling temp on disk. A refused replacement
    reports the target path.

    *durable* controls the fsyncs, not the atomic replace: ``False`` is for a
    derived cache that a miss can rebuild, so power loss may drop the new
    entry but can never expose a partial one.
    """
    tmp_path = filepath.with_name(
        f"{filepath.name}.{os.getpid()}.{threading.get_ident()}.{time.monotonic_ns()}.tmp"
    )
    try:
        yield tmp_path
        if durable:
            fsync_path(tmp_path)
        try:
            Path(tmp_path).replace(filepath)
        except PermissionError as exc:
            # Windows refuses to replace a read-only target (tool-owned
            # metadata rests at 0444); POSIX replaces by directory write
            # permission. Retry once after making the target writable --
            # the temp already carries the final mode, so the replaced
            # file lands locked again.
            if not make_writable_for_replace(filepath):
                raise PermissionError(
                    f"{exc}: cannot write next to {filepath} (directory is read-only?); "
                    "pass an explicit output path"
                ) from exc
            try:
                Path(tmp_path).replace(filepath)
            except PermissionError as retry_exc:
                raise PermissionError(
                    f"{retry_exc}: cannot write next to {filepath} "
                    "(directory is read-only?); pass an explicit output path"
                ) from retry_exc
    except BaseException:
        try:
            tmp_path.unlink()
        except OSError as exc:
            logger.debug(
                "could not remove temp file %s after failed atomic write: %s", tmp_path, exc
            )
        raise
    if durable:
        fsync_path(filepath.parent)


def strip_generated_timestamp(text: str) -> str:
    """Return *text* without its ``* Generated:`` stamp line.

    Header regenerators rewrite that line on every run; comparing the rest is
    what makes a rewrite idempotent and free of git churn.

    Only the header stamp matches, never any line that merely mentions the
    word: an annotation note is free text, and a bare substring test dropped
    the declaration carrying it from both sides of the comparison, so a
    changed note regenerated as "unchanged".

    Line endings are normalized so the comparison does not report a rewrite
    for a CRLF file whose freshly generated twin is LF, and only ``\n`` ends a
    line (:func:`split_source_lines`) so a NEL inside a legacy string literal
    does not count as a line of its own.
    """
    return "\n".join(
        line
        for line in (ln.removesuffix("\r") for ln in split_source_lines(text))
        if not line.lstrip().startswith(_GENERATED_STAMP_PREFIX)
    )


def filename_component(name: str) -> str:
    """*name* reduced to one safe path component.

    SourceBinding symbols come from project metadata and reverse-engineering
    comments, so they are untrusted: joining one into a path as-is lets a
    ``../../..`` or absolute name escape the run directory (or a leading ``-``
    read as an option).  Everything outside ``[A-Za-z0-9._@-]`` becomes ``_``,
    leading dots and dashes are stripped, and a name that sanitizes to nothing
    falls back to a stable digest of the original.

    NFC first: the substitution below deletes non-ASCII either way, but it
    deletes a *different* amount for each spelling of one name, so without it
    ``"CAFÉ"`` and ``"CAFE\\u0301"`` (the same DLL named from a PE import table
    and from a ``.pat`` file on a decomposing volume) land in two headers.
    ASCII is already NFC, so skip the normalize on the common path.

    A stem that is a DOS device name gets an underscore: Win32 resolves
    ``CON``, ``con.json`` and ``nul.best.c`` to the device, not to a file, so
    a symbol or module called ``NUL`` would make the write succeed and discard
    the bytes.  A caller appending its own suffix (``{symbol}.best.c``) does
    not clear the reservation, so the check belongs here, not at each writer.

    A mixed-case name also gets a short digest suffix: C symbols are
    case-sensitive, but a case-insensitive volume folds ``Foo.best.c`` and
    ``FOO.best.c`` to one file, so two symbols differing only by case would
    overwrite each other's per-symbol output there.  All-lowercase names
    keep their bare spelling.  A cased reserved stem (``NUL``, ``Com1``)
    gets the digest too, after the underscore, so it cannot fold onto its
    lowercase twin (``nul``, ``com1``) on such a volume; the length cap
    counts the underscore.
    """
    if not name.isascii():
        name = unicodedata.normalize("NFC", name)
    cleaned = _FILENAME_COMPONENT_RE.sub("_", name).lstrip(".-")
    cleaned = cleaned[:_FILENAME_COMPONENT_MAX_CHARS].rstrip("._-")
    reserved_escaped = cleaned.partition(".")[0].upper() in RESERVED_WINDOWS_STEMS
    if not cleaned:
        digest = hashlib.sha256(name.encode("utf-8", "surrogateescape")).hexdigest()[:16]
        return f"sym_{digest}"
    prefix = "_" if reserved_escaped else ""
    suffix = ""
    if any("A" <= char <= "Z" for char in cleaned):
        # C symbols are case-sensitive (``Foo`` and ``FOO`` are two
        # functions), but a case-insensitive volume (default macOS, Windows)
        # maps both spellings to one file, so a batch writing
        # ``{symbol}.best.c`` per symbol silently overwrites one champion
        # with the other there.  A short digest of the (NFC) original keeps
        # mixed-case names distinct on every filesystem; the all-lowercase
        # spelling -- the name a case-folding lookup lands on -- needs no
        # suffix, and every caller derives the name through this one
        # function, so readers and writers agree.
        digest = hashlib.sha256(name.encode("utf-8", "surrogateescape")).hexdigest()[:8]
        suffix = f"-{digest}"
        budget = _FILENAME_COMPONENT_MAX_CHARS - len(prefix) - len(suffix)
        cleaned = cleaned[:budget].rstrip("._-") + suffix
    elif prefix:
        cleaned = cleaned[: _FILENAME_COMPONENT_MAX_CHARS - len(prefix)].rstrip("._-")
    return prefix + cleaned


def library_header_name(module: str) -> str:
    """The ``library_<module>.h`` file name for *module*.

    One derivation for every writer that appends IAT/LIBRARY entries to a
    library header (:mod:`rebrew.buildsys.splat_config`, :mod:`rebrew.library.identify`).
    The module comes from a PE import table or a ``.pat`` stem, so it goes
    through :func:`filename_component`; building the name by hand
    (``f"library_{module.lower()}.h"``) splits one DLL's annotations across two
    headers as soon as the stem is not ASCII, and a ``../`` stem escapes the
    reversed dir.
    """
    return f"library_{filename_component(module.casefold())}.h"


def _set_mode_quietly(filepath: Path, mode: int) -> None:
    """chmod *filepath* to *mode*, reporting rather than swallowing a failure."""
    try:
        Path(filepath).chmod(mode)
    except OSError as exc:
        logger.warning("could not set mode %#o on %s: %s", mode, filepath, exc)


def atomic_write_text(
    filepath: Path,
    text: str,
    encoding: str = "utf-8",
    errors: str = "strict",
    mode: int = _DEFAULT_FILE_MODE,
    lenient: bool = False,
    *,
    durable: bool = True,
) -> None:
    """Write text to a file atomically to prevent corruption on crash.

    Strategy: write to a sibling .tmp file, then ``os.replace()`` (atomic
    on both POSIX and Windows/NTFS).  If *any* exception occurs —
    including KeyboardInterrupt — the temp file is cleaned up so we never
    leave partial writes at the target path.

    Each writer gets a unique temporary file. Callers that read, change, and
    rewrite shared state must lock that entire cycle to prevent lost updates.

    Encoding up front keeps the caller's line endings byte-exact (no
    ``newline`` translation) and lets the write reuse
    :func:`atomic_write_bytes`, which owns the byte-identical short-circuit
    and the temp-file dance.  An unencodable string raises
    ``UnicodeEncodeError`` before any file is touched.

    *errors* mirrors :meth:`pathlib.Path.write_text`: use
    ``\"surrogateescape\"`` when *text* came from :func:`read_compile_source`
    so lone surrogates from legacy bytes round-trip instead of raising.
    *lenient* encodes through :func:`encode_source_text` instead, for a
    write-back into a file whose own bytes *text* may not cover.

    *mode* is the permission the temp file is created with, and therefore the
    mode ``os.replace`` installs.  Pass a restrictive one for a file holding a
    secret (a decomp.me claim token ledger): creating the temp 0644 and
    chmod-ing afterwards leaves the secret readable by every local user for the
    duration of the write, and world-readable for good if the process dies
    between the two calls.  Creating it restrictive also tightens a file a
    previous run left at the default, since the replacement inode carries *mode*.

    *durable* is forwarded to :func:`atomic_write_bytes`; use ``False`` only
    for a derived cache, where skipping the fsyncs trades crash durability
    for lower latency and a miss rebuilds the file.
    """
    data = encode_source_text(text, encoding) if lenient else text.encode(encoding, errors=errors)
    atomic_write_bytes(filepath, data, mode=mode, durable=durable)
    # Drop any stale path+mtime entries so a same-ns rewrite cannot serve
    # pre-write content to a later reader in this process.
    try:
        resolved = str(filepath.resolve())
    except OSError:
        resolved = ""
    if resolved:
        with _SOURCE_TEXT_MEMO_LOCK:
            for memo_key in tuple(_SOURCE_TEXT_MEMO_BY_PATH.get(resolved, ())):
                _memo_drop(memo_key)


def encode_source_text(text: str, encoding: str) -> bytes:
    """Encode *text* for *encoding* so a legacy source survives the write-back.

    ``surrogateescape`` first, which round-trips the lone surrogates
    :func:`read_compile_source` produces for bytes the file never held as
    UTF-8.  A code point the target encoding has no byte for still raises
    there: U+FFFD from :func:`read_source_text`'s lossy decode, a Hebrew
    letter in a Shift-JIS source, or a compiler diagnostic that quoted one.
    Those fall back to ``?`` per character, because the write is an edit
    placement into a file that already holds those bytes, and losing one
    character beats losing the edit.
    """
    try:
        return text.encode(encoding, errors="surrogateescape")
    except UnicodeEncodeError:
        return text.encode(encoding, errors="replace")


def file_bytes_equal(path: Path, data: bytes) -> bool:
    """``path.read_bytes() == data``; streamed past one chunk so a large
    file never pins a second full copy.  At source/header sizes (the
    measured caller population) one ``read_bytes`` beats the chunk loop
    ~1.5x — the loop's per-chunk slicing of *data* copies what it compares.
    """
    if len(data) <= 1024 * 1024:
        return path.read_bytes() == data
    offset = 0
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                return offset == len(data)
            if chunk != data[offset : offset + len(chunk)]:
                return False
            offset += len(chunk)


def publish_new_file(source: Path, destination: Path) -> bool:
    """Publish *source* at *destination* only when that name is still free.

    Hard-link first: the name appears complete in one step and a racing
    publisher wins or loses whole.  Filesystems without hard links
    (exFAT/FAT32 volumes, some network mounts) answer ``os.link`` with
    ``PermissionError``/``OSError``; there the copy's destination is
    created with ``O_EXCL`` instead, which keeps the same no-clobber
    rule without a check-then-create window.  Returns ``False`` when
    *destination* already existed (or appeared mid-publish); the caller
    keeps and removes *source*.
    """
    try:
        os.link(source, destination)
    except FileExistsError:
        return False
    except OSError:
        try:
            mode = source.stat().st_mode & 0o777
            fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        except FileExistsError:
            return False
        import shutil

        try:
            # os.fdopen owns *fd* only once it succeeds; a construction
            # failure must close it here or the descriptor leaks (the
            # except below unlinks the name but not the fd).
            try:
                dst_fh = os.fdopen(fd, "wb")
            except BaseException:
                os.close(fd)
                raise
            with source.open("rb") as src_fh, dst_fh:
                shutil.copyfileobj(src_fh, dst_fh)
        except BaseException:
            # We created *destination* exclusively above, so the partial
            # copy is ours to drop; a peer's file can never be named here.
            destination.unlink(missing_ok=True)
            raise
    return True


def atomic_write_bytes(
    filepath: Path,
    data: bytes,
    mode: int = _DEFAULT_FILE_MODE,
    *,
    durable: bool = True,
) -> None:
    """Byte counterpart of :func:`atomic_write_text`.

    Writes to a sibling ``<name>.<pid>.<tid>.<monotonic>.tmp`` and publishes
    it with ``os.replace()``. An exception removes the temp file and propagates.
    Process death before replacement can leave the temp file beside the target.

    When the on-disk bytes already match *data*, the replace is skipped so a
    no-op re-run (a second ``postlink`` of an already-converged binary, a
    report sidecar rebuild) does not bump mtime.  Same contract as
    :func:`atomic_write_text`, including the read-only-directory message.

    *mode* is as in :func:`atomic_write_text`; on the short-circuit path the
    existing file is chmod-ed to it, so a file a previous run left wider is
    tightened even when this run's bytes are unchanged.

    *durable* keeps the fsync of the temp file and its directory, which is what
    survives power loss.  Pass ``False`` only for a derived cache rebuilt on a
    miss: the replace is still atomic, but a crash may cost the new entry.
    """
    filepath.parent.mkdir(parents=True, exist_ok=True)
    if not filepath.is_symlink() and filepath.is_file():
        try:
            # A length mismatch already proves the bytes differ, so a changed
            # write never reads the destination back.  Report and cache blobs
            # change length as a rule, and each rewrite paid a full old-file
            # read just to discover that.
            if filepath.stat().st_size == len(data) and file_bytes_equal(filepath, data):
                _set_mode_quietly(filepath, mode)
                return
        except OSError:
            pass
    with _atomic_replace(filepath, durable=durable) as tmp_path:
        # O_EXCL: a name planted in the target directory as a symlink must not
        # be followed, or the write lands on the link's target.
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        try:
            fh = os.fdopen(fd, "wb")
        except BaseException:
            os.close(fd)
            raise
        with fh:
            fh.write(data)
            fh.flush()
        # Durability comes from _atomic_replace's best-effort fsync_path on
        # the temp path, which also syncs the parent directory.  A bare
        # fsync() on the write fd would be redundant there and would fail the
        # whole write on a mount that refuses it (FUSE, virtiofs, some
        # overlayfs and NFS configurations answer EINVAL/ENOTSUP), which is a
        # successful write reported as a crash.


def atomic_write_locked(filepath: Path | str, text: str, encoding: str = "utf-8") -> None:
    """Write *text* atomically, leaving the file read-only (mode 0444).

    The metadata write-lock discipline for tool-owned files
    (``rebrew-functions.toml``, ``rebrew-data.toml``, BinSync sync baselines): **chmod writable before touching, write, chmod read-only
    after**.  Direct edits by hand fail with
    Permission denied; the only sanctioned path is the CLI, which chmods
    writable, updates, and re-locks.

    If the write fails after the chmod-writable step, the existing file is
    re-locked to 0444 before the exception propagates — otherwise a disk-full
    or interrupt would leave the tool-owned store writable by its owner.
    """
    filepath = Path(filepath)
    try:
        Path(filepath).chmod(0o644)  # chmod before touching the file
    except OSError as exc:
        # A missing first-write file has nothing to chmod; any other refusal
        # (a read-only store on a read-only mount) must not pass silently
        # into a write that then fails with a misleading permission error.
        if filepath.exists():
            logger.warning("could not make %s writable before writing: %s", filepath, exc)
    try:
        atomic_write_text(filepath, text, encoding=encoding)
    except BaseException:
        # Re-lock whatever is still at the path (the pre-write content when
        # atomic_write_text rolled back the temp file).  Missing path is fine
        # on a first-write failure — suppress covers that.
        _relock_quietly(filepath)
        raise
    # os.replace installs the temp's 0644 inode, so this chmod is the only
    # thing restoring the 0444 invariant; a silent failure would leave a
    # tool-owned store writable by its owner for the rest of the run.
    _relock_quietly(filepath)


def unlink_readonly(filepath: Path, *, missing_ok: bool = False) -> None:
    """Unlink *filepath*, clearing a read-only mode Windows would refuse.

    POSIX deletes by directory write permission, so a 0444 tool-owned file
    unlinks freely; Windows DeleteFile honors the read-only attribute and
    raises PermissionError. Only the owner write bit is added, and only
    when the first unlink is refused -- the common case stays one syscall.
    """
    try:
        filepath.unlink(missing_ok=missing_ok)
    except PermissionError:
        if filepath.is_symlink() or not filepath.is_file():
            raise
        mode = filepath.stat().st_mode
        if not mode & 0o200:
            Path(filepath).chmod(mode | 0o200)
        filepath.unlink(missing_ok=missing_ok)


def _rmtree_retry_readonly(
    function: Callable[..., object], path: object, _exc: BaseException
) -> None:
    """``rmtree`` onexc handler: make a read-only entry removable, then retry.

    Windows DeleteFile and RemoveDirectory refuse read-only entries where
    POSIX deletes by directory permission, so a tree holding a 0444 file
    (a managed metadata store, a git pack) strands there. Clearing the
    owner-write bit on the refused entry and retrying the failed operation
    once is the stdlib-documented remedy; a refusal for any other reason
    (locked file, busy mount) re-raises unchanged via the retry.
    """
    entry = Path(str(path))
    if not entry.is_symlink():
        with contextlib.suppress(OSError):
            entry.chmod(entry.stat().st_mode | 0o200)
    function(path)


def remove_tree(path: Path) -> None:
    """``shutil.rmtree`` that also removes read-only entries (Windows).

    Same refuse-on-failure contract as ``shutil.rmtree``: a locked file or
    busy mount still raises, so callers keep their own retry/logging.
    """
    import shutil

    shutil.rmtree(path, onexc=_rmtree_retry_readonly)


def _relock_quietly(filepath: Path) -> None:
    """chmod *filepath* to 0444, reporting rather than swallowing a failure."""
    try:
        Path(filepath).chmod(0o444)
    except FileNotFoundError:
        return  # first-write failure: nothing at the path to re-lock
    except OSError as exc:
        logger.warning("could not re-lock %s to 0444: %s", filepath, exc)


def fold_ident(value: str) -> str:
    """Case-insensitive identity of a user-supplied name: NFC, then casefold.

    ``str.lower`` and ``str.upper`` disagree on sharp s
    (``"straße".lower()`` is ``"straße"``, ``"STRASSE".lower()`` is
    ``"strasse"``, and both ``.upper()`` to ``"STRASSE"``). Neither
    unifies NFC ``é`` with NFD ``e\\u0301``. Module names and symbol
    names use this fold so those spellings compare as one name.
    """
    # ASCII is already NFC, so the normalize pass is a no-op there; symbol
    # and module names are ASCII in practice, and the fold runs per row in
    # whole-project passes (``compiler.cache.fold_name`` delegates here).
    return value.casefold() if value.isascii() else unicodedata.normalize("NFC", value).casefold()


def is_library_header_name(name: str) -> bool:
    """True when *name* is a ``library_*.h`` header file name.

    The prefix and extension are protocol tokens (rebrew writes them), so
    the comparison is ASCII case-insensitive via :func:`fold_ident`:
    ``LIBRARY_FOO.H`` from a case-insensitive volume is the same file kind
    as ``library_foo.h``, matching how source discovery already treats a
    ``.H`` suffix.  An exact ``startswith``/``endswith`` check split one
    header's annotations across the scan that saw it and the scan that
    did not.
    """
    # Only the two protocol tokens matter, and both are ASCII: fold just
    # those slices instead of casefolding the whole name per file in a
    # tree scan. Non-ASCII names keep the full fold (a compatibility
    # spelling can expand a character into a token).
    if name.isascii():
        return name[:8].casefold() == "library_" and name[-2:].casefold() == ".h"
    folded = fold_ident(name)
    return folded.startswith("library_") and folded.endswith(".h")


def fold_host(value: str) -> str:
    """Case-insensitive identity of a DNS host name: NFC, casefold, then IDNA.

    ``str.lower`` misses sharp-s folding (``"STRASSE.de"`` vs ``"straße.de"``)
    and leaves an IDN in Unicode form, so a Host header carrying the U-label
    never equals the punycode form the allowed set stores.  Encoding to IDNA
    canonicalises both spellings to the same ASCII wire form; a name that is
    not IDNA-encodable falls back to the casefolded NFC text so a bad value
    simply fails to match rather than raising.
    """
    # ASCII hosts are already NFC; skip normalize on the common allow-list path.
    host_raw = value if value.isascii() else unicodedata.normalize("NFC", value)
    folded = strip_bidi_format(host_raw).casefold()
    # Trailing root dot: strip from the host part, not the whole
    # ``host:port`` value (``example.com.:8080`` vs ``example.com:8080``).
    # Bracketed IPv6 literals carry no trailing dot and no IDNA form.
    if folded.startswith("["):
        head, sep, tail = folded.partition("]:")
        suffix = sep + tail if sep else ""
        return head.rstrip(".") + suffix if sep else folded
    host, sep, port = folded.rpartition(":")
    # ASCII digits only: ``"١٢٣".isdigit()`` is true, and IDNA-encoding the
    # whole ``host:port`` string would mangle a Unicode-digit port into a
    # punycode label instead of leaving the bad host unmatched.  The port
    # is split off before encoding, so only the host part is IDNA-encoded
    # (whether it is an ASCII port or kept verbatim below).
    if sep:
        host_part, suffix = host.rstrip("."), sep + port
    else:
        host_part, suffix = folded.rstrip("."), ""
    return _canonical_idna_host(host_part) + suffix


def _canonical_idna_host(host_part: str) -> str:
    """``host_part`` IDNA-encoded, with ``xn--`` labels decoded first.

    The stdlib ``idna`` codec passes an all-ASCII ``xn--`` label through
    verbatim, so the A-label spelling of a nameprep-mapped label never
    meets its U-label fold: ``"faß.de"`` encodes to ``"fass.de"``
    (IDNA2003 maps sharp s to ``ss``) while ``"xn--fa-hia.de"`` stays
    punycode. Decoding each ``xn--`` label to its U-label (raw punycode,
    not the codec's round-trip check, which refuses exactly those
    mapped labels) and re-encoding folds both spellings to one form.
    A label that is not valid punycode, or whose U-label will not
    encode, keeps its ``xn--`` spelling so a bad value simply fails to
    match instead of raising.
    """
    try:
        encoded = host_part.encode("idna").decode("ascii")
    except UnicodeError:
        return host_part
    if "xn--" not in host_part:
        return encoded
    labels: list[str] = []
    for label in encoded.split("."):
        if not label.startswith("xn--"):
            labels.append(label)
            continue
        try:
            unicode_label = label[4:].encode("ascii").decode("punycode")
            folded_label = unicode_label.encode("idna").decode("ascii") if unicode_label else ""
        except UnicodeError:
            folded_label = ""
        labels.append(folded_label or label)
    return ".".join(labels)


def parse_header_q(parameters: Sequence[str], default: float = 1.0) -> float:
    """The ``q`` weight in one header part's parameters, or *default* when absent.

    :func:`parse_finite_float` refuses underscores (``"0.9_9"``),
    non-ASCII digits, and non-finite results; an HTTP q-value never uses
    them. Unparsable or out-of-range text reads as 0.
    """
    for parameter in parameters:
        name, _, value = parameter.partition("=")
        if name.strip().lower() == "q":
            text = value.strip()
            try:
                weight = parse_finite_float(text)
            except ValueError:
                return 0.0
            return weight if 0 <= weight <= 1 else 0.0
    return default


def allowed_hosts_for(host: str, port: int, local_ips: Callable[[], set[str]]) -> frozenset[str]:
    """Host-header values accepted for a server bound to *host*:*port*.

    Loopback binds also accept their numeric/localhost aliases; wildcard
    binds additionally accept *local_ips* (the host's own addresses, resolved
    by the caller on a bounded thread). Anything else is rejected, which
    keeps browser-based attackers (DNS rebinding against ``127.0.0.1``,
    cross-site reads) from reaching the server. The dashboard and the ops
    worker share this classification and :func:`local_interface_ips`;
    each passes its own ``_DNS_SLOTS`` cap.
    """
    wildcard = host in ("0.0.0.0", "::", "")  # ruff: ignore[hardcoded-bind-all-interfaces] -- host classification, not a bind
    loopback = wildcard or is_loopback_bind_host(host)
    names = {host} if host else set()
    if loopback:
        names |= {"127.0.0.1", "localhost", "::1"}
    if wildcard:
        names |= local_ips()
    hosts: set[str] = set()
    for name in names:
        display = f"[{name}]" if ":" in name else name
        hosts.add(fold_host(f"{display}:{port}"))
        if port == 80:  # default port may be omitted in a Host header
            hosts.add(fold_host(display))
    return frozenset(hosts)


def is_loopback_bind_host(host: str) -> bool:
    """True when a bind *host* names this machine: ``localhost`` or a loopback IP.

    The bind-side twin of ``rebrew.config.env.is_loopback_host`` (this leaf
    module cannot import ``config``): only an ASCII spelling qualifies --
    ``fold_host`` strips bidi/control characters, which would fold a
    confusable such as ``local<U+202E>host`` to ``localhost`` -- then the
    name is folded (case, trailing dot) and compared exactly, or parsed as
    an IP literal. ``*.localhost`` is refused fail-closed, as in config.
    """
    text = host.strip()
    if not text.isascii() or any(ord(char) < 33 or ord(char) == 127 for char in text):
        return False
    candidate = text[1:-1] if text.startswith("[") and text.endswith("]") else text
    try:
        return ipaddress.ip_address(candidate).is_loopback
    except ValueError:
        pass
    return fold_host(text) == "localhost"


def local_interface_ips(
    slots: threading.BoundedSemaphore,
    *,
    timeout_s: float,
    limit: int,
    label: str,
    log: logging.Logger,
) -> set[str]:
    """The host's own addresses, resolved on a bounded thread.

    ``getaddrinfo`` blocks with no timeout, so a hung resolver would pin
    startup for the kernel timeout: resolve on a daemon thread, join for
    *timeout_s*, and retain at most *limit* hung resolvers (filling every
    slot falls back to loopback aliases with a *label*-prefixed warning).
    """
    import socket

    _result: list[Any] = []
    _error: list[BaseException] = []
    if not slots.acquire(blocking=False):
        log.warning(
            "%s: local interface resolution skipped (%d hung); "
            "host allow-list falls back to loopback aliases",
            label,
            limit,
        )
        return set()
    _resolve_entered = threading.Event()

    def _resolve() -> None:
        _resolve_entered.set()
        try:
            _result.append(socket.getaddrinfo(socket.gethostname(), None))
        except BaseException as exc:
            _error.append(exc)
        finally:
            slots.release()

    try:
        _thread = threading.Thread(target=_resolve, daemon=True)
        _thread.start()
    except BaseException:
        # ``_resolve`` releases in ``finally`` when it runs; release here
        # only when it never entered, or the slot releases twice and the
        # ``BoundedSemaphore`` cap inflates.
        if not _resolve_entered.is_set():
            slots.release()
        raise
    _thread.join(timeout_s)
    if _thread.is_alive():
        log.warning(
            "%s: local interface resolution timed out; "
            "host allow-list falls back to loopback aliases",
            label,
        )
        return set()
    if _error:
        log.warning(
            "%s: local interface resolution failed (%s); "
            "host allow-list falls back to loopback aliases",
            label,
            _error[0],
        )
        return set()
    return {str(info[4][0]) for info in _result[0] if info[4]}


def ascii_slug(value: str) -> str:
    """*value* reduced to the ASCII a C identifier, path, or target name can hold.

    ``casefold`` first, then NFKD, then drop what is not ASCII.  The order
    matters: casefold expands sharp s (``"straße"`` -> ``"strasse"``) and
    NFKD splits the accents off ``é`` so the base letter survives
    (``"Café"`` -> ``"cafe"``, not ``"caf"``).  Dropping non-ASCII without
    decomposing first silently deletes letters, so ``"Über"`` would collapse
    to ``"ber"`` and ``"日本語"`` to ``""``.

    Returns ``""`` when nothing ASCII is left (CJK, emoji, or a name written
    entirely in a script with no Latin decomposition); callers decide the
    fallback rather than receiving a name that is neither the input nor a
    prefix of it.
    """
    decomposed = unicodedata.normalize("NFKD", value.casefold())
    return decomposed.encode("ascii", "ignore").decode("ascii")


def ascii_fold_preserve_case(value: str) -> str:
    """*value* reduced to ASCII without changing the case of ASCII letters.

    Like :func:`ascii_slug` (NFKD, then drop non-ASCII) but without the
    ``casefold`` step, so ``"Café"`` becomes ``"Cafe"`` and ``"Sleep"`` stays
    ``"Sleep"``.  NFC and NFD spellings of one name still unify, because NFKD
    decomposes both to the same base letters.
    """
    decomposed = unicodedata.normalize("NFKD", value)
    return decomposed.encode("ascii", "ignore").decode("ascii")


#: Bounded memo over :func:`preset_module_key`.  Whole-tree passes compare
#: every metadata row and source binding against the same target name, so a
#: 5,000-row pass normalized that constant 5,001 times.  The fold is pure and
#: takes short module names, so 256 entries cover any project's module set.
@functools.lru_cache(maxsize=256)
def preset_module_key(name: str) -> str:
    """Key spelling for ``cflags_presets`` and origin lists.

    NFC, then ``upper``, which is what ``rebrew cfg`` writes
    (``SERVER``, ``STRASSE``). Lookups must use this function:
    :func:`fold_ident` would miss a stored ``SERVER`` key. ASCII module
    names are already NFC (the whole-tree pass hits this per row).
    """
    return (name if name.isascii() else unicodedata.normalize("NFC", name)).upper()


_ELF_LIBRARY_RE = re.compile(r"\.so(\.|$)")
_LIBRARY_NAME_RE = re.compile(r"[^A-Za-z0-9_.@?$ +-]+")


def is_elf_library_name(name: str) -> bool:
    """Whether *name* is the file name of an ELF library (``libc.so.6``)."""
    return _ELF_LIBRARY_RE.search(name) is not None


def library_module_token(name: str) -> str:
    """The module name a stored row of the library *name* gets.

    A :func:`pe_name_token` that keeps ``+`` and ``-``: ``libstdc++.so.6``,
    ``LIBSTDC++-6``.
    """
    return _LIBRARY_NAME_RE.sub("_", unicodedata.normalize("NFC", name))[:_PE_NAME_MAX_CHARS]


@functools.lru_cache(maxsize=256)
def older_library_module(name: str) -> str:
    """The other module name that rebrew up to 6.193.0 stored for the library *name*.

    It was the :func:`pe_name_token` of the name (``LIBSTDC_6`` for
    ``LIBSTDC++-6``), and for an ELF library that of the upper-case stem
    (``LIBC.SO`` for ``libc.so.6``, ``LIBSTDC_.SO`` for ``libstdc++.so.6``).
    Empty when it was *name* itself.
    """
    older = pe_name_token(name.rpartition(".")[0].upper() if is_elf_library_name(name) else name)
    return older if older != name else ""


@functools.lru_cache(maxsize=256)
def library_module_keys(name: str) -> frozenset[str]:
    """The :func:`preset_module_key` of every module name the rows of one library may have."""
    older = older_library_module(name)
    return frozenset(preset_module_key(module) for module in (name, older) if module)


def names_library(module: str, libraries: Collection[str] | None) -> bool:
    """Whether *module* is one of *libraries*.

    A library can have two names, the current one and the one of
    :func:`older_library_module`; either of them matches the other. A name
    without an older one must be equal.
    """
    if not libraries or not module:
        return False
    if module in libraries:
        return True
    renamed = bool(older_library_module(module))
    keys = library_module_keys(module)
    return any(
        not keys.isdisjoint(library_module_keys(name))
        for name in libraries
        if renamed or older_library_module(name)
    )


def strip_body(prototype: str) -> str:
    """Return the function signature without the body (everything before ``{``).

    ``annotation.prototype`` includes the full C definition including its body.
    BinSync's ``[header].type`` expects only the declaration/signature line.
    Brace detection is quote- and comment-aware — a ``{`` inside a string
    literal (``"{"``), a char literal (``'{'``), or a ``/* */`` / ``//``
    comment must not be mistaken for the body delimiter.
    """
    if "{" not in prototype:
        return prototype.strip()
    quote = ""
    escaped = False
    i = 0
    while i < len(prototype):
        ch = prototype[i]
        if quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote:
                quote = ""
            i += 1
            continue
        if prototype.startswith("//", i):
            # A line comment runs to the end of its line, not to the end of
            # the string: the "{" that opens the body is usually on a later
            # line, and must still be found.
            end = prototype.find("\n", i + 2)
            i = len(prototype) if end == -1 else end
            continue
        if prototype.startswith("/*", i):
            end = prototype.find("*/", i + 2)
            i = len(prototype) if end == -1 else end + 2
            continue
        if (
            ch == "'"
            and 0 < i < len(prototype) - 1
            and prototype[i - 1].isdigit()
            and prototype[i + 1].isdigit()
        ):
            # A C++ digit separator (1'000) is not a char-literal quote; an
            # odd count would otherwise hide the body brace inside a
            # phantom literal that never closes.
            pass
        elif ch in ('"', "'"):
            quote = ch
        elif ch == "{":
            return prototype[:i].strip()
        i += 1
    return prototype.strip()


# Free-slot search bound for preserve_corrupt; see the loop there.
_CORRUPT_SLOT_ATTEMPTS = 10_000


def wall_clock() -> dt.datetime:
    """The current aware UTC instant, for runtime stamps.

    Status and binding history, backup receipts, coverage history, solution
    and run-log stamps and health ages record when something happened, so this
    never reads ``SOURCE_DATE_EPOCH``: that epoch pins build outputs only
    (:func:`rebrew.config.source_date_epoch`). A replay passes its own instant.
    """
    return dt.datetime.now(dt.UTC)


def preserve_corrupt(path: Path) -> Path:
    """Move an unparseable file aside to ``<name>.corrupt`` and return the new path.

    Callers that recover from a parse failure by rebuilding the document from
    scratch would otherwise overwrite the whole store (every function's STATUS,
    CFLAGS and notes) because of one bad byte.  Renaming first keeps the
    original recoverable.  Raises ``OSError`` if preservation fails so callers
    cannot overwrite a store that has not been backed up.
    """
    backup = path.with_name(path.name + ".corrupt")
    if backup.exists():
        # Avoid clobbering a previous .corrupt snapshot — keep both.
        # Second-granularity wall-clock suffixes collide within the same
        # second and again after an NTP step-back; os.replace would then
        # overwrite the earlier salvage.  Nanoseconds plus a free-slot
        # bump stay unique across both events.  A runtime stamp: never
        # ``SOURCE_DATE_EPOCH`` (see :func:`wall_clock`).
        suffix = time.time_ns()
        # Bound the free-slot search: an unbounded ``exists()`` loop would
        # hang if every candidate is somehow occupied (full directory /
        # adversarial stubs).  A few thousand bumps past the ns stamp is
        # already impossible under normal FS conditions.
        for _ in range(_CORRUPT_SLOT_ATTEMPTS):
            candidate = path.with_name(f"{path.name}.{suffix}.corrupt")
            if not candidate.exists():
                backup = candidate
                break
            suffix += 1
        else:
            raise OSError(
                f"cannot preserve corrupt store {path}: no free .corrupt slot "
                f"after {_CORRUPT_SLOT_ATTEMPTS} attempts"
            )
    # fsync the file, then rename, then fsync the parent directory: the
    # salvage is the only copy of a store about to be rebuilt from scratch,
    # so the rename (and the bytes behind it) must survive power loss, not
    # merely be visible to the next reader. ``fsync_path`` warns on failure
    # rather than suppressing it, matching ``_atomic_replace``.
    fsync_path(path)
    Path(path).replace(backup)
    fsync_path(path.parent)
    return backup


#: Directory under a project's scratch state where :func:`source_backup` keeps
#: the pre-run copy of a source file a sweep is about to rewrite in place.
SOURCE_BACKUP_DIRNAME = "source-backups"


@contextlib.contextmanager
def source_backup(
    path: Path,
    text: str,
    encoding: str,
    backup_dir: Path,
    *,
    label: str = "",
    keep: bool = False,
) -> Generator[Path | None]:
    """Hold *text*, the content of *path* before an in-place rewrite, on disk for the span.

    A sweep scores candidates by compiling them out of the real ``.c``, so the
    run rewrites that file many times and puts *text* back on its normal and
    exception paths.  A catchable signal gets the same treatment, but SIGKILL,
    an OOM kill, a power cut, or a stopped container runs no Python at all: the
    file is left holding whichever candidate was last scored, and hand-written
    work that exists nowhere else is lost with no record of how it got there.
    Writing the pre-run bytes under *backup_dir* before the first destructive
    write is what survives that; the in-process restore cannot.

    The backup is removed when the body returns -- the source is then in its
    intended final state -- and kept when the body raises, with its path
    logged.  *keep* holds the copy after a clean return too, for a one-shot
    rewrite that has no in-process restore, so the pre-rewrite bytes stay on
    disk where the operator can put them back.
    A caller that can be killed without warning should print the
    yielded path before its first destructive write, since a recovery copy
    nothing points at is not a recovery path.  The writer's pid plus a short
    content digest are in the file name, so two sweeps of one symbol cannot
    overwrite each other's copy and a run that was killed leaves its
    predecessor's alone.  The digest makes a re-run over the same bytes
    converge on the same path (idempotent retry), while a changed source
    lands beside the old copy instead of replacing it (a second forced
    overwrite never destroys the first pre-image).

    Yields ``None`` when the backup cannot be written, so a caller that
    announces a recovery copy names a file that exists.  The failure is logged
    and the body still runs: the in-process restore covers the common case, and
    refusing to sweep would trade a narrow window for no work at all.
    """
    backup_dir.mkdir(parents=True, exist_ok=True)
    stem = filename_component(label or path.stem)
    # Content-addressed names, no pid: a rerun (new process) with the same
    # pre-image converges on the same backup instead of minting a fresh
    # ``.<pid>.`` file per attempt, so the backup dir stays bounded by the
    # distinct pre-images rather than by the retry count.
    if keep:
        digest = hashlib.sha256(text.encode(encoding, errors="surrogateescape")).hexdigest()[:12]
        backup_path = backup_dir / f"{path.name}.{stem}.{digest}.orig"
    else:
        # Pid alone collides for threads of one process sweeping the same
        # file+label concurrently: both contexts would share one backup
        # path, overwrite each other's pre-image, and unlink it under the
        # peer. The thread ident keeps each context's copy its own, as the
        # pid already keeps each process's copy its own.
        backup_path = backup_dir / f"{path.name}.{stem}.{os.getpid()}.{threading.get_ident()}.orig"
    # Never replace an existing backup for the same pid: a retry after a
    # crash-restart in the same process (or a double-run) must keep the
    # original pre-run bytes, not the generated bytes the first run wrote.
    encoded = text.encode(encoding, errors="surrogateescape")
    if backup_path.exists():
        try:
            identical = file_bytes_equal(backup_path, encoded)
        except OSError as exc:
            # A transient read error (busy file, permission blip) is not
            # proof the existing copy differs: treating it as different
            # would suffix a needless copy, and the first copy's pre-image
            # survives either way. Log it, then fall through to the suffix
            # scan, which re-reads each candidate the same way.
            logger.debug(
                "backup compare failed for %s (%s); scanning for a free name", backup_path, exc
            )
            identical = False
        if identical:
            yield backup_path
            return
        # Existing different content: suffix to preserve both. Scan for
        # identical content first (already backed up), else take next free.
        # ``keep`` names are content-addressed, so a same-digest collision
        # means identical bytes and the loop below yields the existing file;
        # the ``n`` suffix only fires for the pid-named non-keep form.
        for n in range(1, 1000):
            suffix = (
                f".{os.getpid()}.{threading.get_ident()}.{n}" if not keep else f".{os.getpid()}.{n}"
            )
            candidate = backup_dir / f"{path.name}.{stem}{suffix}.orig"
            if not candidate.exists():
                backup_path = candidate
                break
            try:
                identical = file_bytes_equal(candidate, encoded)
            except OSError as exc:
                logger.debug("backup candidate %s unreadable (%s); skipping", candidate, exc)
                continue
            if identical:
                yield candidate
                return
        else:
            logger.warning("could not back up %s: backup name space exhausted", path)
            yield None
            return
    try:
        atomic_write_text(backup_path, text, encoding=encoding)
    except OSError:
        logger.warning(
            "could not back up %s to %s before rewriting it in place;"
            " the in-process restore still runs, but an uncatchable kill loses it",
            path,
            backup_path,
            exc_info=True,
        )
        yield None
        return
    try:
        yield backup_path
    except BaseException:
        logger.warning("kept the pre-run copy of %s at %s", path, backup_path)
        raise
    if keep:
        logger.info("kept the pre-run copy of %s at %s", path, backup_path)
        return
    try:
        backup_path.unlink()
    except OSError as exc:
        # A leftover pre-image on the success path is harmless (a later run
        # reuses or suffixes it), so it must not fail the sweep; say so
        # instead of dropping the failure silently.
        logger.warning(
            "could not remove pre-run copy %s after rewriting %s: %s", backup_path, path, exc
        )


def load_toml_for_write(path: Path, description: str) -> TOMLDocument:
    """Parse *path* for a read-modify-write cycle, tolerating a corrupt store.

    Returns an empty document if the file is missing.  If it exists but cannot
    be parsed, the original is moved aside via :func:`preserve_corrupt` (so the
    caller's subsequent write does not silently discard every other entry) and
    an empty document is returned.  A failure to read or preserve the store
    propagates instead: writing a fresh document would destroy metadata the
    caller never saw.

    *description* names the store in the warning (e.g. ``"metadata"``).
    """
    try:
        return _parse_toml_for_write(path)
    except InternalParserError:
        raise
    except (ParseError, UnicodeDecodeError) as exc:
        backup = preserve_corrupt(path)
        logger.warning(
            "Failed to parse %s %s (%s); preserved as %s, starting fresh",
            description,
            path,
            exc,
            backup,
        )
        return tomlkit.document()


def load_toml_for_write_strict(path: Path, description: str) -> TOMLDocument:
    """Parse *path* for a read-modify-write cycle, refusing a corrupt store.

    Identical to :func:`load_toml_for_write` for a readable or missing file.
    An existing file that cannot be parsed raises ``ValueError`` instead of
    being moved aside: that store holds state the caller never saw (every
    other entry's STATUS, blockers, notes), so starting a fresh document
    replaces the whole file with the one field being written.  Recovering from
    the ``.corrupt`` sidecar is a decision the operator makes, not the writer.

    *description* names the store in the message (e.g. ``"metadata"``).
    """
    try:
        return _parse_toml_for_write(path)
    except InternalParserError:
        raise
    except (ParseError, UnicodeDecodeError) as exc:
        raise ValueError(f"refusing to overwrite unparseable {description} {path}: {exc}") from exc


def _parse_toml_for_write(path: Path) -> TOMLDocument:
    """Parse *path*, or an empty document when missing."""
    try:
        return tomlkit.parse(read_toml_text(path))
    except FileNotFoundError:
        return tomlkit.document()


@contextlib.contextmanager
def file_handle_lock(lock_fh: IO[str], *, shared: bool = False) -> Generator[None]:
    """Hold an advisory ``flock`` on an open file handle.

    On Windows the lock is taken with ``msvcrt.locking``, which raises once
    its built-in retry window expires.  That failure propagates: running the
    body unlocked lets a second process interleave its read-modify-write of
    the metadata store and silently drop this one's STATUS promotion, which
    is exactly the loss the lock exists to prevent.
    """
    if fcntl is not None:
        fcntl.flock(lock_fh, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
    elif shared:
        # msvcrt.locking has no shared mode: every lock is exclusive. Taking
        # an exclusive lock here would still be correct (just slower), but
        # silently upgrading a reader to a writer can deadlock a caller that
        # already holds an exclusive lock on another handle in this process,
        # so fail loudly instead of changing the lock's kind.
        raise OSError(
            f"could not lock {getattr(lock_fh, 'name', '<handle>')}: "
            "shared locks are not supported on Windows"
        )
    else:
        import msvcrt

        lock_fh.seek(0)
        try:
            msvcrt.locking(lock_fh.fileno(), msvcrt.LK_LOCK, 1)
        except OSError as exc:
            raise OSError(
                f"could not lock {getattr(lock_fh, 'name', '<handle>')}: {exc}; "
                "another rebrew process is holding the write lock"
            ) from exc
    try:
        yield
    finally:
        if fcntl is not None:
            fcntl.flock(lock_fh, fcntl.LOCK_UN)
        else:
            import msvcrt

            lock_fh.seek(0)
            try:
                msvcrt.locking(lock_fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError as exc:
                # The lock is released when the descriptor closes either way;
                # surfacing this in the caller's finally would mask the
                # exception that made the body unwind.
                logger.debug("unlock failed on %s: %s", getattr(lock_fh, "name", "<handle>"), exc)


@contextlib.contextmanager
def try_file_handle_lock(lock_fh: IO[str]) -> Generator[bool]:
    """Try an exclusive non-blocking lock on *lock_fh*; yield whether it was taken.

    POSIX uses ``flock(LOCK_EX | LOCK_NB)`` and reports contention as
    ``False`` instead of raising.  Windows has no whole-file non-blocking
    exclusive probe equivalent to ``flock`` (``msvcrt.locking`` locks only
    bytes at the current file position), so report ``False`` without
    locking: a caller that must not block or fail on an unsupported host
    skips its locked work instead of crashing on a missing ``fcntl``.
    The lock is released on exit when taken.  Ceiling: the Windows
    ``False`` is "unknown", not "contended"; the only current caller is
    the Linux-only unshare export detach, unreachable on Windows today.
    """
    if fcntl is None:
        yield False
        return
    try:
        fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        yield False
        return
    try:
        yield True
    finally:
        fcntl.flock(lock_fh, fcntl.LOCK_UN)


@contextlib.contextmanager
def file_lock(lock_path: Path, *, shared: bool = False) -> Generator[None]:
    """Hold an advisory ``flock`` on *lock_path* (created if absent).

    Each call opens its own file, so on POSIX ``flock`` also excludes other
    threads of this process. On Windows ``msvcrt.locking`` raises once its
    retry window expires (:func:`file_handle_lock`), so callers pair it with a
    thread lock to make this process's threads wait instead of fail.
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a", encoding="utf-8") as lock_fh, file_handle_lock(lock_fh, shared=shared):
        yield


def _has_windows_path(command: str) -> bool:
    """Whether *command* carries a Windows-style path (plain checks).

    A drive-letter path, a UNC prefix at a token boundary, or a dot segment
    after a separator, quote, equals sign or colon.  POSIX paths match none
    of these, so only Windows-authored commands take the MSVC split on a
    POSIX host; a doubled backslash mid-token (``a\\\\b``) is an escaped
    backslash for the POSIX split, not a UNC prefix.
    """
    backslash = chr(92)
    start = 0
    while True:
        index = command.find(backslash * 2, start)
        if index < 0:
            break
        if index == 0 or command[index - 1] in " \t\"'=:":
            return True
        start = index + 1
    for index, ch in enumerate(command):
        if ch != backslash:
            continue
        if index >= 2 and command[index - 1] == ":" and command[index - 2].isalpha():
            return True
        if (
            index >= 1
            and command[index - 1] == "."
            and (index < 2 or command[index - 2] in " \t\"'=:. ")
        ):
            return True
    return False


def _windows_command_split(command: str, *, comments: bool = False) -> list[str] | None:
    """Split a Windows/MSVC command line, keeping backslashes literal.

    POSIX :func:`shlex.split` (``posix=True``) treats ``\\`` as an escape, so
    an MSVC flag carrying a Windows path — ``/I C:\\sdk\\include``,
    ``-I..\\include``, ``C:\\tools\\cl.exe`` — silently loses every
    backslash (``C:sdkinclude``).  The command lines rebrew splits are
    compiler commands written for the MSVC rule set (the join side already
    uses :func:`subprocess.list2cmdline`), where ``"`` groups a spaced path
    and may follow a flag prefix (``/I"C:\\Program Files\\sdk"``).  A run of
    backslashes before ``"`` follows the MS C runtime rule cl.exe parses its
    argv with ("Parsing C command-line arguments"): 2n give n backslashes and
    the quote delimits, 2n+1 give n and a literal quote, so ``-DSTR=\\"x\\"``
    defines ``"x"``; :func:`subprocess.list2cmdline` quotes by the same rule.
    Any other backslash is literal outside double quotes.  Inside them
    ``\\\\`` not before ``"`` halves, a deliberate departure from that rule
    (the C runtime keeps both; Windows reads a doubled separator as one, and
    tests pin it).  A token-initial ``'`` also groups,
    so a ``shlex.join``-quoted spaced path (``'C:\\My Tools\\cl.exe'``)
    survives; a mid-token apostrophe (``C:\\Bob's\\sdk``) stays literal.
    Returns ``None`` on unbalanced quotes so the caller keeps the legacy
    ``str.split()`` fallback, quotes and all.
    """
    out: list[str] = []
    current: list[str] = []
    started = False
    quote: str | None = None
    # True while the last thing read closed a quoted segment of this token
    # with nothing unquoted since: a ``'`` there reopens (the ``shlex.join``
    # ``'"'"'`` idiom for an embedded apostrophe), while a ``'`` after bare
    # characters stays literal (``C:\\Bob's\\sdk``).
    just_closed_quote = False
    index = 0
    while index < len(command):
        ch = command[index]
        run_end = index
        while ch == "\\" and quote != "'" and command[run_end : run_end + 1] == "\\":
            run_end += 1
        if run_end > index and command[run_end : run_end + 1] == '"':
            # MS C runtime rule (cl.exe's argv parse): 2n backslashes before a
            # quote give n and the quote delimits; 2n+1 give n and a literal quote.
            run = run_end - index
            current.append("\\" * (run // 2))
            started = True
            just_closed_quote = False
            index = run_end
            if run % 2:
                current.append('"')
                index += 1
            continue
        if quote is not None:
            if ch == quote:
                quote = None
                just_closed_quote = True
            elif quote == '"' and ch == "\\" and command[index + 1 : index + 2] == "\\":
                current.append("\\")
                index += 1
            else:
                current.append(ch)
        elif ch in " \t":
            if started:
                out.append("".join(current))
                current = []
                started = False
            just_closed_quote = False
        elif comments and ch == "#":
            break
        elif ch == '"' or (ch == "'" and (not started or just_closed_quote)):
            # ``"`` groups mid-token (``/I"C:\\..."``); a token-initial or
            # just-closed ``'`` groups a ``shlex.join``-quoted segment.
            quote = ch
            started = True
            just_closed_quote = False
        else:
            current.append(ch)
            started = True
            just_closed_quote = False
        index += 1
    if quote is not None:
        return None
    if started:
        out.append("".join(current))
    return out


#: Characters a backslash escapes outside quotes, as ``shlex.split`` does:
#: shell quoting (``-DSTR=\"hi\"``, ``\'``, ``\$``, `` \` ``), ``\\`` and
#: an escaped space or tab. A backslash before anything else is a Windows
#: path separator and stays.
_UNQUOTED_ESCAPED = frozenset("\\ \t\"'$`#")


def _shlex_split_keeping_backslashes(command: str, *, comments: bool = False) -> list[str]:
    """``shlex.split`` with a backslash preserved unless it escapes a shell character.

    POSIX ``shlex`` eats every backslash outside quotes (``inc\\sub`` →
    ``incsub``), which mangles the Windows paths compiler flags routinely
    carry (``/I inc\\sub``, ``/Fo..\\obj\\a.obj``) on every host, not only
    Windows. Outside quotes a backslash before a character in
    :data:`_UNQUOTED_ESCAPED` is an escape and drops, exactly as in
    ``shlex.split`` (``-DSTR=\\"hello\\"`` gives ``-DSTR="hello"``,
    ``-I/opt/My\\ Tools`` stays one token); before any other character it
    stays. Inside double quotes only ``\\"`` and ``\\\\`` are escapes, as
    in ``shlex.split``, so a quoted path ending in ``\\`` still ends the
    quote. Unbalanced quotes raise ``ValueError``, like ``shlex.split``.
    """
    tokens: list[str] = []
    current: list[str] = []
    started = False
    quote: str | None = None
    index = 0
    while index < len(command):
        char = command[index]
        if quote is not None:
            if char == quote:
                quote = None
            elif char == "\\" and quote == '"' and command[index + 1 : index + 2] in ('"', "\\"):
                index += 1
                current.append(command[index])
            else:
                current.append(char)
        elif comments and char == "#":
            break
        elif char in ("'", '"'):
            quote = char
            started = True
        elif char.isspace():
            if started:
                tokens.append("".join(current))
                current = []
                started = False
        elif char == "\\" and command[index + 1 : index + 2] in _UNQUOTED_ESCAPED:
            current.append(command[index + 1])
            started = True
            index += 1
        else:
            current.append(char)
            started = True
        index += 1
    if quote is not None:
        raise ValueError("No closing quotation")
    if started:
        tokens.append("".join(current))
    return tokens


def safe_shlex_split(
    command: str, *, comments: bool = False, raise_on_error: bool = False
) -> list[str]:
    """Split a compiler command string, falling back to str.split() on parse errors.

    Handles unbalanced quotes in compiler commands gracefully.  Windows
    hosts, and Windows-style paths (a drive-letter ``C:\\`` or a leading
    ``..\\``) on any host, split with the MSVC backslash-literal rules above
    instead of POSIX ``shlex`` rules that delete the separators.  Any other
    command uses :func:`_shlex_split_keeping_backslashes`: backslashes are
    kept (flags carry Windows paths on claimed-Windows hosts too, and POSIX
    ``shlex`` would eat every separator in one), while a backslash before a
    quote, ``$``, a backtick, ``\\``, space or tab is still an escape.

    With *comments*, an unquoted ``#`` ends the line (``shlex.split``
    ``comments=True`` semantics), for line-oriented plan files.  With
    *raise_on_error*, unbalanced quotes raise ``ValueError`` instead of
    the legacy ``str.split()`` fallback, so a caller can refuse the line
    rather than silently splitting on whitespace.
    """
    if os.name == "nt" or _has_windows_path(command):
        windows = _windows_command_split(command, comments=comments)
        if windows is not None:
            return windows
        if raise_on_error:
            raise ValueError("No closing quotation")
        return command.split()
    try:
        return _shlex_split_keeping_backslashes(command, comments=comments)
    except ValueError:
        if raise_on_error:
            raise
        return command.split()


def shell_quote(text: str) -> str:
    """*text* quoted for the host shell: POSIX single quotes, or cmd/PowerShell
    double quotes on Windows.

    POSIX ``shlex.quote`` wraps a Windows path containing a space in single
    quotes, which cmd does not treat as quoting at all, and a pasted hint
    then splits the path at the space.  On Windows the spelling is
    :func:`subprocess.list2cmdline` — the MS C runtime rule native argv
    parsing uses: a bare wrap breaks on an embedded ``"`` (``a"b`` parses
    as two words) and on a trailing backslash (``"C:\\dir with space\\"``
    escapes the closing quote), and an empty value would vanish entirely.
    ``list2cmdline`` escapes embedded quotes and doubles a backslash run
    before either a quote or the closing delimiter.  A newline cannot
    occupy one pasted line, so it stays verbatim (``list2cmdline`` leaves
    it unquoted too).

    ``list2cmdline`` alone is argv quoting, not cmd.exe quoting: it leaves
    ``& | < > ^`` bare, and cmd splits on them even with no spaces
    (``rebrew intake a&b`` runs ``b`` as a second command).  A value
    carrying a cmd metacharacter is force-quoted with the same MSVC
    escaping ``list2cmdline`` applies once quoting is needed (backslash
    runs double before a quote or the closing delimiter); ``%`` is left
    alone, since cmd expands ``%VAR%`` even inside double quotes and no
    quoting helps there.
    """
    if os.name == "nt":
        if "\n" in text or "\r" in text:
            return text
        quoted = subprocess.list2cmdline([text])
        if quoted == text and _CMD_METACHAR_RE.search(text):
            quoted = _windows_force_quote(text)
        return quoted
    return shlex.quote(text)


def _windows_force_quote(text: str) -> str:
    """*text* double-quoted with MSVC escaping (see :func:`shell_quote`)."""
    out = ['"']
    backslashes = 0
    for ch in text:
        if ch == "\\":
            backslashes += 1
            continue
        if backslashes:
            out.append("\\" * (backslashes * 2))
            backslashes = 0
        if ch == '"':
            out.append('\\"')
        else:
            out.append(ch)
    if backslashes:
        out.append("\\" * (backslashes * 2))
    out.append('"')
    return "".join(out)


def shell_join(argv: list[str]) -> str:
    """*argv* spelled as one pasted host-shell line (see :func:`shell_quote`).

    The multi-word form of :func:`shell_quote` for hints a user copies into
    their shell: ``shlex.join`` single-quotes a spaced value, which cmd
    treats as literal characters, so the pasted line splits at the space on
    a claimed-Windows host.  Per-argument :func:`shell_quote` joining keeps
    the POSIX ``shlex.join`` spelling off Windows and the same result.
    """
    return " ".join(shell_quote(arg) for arg in argv)


def argv_operand(path: Path | str) -> str:
    """*path* spelled so a tool's option parser reads it as a file operand.

    A relative path whose first character is ``-`` (``-oEvil``, ``--help``)
    is parsed as a flag by option-parsing tools (rizin, diec, objconv,
    llvm-pdbutil, 7z) when it lands in a positional slot, turning a crafted
    file name into extra options.  Prefixing ``./`` names the same file and
    can never parse as an option; absolute paths and ordinary relative
    paths pass through unchanged.  Tools that accept ``--`` should still
    get it at the call site; this covers the ones that do not.
    """
    text = str(path)
    return f"./{text}" if text.startswith("-") else text


class _SignalExit:
    """A signal exit status held while the main thread starts a child."""

    holds = 0
    pending: int | None = None


def exit_for_signal(status: int) -> None:
    """Raise ``SystemExit(status)`` from a signal handler, or hold it while a child is starting.

    Inside :func:`holding_signal_exit` the exit waits until the caller holds
    the child's ``Popen``: raised inside ``Popen`` or before the caller's stop
    handler, it would leave the child running with nothing to stop it.
    """
    if _SignalExit.holds:
        _SignalExit.pending = status
        return
    raise SystemExit(status)


@contextlib.contextmanager
def holding_signal_exit() -> Generator[Callable[[], None]]:
    """Hold :func:`exit_for_signal` until the yielded release runs or the block ends.

    Call the release first thing inside the ``try`` whose handler stops the
    child; a held exit is raised there. Off the main thread there is nothing to
    hold (Python runs signal handlers on the main thread), so the release is a
    no-op.
    """
    if threading.current_thread() is not threading.main_thread():
        yield lambda: None
        return
    _SignalExit.holds += 1
    released = False

    def release() -> None:
        nonlocal released
        if released:
            return
        released = True
        _SignalExit.holds -= 1
        if not _SignalExit.holds and _SignalExit.pending is not None:
            status, _SignalExit.pending = _SignalExit.pending, None
            raise SystemExit(status)

    try:
        yield release
    finally:
        release()


def kill_process_group(proc: subprocess.Popen[Any]) -> None:
    """Terminate the process group (POSIX) or the process tree (Windows) safely."""
    pid = getattr(proc, "pid", None)
    if (
        os.name == "posix"
        and pid is not None
        and hasattr(os, "killpg")
        and hasattr(signal, "SIGKILL")
    ):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(pid, signal.SIGKILL)
        return
    if os.name == "nt" and pid is not None:
        # Windows has no killpg/setsid and ``Popen.kill`` reaches only the
        # direct child, so a timed-out driver's grandchildren (a compiler's
        # cc1/as, a wrapper's linker) would outlive it — the POSIX group
        # kill exists to prevent exactly that. ``taskkill /T`` walks the
        # parent chain instead; its absence or refusal still falls through
        # to killing the direct child below.
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(
                ["taskkill", "/PID", str(pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=10,
                check=False,
            )
    with contextlib.suppress(ProcessLookupError, OSError):
        proc.kill()


def _descendant_pids(pid: int) -> set[int]:
    """PIDs whose parent chain reaches *pid*, from ``/proc`` (empty if absent).

    Taken before the group kill: a grandchild that already called ``setsid``
    is still listed under its parent, and after the parent dies its ppid is
    1 and the link is gone.
    """
    proc_root = Path("/proc")
    if pid <= 1 or not proc_root.is_dir():
        return set()
    children: dict[int, list[int]] = {}
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return set()
    for entry in entries:
        if not (entry.name.isascii() and entry.name.isdigit()):
            continue
        try:
            # ``pid (comm) state ppid`` — comm may contain spaces and parens,
            # so the last ``)`` is the end of the comm field.
            stat = (entry / "stat").read_text(encoding="utf-8", errors="replace")
            tail = stat.rsplit(")", 1)[1].split()
            child = int(entry.name)
            ppid = int(tail[1])
        except OSError, IndexError, ValueError:
            continue
        if child <= 1 or ppid <= 0:
            continue
        children.setdefault(ppid, []).append(child)
    out: set[int] = set()
    stack = list(children.get(pid, []))
    while stack:
        child = stack.pop()
        if child in out or child == pid:
            continue
        out.add(child)
        stack.extend(children.get(child, []))
    return out


def _kill_pids(pids: set[int]) -> None:
    """SIGKILL each pid; a missing process is already gone."""
    if not hasattr(signal, "SIGKILL"):
        return
    for pid in pids:
        if pid <= 1:
            continue
        with contextlib.suppress(ProcessLookupError, OSError):
            os.kill(pid, signal.SIGKILL)


def release_captured_pipes(proc: subprocess.Popen[Any]) -> None:
    """Close captured stdio so a surviving writer cannot pin ``communicate``.

    ``communicate`` waits for EOF. A helper that escaped both the process
    group and the descendant snapshot, and kept the pipe write end, never
    delivers that EOF — another ``communicate()`` then blocks for the
    helper's lifetime.
    """
    for stream in (proc.stdout, proc.stderr, proc.stdin):
        if stream is None:
            continue
        with contextlib.suppress(OSError):
            stream.close()


def stop_process_tree(proc: subprocess.Popen[Any]) -> None:
    """Kill *proc*'s session and descendants snapshotted before the signal."""
    descendants = _descendant_pids(proc.pid)
    kill_process_group(proc)
    _kill_pids(descendants)
    with contextlib.suppress(ProcessLookupError, OSError):
        proc.kill()
    with contextlib.suppress(subprocess.TimeoutExpired):
        proc.wait(timeout=1)


def run_process_group(
    cmd: Sequence[str], *, timeout: float, **popen_kwargs: Any
) -> subprocess.CompletedProcess[Any]:
    """``subprocess.run(cmd, timeout=...)`` that kills the whole process group.

    Plain ``subprocess.run`` SIGKILLs only the direct child on timeout, so a
    driver's grandchildren (gcc's ``cc1``/``as``, ``xvfb-run``'s Xvfb and
    wine, a wrapper script's compiler) are orphaned and keep running.  The
    child here leads its own session (its own process group on Windows); on
    timeout the group is killed (the tree, via ``taskkill /T``, on Windows),
    any descendant that already left the session is signalled from a
    ``/proc`` snapshot, and the child is reaped before
    :class:`subprocess.TimeoutExpired` is raised.  A writer that still holds a captured pipe cannot pin the
    caller: the read ends are closed instead of waiting for its EOF.
    ``popen_kwargs`` take ``subprocess.run``'s keywords except ``check`` and
    the shell-switching ``shell``/``executable`` (either raises
    ``ValueError``: this helper's contract is argv execution);
    ``input`` is written to the child's stdin.  Pass ``capture_output=True``
    to collect output.

    The child is managed explicitly rather than through ``Popen.__exit__``,
    which calls ``wait()`` with no timeout: on the wedged-writer case the
    timeout path exists to survive, that ``wait()`` re-blocks forever.
    """
    # The point of this helper is argv execution without a shell; refuse
    # the kwargs that would reintroduce one (or silently swap the binary)
    # through a merged caller/config dict, instead of executing them.
    if popen_kwargs.pop("shell", False):
        msg = "run_process_group refuses shell=True; pass an argv list"
        raise ValueError(msg)
    if "executable" in popen_kwargs:
        msg = "run_process_group refuses an executable override; pass it as argv[0]"
        raise ValueError(msg)
    stdin_input = popen_kwargs.pop("input", None)
    if popen_kwargs.pop("capture_output", False):
        popen_kwargs["stdout"] = subprocess.PIPE
        popen_kwargs["stderr"] = subprocess.PIPE
    if stdin_input is not None and popen_kwargs.get("stdin") is None:
        popen_kwargs["stdin"] = subprocess.PIPE
    if popen_kwargs.get("text") or popen_kwargs.get("universal_newlines"):
        popen_kwargs.setdefault("encoding", "utf-8")
        popen_kwargs.setdefault("errors", "replace")
    # Not a `with`: see the docstring.  Every non-success path below calls
    # `stop_process_tree`, which kills the group and reaps with a bounded
    # wait; the success path is already reaped by `communicate`.
    # ``start_new_session`` is POSIX-only (``setsid``); on Windows the child
    # instead leads a new process group (``CREATE_NEW_PROCESS_GROUP``),
    # which ``taskkill /T`` in :func:`kill_process_group` mirrors when it
    # kills the tree — ``Popen.kill`` alone reaches only the direct child.
    # A caller-supplied ``start_new_session``/``creationflags`` still wins;
    # merging the flag preserves a caller's other creation flags.
    if os.name == "posix":
        popen_kwargs.setdefault("start_new_session", True)
    elif os.name == "nt":
        popen_kwargs["creationflags"] = popen_kwargs.get("creationflags", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
    # A signal exit raised before the try below would leave the child running.
    with holding_signal_exit() as release:
        proc = subprocess.Popen(list(cmd), **popen_kwargs)
        try:
            release()
            stdout, stderr = proc.communicate(stdin_input, timeout=timeout)
        except subprocess.TimeoutExpired:
            stop_process_tree(proc)
            # Drain output the kill left in the pipe.  A short timeout covers
            # a writer the snapshot missed; closing the read ends then lets
            # the caller return instead of blocking on that writer.
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                stop_process_tree(proc)
                release_captured_pipes(proc)
            raise
        except BaseException:
            stop_process_tree(proc)
            raise
    return subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)


def context_thread_pool(max_workers: int) -> ContextThreadPoolExecutor:
    """A :class:`ContextThreadPoolExecutor` with *max_workers* threads."""
    return ContextThreadPoolExecutor(max_workers=max_workers)


class InterruptiblePool:
    """An interruptible pool whose exit reports whether its workers stopped.

    ``ThreadPoolExecutor`` shutdown on an exception path leaves in-flight
    workers running (see :func:`interruptible_pool`); a caller that then
    deletes files those workers are still reading or writing races them.
    ``workers_stopped`` is set only once every future has drained, so the
    caller can gate deletion (temp dirs, batch outputs) on it and leave
    the paths to the atexit sweep otherwise. Delegates ``submit`` / ``map``
    / ``shutdown`` to the wrapped executor so existing call sites are
    unchanged; ``__enter__`` returns ``self`` (the wrapper), not the raw
    executor.
    """

    def __init__(self, max_workers: int) -> None:
        self.executor = ContextThreadPoolExecutor(max_workers=max(1, max_workers))
        self._max_workers = max(1, max_workers)
        self.workers_stopped = False

    def submit(self, fn: Callable[..., Any], /, *args: Any, **kwargs: Any) -> Any:
        """Submit *fn* (delegated to the wrapped executor)."""
        return self.executor.submit(fn, *args, **kwargs)

    def map(self, fn: Callable[..., Any], *iterables: Any, **kwargs: Any) -> Any:
        """Map *fn* over *iterables* (delegated to the wrapped executor)."""
        return self.executor.map(fn, *iterables, **kwargs)

    def shutdown(self, wait: bool = True, *, cancel_futures: bool = False) -> None:
        """Shut the wrapped executor down (delegated)."""
        self.executor.shutdown(wait=wait, cancel_futures=cancel_futures)
        if wait:
            self.workers_stopped = True

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        if exc[0] is None:
            self.executor.shutdown(wait=True)
            self.workers_stopped = True
        else:
            self.executor.shutdown(wait=False, cancel_futures=True)


@contextlib.contextmanager
def interruptible_pool(max_workers: int) -> Generator[InterruptiblePool]:
    """A worker pool whose exit does not block on a BaseException.

    ``ThreadPoolExecutor.__exit__`` calls ``shutdown(wait=True)``, so a
    ``KeyboardInterrupt`` (or a ``typer.Exit``) raised while consuming
    ``executor.map`` surfaces only after *every other* worker has run to
    completion.  Each worker here is a GA or a container compile bounded by
    ``--timeout-min``, so Ctrl+C appears to hang for minutes per in-flight
    item, and the ``exit_130_on_interrupt`` contract in :mod:`rebrew.cli`
    never gets its turn.

    On an exception the queued-but-unstarted work is cancelled and the
    in-flight workers are left to finish on their own (the interpreter
    joins them at exit); the pool is still shut down on a clean exit.
    Yielded as an :class:`InterruptiblePool` whose ``workers_stopped``
    flag is set only on a clean exit, so a caller deleting worker paths
    after an interrupt can tell the workers are gone.

    A non-positive count clamps to one worker (a CLI ``--jobs 0`` bypasses
    config validation). Affinity capping of the *default* lives in
    ``load_config``; an explicit ``--jobs`` is the operator's stated total,
    and compile-oversubscription callers (flag sweeps keep ``n_jobs``
    combos in flight, most blocked on a compiler subprocess) legitimately
    exceed the core count, so this pool does not second-guess it.
    """
    pool = InterruptiblePool(max_workers)
    with pool:
        yield pool


#: Repo-local git settings that can make git execute a program, pinned empty
#: on every :func:`git_text` command line (``-c`` outranks ``.git/config``).
#: A project tree received as an archive can carry a ``.git/config`` naming a
#: ``core.fsmonitor`` program, and ``diff``/``ls-files`` query it; the same
#: pin set :mod:`rebrew.binsync.git` uses for a received state directory.
_GIT_EXEC_PINS: tuple[str, ...] = (
    "core.fsmonitor=",
    f"core.hooksPath={os.devnull}",
    "protocol.ext.allow=never",
    "core.sshCommand=ssh",
    "gpg.program=gpg",
    "credential.helper=",
    "core.pager=cat",
    "pager.diff=cat",
    "pager.log=cat",
    "pager.show=cat",
    "diff.external=",
)

#: Config keys, as ``(section, key)`` under a named subsection, whose value
#: git runs as a program during ``diff``/checkout and a ``-c`` pin cannot
#: cover because the sender chooses the driver name (``filter.<name>.smudge``).
#: A tree defining one is refused before the command runs; the same limit
#: :mod:`rebrew.binsync.git` applies to a received state directory.
_GIT_DRIVER_KEYS: frozenset[tuple[str, str]] = frozenset(
    {
        ("filter", "clean"),
        ("filter", "smudge"),
        ("filter", "process"),
        ("diff", "textconv"),
        ("diff", "command"),
        ("merge", "driver"),
    }
)


def _run_git(root: Path, args: Sequence[str], timeout: float) -> subprocess.CompletedProcess[str]:
    argv = ["git"]
    for pin in _GIT_EXEC_PINS:
        argv.extend(("-c", pin))
    return run_process_group(
        [*argv, "-C", str(root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="surrogateescape",
        timeout=timeout,
    )


def _git_driver_refusal(root: Path, timeout: float) -> str:
    """The first driver key *root*'s local config defines, or ``""`` when none.

    Listing config runs no program.  ``--includes`` is explicit: a plain
    ``--local --list`` does not follow ``include.path``, so a driver defined
    in an included file inside the tree would otherwise go unseen.  An
    unreadable listing (no repository) refuses nothing here; the checked
    command below raises its own error for that.
    """
    try:
        listed = _run_git(
            root, ("config", "--local", "--list", "--name-only", "--includes"), timeout
        )
    except OSError, subprocess.SubprocessError:
        return ""
    if listed.returncode != 0:
        return ""
    listing: str = listed.stdout
    for name in listing.split():
        section, _, rest = name.lower().partition(".")
        subsection, _, key = rest.rpartition(".")
        if subsection and (section, key) in _GIT_DRIVER_KEYS:
            return name
    return ""


def git_text(root: Path, *args: str, timeout: float = 60.0) -> str:
    """Checked ``git --literal-pathspecs -C root`` stdout as text.

    The one ``_git`` for read-only source checks: copies drifted on
    timeout (one had none, so a hung git hung the command), on decode
    (``surrogateescape`` paths vs strict UTF-8), and on the
    ``--literal-pathspecs`` guard.  Group-killed via
    :func:`run_process_group` so a timeout takes git's children too.
    Repo-local execution settings are pinned out by :data:`_GIT_EXEC_PINS`
    so a received tree's ``.git/config`` cannot make a read-only check run
    a program, and a tree whose config defines a filter/diff/merge driver
    (which no pin can name) is refused outright.
    """
    if driver := _git_driver_refusal(root, timeout):
        raise ValueError(
            f"refusing to run git in {root}: its git config sets {driver}, "
            "which can make git run a program; remove it"
        )
    result = _run_git(root, ("--literal-pathspecs", *args), timeout)
    if result.returncode:
        cause = result.stderr.strip()
        if "not a git repository" in cause:
            raise ValueError(f"not a git repository: {root}")
        raise ValueError(
            cause.removeprefix("fatal: ") or f"git {args[0] if args else ''} failed".rstrip()
        )
    stdout: str = result.stdout
    return stdout


def watch_files(
    paths: list[Path],
    retest: Callable[[], None],
    interval: float = 1.0,
    path_provider: Callable[[], list[Path]] | None = None,
    sleep: Callable[[float], None] | None = None,
) -> None:
    """Call *retest* when the watched paths or their file fingerprints change.

    Runs until Ctrl+C.  A failed re-run (``BaseException`` other than
    ``KeyboardInterrupt``, e.g. ``typer.Exit`` from ``error_exit``) is
    reported and swallowed so the loop keeps watching for a fix.  Files that
    are deleted or not yet created are tolerated (editors that
    delete-and-rename keep working).

    With *path_provider*, the watched set is re-resolved every poll — new
    files created during the session (e.g. a ``rebrew skeleton`` generating a
    fresh ``.c`` while ``verify --watch`` runs) are picked up instead of the
    loop silently stopping to cover them.

    *sleep* is the poll's only time source: a replay passes a stepper that
    advances a virtual clock, so the same sequence of edits is observed
    without the run waiting on wall-clock time.  Left unset it reads
    :func:`time.sleep` per poll, so a patched clock is still honoured.
    """

    nap = sleep if sleep is not None else time.sleep

    def _current_paths() -> list[Path]:
        return path_provider() if path_provider is not None else paths

    def _stat_keys() -> dict[str, tuple[int, int, int, int, str]]:
        """``(mtime_ns, size, ino, ctime_ns, content)`` per watched path.

        mtime alone misses an edit that preserves it: ``cp -p``, a
        ``git checkout`` of a restored file, a coarse-timestamp filesystem,
        and a rewrite that restores the old mtime all leave mtime_ns, size,
        and ino equal while the content changes, and the run then never
        re-tests.  Change time catches the last case; the other three
        fields catch the rest.  While a file is fresh the whole stat
        identity can tie on a coarse tick, so its content hash joins the
        key; an unreadable fresh file keeps ``""`` and an edit that turns
        it readable still changes the key.
        """
        out: dict[str, tuple[int, int, int, int, str]] = {}
        for p in _current_paths():
            try:
                st = p.stat()
            except OSError:
                continue
            content = ""
            if is_racy_stat(st.st_mtime_ns):
                try:
                    content = sha256_file(p)
                except OSError:
                    content = ""
            out[str(p)] = (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns, content)
        return out

    last = _stat_keys()
    console.print(
        f"[dim]Watching {counted(len(last), 'file')}; re-run on every save (Ctrl+C to stop)…[/dim]"
    )
    try:
        while True:
            nap(interval)
            current = _stat_keys()
            if current == last:
                continue
            last = current
            try:
                retest()
            except BaseException as exc:  # keep watching after a failed run
                if isinstance(exc, KeyboardInterrupt):
                    raise
                console.print(
                    f"[dim]Run failed ({exc.__class__.__name__}), waiting for a fix…[/dim]"
                )
    except KeyboardInterrupt:
        console.print("[dim]Watch stopped.[/dim]")


# ---------------------------------------------------------------------------
# HTTP response helpers
# ---------------------------------------------------------------------------


#: Transient HTTP statuses a remote compile service may be retried on after a
#: backoff.  Shared by ``rebrew.compiler.recompile_client`` and ``decompme`` so the two
#: clients cannot drift on which failures are worth another attempt.
RETRYABLE_HTTP_STATUS = frozenset({408, 425, 429, 500, 502, 503, 504})

#: Browser hardening headers both loopback HTTP servers (coverage dashboard,
#: ops serve) send on every response, so neither can drift to a weaker set.
SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"),
    ("Strict-Transport-Security", "max-age=31536000"),
)

#: Base delay (seconds) for exponential backoff between retryable attempts,
#: and the ceiling that keeps a long backoff bounded.
RETRY_BACKOFF_BASE = 0.25
RETRY_BACKOFF_CAP = 8.0


def retry_backoff_delay(attempt: int) -> float:
    """Seconds to wait before retry *attempt* (zero-based) of a retryable call.

    The one backoff policy the service clients share, so ``rebrew.compiler.recompile_client``
    and ``decompme`` cannot drift on how hard they hammer a recovering
    service: ``delay = min(RETRY_BACKOFF_BASE * 2**attempt, RETRY_BACKOFF_CAP)``.
    A negative *attempt* clamps to the first retry's delay: the exponent
    would otherwise shrink the wait below the base, hammering a recovering
    service harder than the first retry does.
    """
    return min(RETRY_BACKOFF_BASE * (2.0 ** min(max(attempt, 0), 10)), RETRY_BACKOFF_CAP)


#: How much of a failed attempt's message reaches a retry log line.  The
#: message carries a slice of a remote response body, and a warning is read on
#: a terminal, not diffed.
RETRY_LOG_MESSAGE_CHARS = 300


def retry_log_detail(exc: BaseException) -> str:
    """*exc* as one bounded, terminal-safe line for a retry warning.

    The one way ``rebrew.compiler.recompile_client`` and ``decompme`` quote a failed
    attempt, so their backoff logs cannot drift on how much of a hostile
    response body reaches the terminal.  ``rebrew.matching.llm_seed`` does not use it: that
    warning has to redact the API key out of the text first. Personal data in
    the message (emails, URL queries, home paths) is redacted before the cut.
    """
    return truncate_text(
        untrusted_literal(redact_log_personal_data(str(exc))), RETRY_LOG_MESSAGE_CHARS
    )


#: Connect-stage ``httpx`` failures: the request never reached the server, so
#: (factory :func:`_never_sent_http`; see its module-level note for why the
#: tuple is not resolved at import time.)
#: re-sending cannot duplicate a committed side effect (a decomp.me scratch, a
#: billed LLM prompt). Every other failure stays single-shot.
_NEVER_SENT_HTTP = _never_sent_http  # factory, resolved on first use


def never_sent(exc: BaseException) -> bool:
    """Whether *exc* proves the request never left the client (see :data:`_NEVER_SENT_HTTP`)."""
    return isinstance(exc, _NEVER_SENT_HTTP())


def close_response(resp: Any) -> None:
    """Release an HTTP response so its connection returns to the pool.

    Real ``httpx.Response`` objects must be closed on every exit path or a
    reused client drains its pool slots until GC; injected test stand-ins
    may omit ``.close``, and a close failure must never mask the request's
    own result or exception.
    """
    close = getattr(resp, "close", None)
    if callable(close):
        try:
            close()
        except Exception as exc:  # a close failure must never mask the result
            logger.debug("response close failed: %s", exc)


def declared_length_over_limit(declared: str, limit: int) -> bool:
    """Whether an ASCII digit string *declared* names a length over *limit*.

    ``int()`` is never called on the raw header: a superscript digit
    (``"²".isdigit()``) makes ``int()`` raise, and a digit string past
    Python's conversion limit raises too.  Only a plain ASCII digit
    string counts, compared by stripped length before value, so an
    over-long-but-valid number is over the limit without building a
    giant integer.  A non-numeric declaration is not over the limit:
    the capped read that follows is the bound.
    """
    if not declared.isascii() or not declared.isdigit():
        return False
    digits = declared.lstrip("0")
    return bool(digits) and (len(digits) > len(str(limit)) or int(digits) > limit)


def decode_http_body(body: bytes, headers: Any) -> str:
    """Decode *body* per its declared ``charset``, else UTF-8, replacing errors.

    Streamed capped reads collect raw bytes, so the ``Content-Type``
    charset the buffered ``resp.text`` would honour is lost unless it is
    read back here: a ``windows-1252`` reply containing ``café``
    (``b"caf\\xe9"``) decoded as UTF-8 with replacement yields ``caf�``
    and fails JSON parsing, where ``resp.text`` yields ``café``. An
    unknown or unusable charset name falls back to UTF-8 rather than
    raising into callers that pinned replacement semantics.

    A BOM outranks the declared charset: ``EF BB BF`` under a declared
    ``windows-1252`` otherwise decodes to ``ï»¿`` glued to the payload
    (JSON parsers reject it), and a UTF-16 BOM under a declared UTF-8
    decodes to replacement-soup NULs.  A charset name carrying a lone
    surrogate or control (a header decoded with ``surrogateescape``)
    is unusable and falls back too: ``codecs.lookup`` accepts some
    such names only to raise ``UnicodeEncodeError``/``LookupError``
    at decode time.  Bytes-to-bytes codecs (``base64_codec``, ``rot13``)
    lookup cleanly but are not text encodings, and a text encoding can
    still refuse the replacement handler (``idna``); both fall back.
    """
    charset: str | None = None
    get = getattr(headers, "get", None)
    if callable(get):
        content_type = get("content-type") or get("Content-Type") or ""
        if isinstance(content_type, str) and content_type:
            for part in content_type.split(";")[1:]:
                key, sep, value = part.partition("=")
                if sep and key.strip().lower() == "charset":
                    charset = value.strip().strip('"').strip() or None
                    break
    for bom, enc in _UTF_BOMS:
        if body.startswith(bom):
            return body.decode(enc, errors="replace")
    if body.startswith(codecs.BOM_UTF8):
        return body.decode("utf-8-sig", errors="replace")
    if charset and charset.isascii() and charset.isprintable():
        try:
            # ``codecs.lookup`` also accepts bytes-to-bytes codecs
            # (base64/rot13/hex/...) whose decode is not a text decode;
            # ``_is_text_encoding`` is the gate ``bytes.decode`` applies.
            if not codecs.lookup(charset)._is_text_encoding:
                charset = None
        except LookupError, ValueError:
            charset = None
    else:
        charset = None
    try:
        return body.decode(charset or "utf-8", errors="replace")
    except LookupError, UnicodeError:
        # A remaining text encoding can still refuse the replacement
        # handler (idna): fall back to UTF-8 rather than raising.
        return body.decode("utf-8", errors="replace")


def read_capped_body(resp: httpx.Response, limit: int) -> bytes | None:
    """The body of *resp*, or ``None`` once its declared or received length passes *limit*.

    Memory stays bounded by *limit* only for a reply opened as a stream
    (``httpx.stream``, ``Client.stream``): a plain ``get`` has read the whole
    body before it returns.

    The response is closed on every exit path. Callers that open a stream
    with ``with httpx.stream(...)`` get a second, idempotent close from
    their context manager; callers that pass a response from a plain
    ``get``/``post`` on a reused client rely on this close to return the
    connection to the pool instead of pinning it until GC. Closing (rather
    than draining) an over-limit body is enough: httpx discards the
    unread remainder when the connection is released.
    """
    if declared_length_over_limit(resp.headers.get("content-length", ""), limit):
        close_response(resp)
        return None
    body = bytearray()
    try:
        for chunk in resp.iter_bytes():
            body += chunk
            if len(body) > limit:
                return None
    finally:
        close_response(resp)
    return bytes(body)


_STRIP_COMMENT_SCAN_RE = re.compile(r"//|/\*|[\"']")
_STRIP_DQUOTE_END_RE = re.compile(r'\\.|"')
_STRIP_SQUOTE_END_RE = re.compile(r"\\.|'")


def strip_comment_blocks(text: str) -> str:
    """Remove C ``/* ... */`` comment blocks from *text*, keeping code lines.

    Source preambles often interleave large Ghidra decompilation-reference
    comment blocks with real code (typedefs, externs, dllimport decls).
    Repeating those comment blocks into every merged/split output file bloats
    round-trips ~17x, and a naive line-union of multiple preambles can leave
    the ``/* */`` nesting malformed so the output no longer compiles.

    Quote-aware: ``/*``/``*/`` inside string literals are not treated as
    comment delimiters, so ``const char *s = "a/*b";`` survives intact.
    Also drops orphaned comment-continuation lines (``* ...`` outside any
    block) produced by such unions, and keeps code on either side of a
    comment — same-line (``a = b /* c */ + d;``) and after a multi-line
    block's close (``/* a\n * b\n */ int x;``).  Returns the code with
    blank-line runs collapsed and no trailing blank lines.

    Only ``\n`` ends a line (:func:`split_source_lines`): ``str.splitlines``
    would also break on NEL, LS, PS, VT, and FF, which are legal inside a C
    string literal, so the join below would turn each of them into a newline.
    The terminator is dropped per line, so the returned text is LF-separated
    whatever the input used; callers join it with :func:`source_newline` in the
    target file's own ending.
    """
    if "\r" in text:
        text = text.replace("\r\n", "\n")
    result: list[str] = []
    result_append = result.append
    last_blank = True  # True before first non-blank line so leading blanks are dropped
    in_block = False
    in_string = ""  # the open quote character, "" outside a literal
    scan_search = _STRIP_COMMENT_SCAN_RE.search
    dquote_search = _STRIP_DQUOTE_END_RE.search
    squote_search = _STRIP_SQUOTE_END_RE.search

    for line in split_source_lines(text):
        if in_block:
            close = line.find("*/")
            if close == -1:
                continue
            in_block = False
            i = close + 2
            n = len(line)
            if i == n:
                continue
        elif not in_string:
            if not line:
                if not last_blank:
                    result_append(line)
                    last_blank = True
                continue
            if "/" not in line and '"' not in line and "'" not in line:
                if line.isspace():
                    if not last_blank:
                        result_append(line)
                        last_blank = True
                    continue
                if "*" not in line:
                    result_append(line)
                    last_blank = False
                    continue
                if line.strip().startswith("* "):
                    continue
                result_append(line)
                last_blank = False
                continue
            stripped = line.strip()
            if not stripped:
                if not last_blank:
                    result_append(line)
                    last_blank = True
                continue
            if stripped == "*/" or stripped.startswith("* "):
                continue
            m = scan_search(line)
            if m is None:
                result_append(line)
                last_blank = False
                continue
            i = 0
            n = len(line)
        else:
            i = 0
            n = len(line)

        buf: list[str] = []
        buf_append = buf.append
        while i < n:
            if in_block:
                close = line.find("*/", i)
                if close == -1:
                    break
                in_block = False
                i = close + 2
                continue
            if in_string:
                q_search = dquote_search if in_string == '"' else squote_search
                qm = q_search(line, i)
                if qm is None:
                    buf_append(line[i:])
                    break
                tok = qm.group(0)
                buf_append(line[i : qm.end()])
                i = qm.end()
                if tok == in_string:
                    in_string = ""
                continue
            m = scan_search(line, i)
            if m is None:
                buf_append(line[i:])
                break
            start = m.start()
            if start > i:
                buf_append(line[i:start])
            tok = m.group(0)
            if tok == "//":
                break
            if tok == "/*":
                close = line.find("*/", start + 2)
                if close != -1:
                    i = close + 2
                else:
                    in_block = True
                    break
            else:
                buf_append(tok)
                # A C++ digit separator (1'000) is not a char-literal quote;
                # an odd count would hide a following /* */ inside a
                # phantom literal that never closes.
                if not (
                    tok == "'"
                    and 0 < start < n - 1
                    and line[start - 1].isdigit()
                    and line[start + 1].isdigit()
                ):
                    in_string = tok
                i = start + 1

        joined = "".join(buf)
        if joined.strip():
            result_append(joined)
            last_blank = False
        elif not line.strip() and not last_blank:
            result_append(joined)
            last_blank = True

    while result and not result[-1].strip():
        result.pop()
    return "\n".join(result)


def rel_display_path(filepath: Path, base_dir: Path | None = None) -> str:
    """Return a display-friendly relative path for a source file.

    If *base_dir* is provided, returns the path relative to it (e.g.
    ``"game/pool_free.c"`` for nested dirs, or ``"pool_free.c"`` for flat
    layouts).  A file outside *base_dir* gets a ``..``-relative path — the
    bare filename would resolve to the wrong location from the base dir.
    Falls back to ``filepath.name`` if even that is impossible (cross-drive
    on Windows) or no *base_dir* is given.

    Always uses forward slashes so the same relative key works in metadata,
    JSON reports, and set membership on every host (``str(Path)`` would emit
    backslashes on Windows and break matching against POSIX-stored paths).
    """
    if base_dir is not None:
        # Common case: both spellings are absolute host paths from the same
        # tree walk, so the relative spelling is a prefix slice.  Same answer
        # as ``relative_to`` for a normalized in-tree path; a relative path,
        # a path outside the base, or a case-only difference falls through.
        text = os.fspath(filepath)
        root = os.fspath(base_dir)
        child = posix_child(text, root)
        if child:
            return child
        try:
            return filepath.relative_to(base_dir).as_posix()
        except ValueError:
            try:
                return Path(os.path.relpath(filepath, base_dir)).as_posix()
            except ValueError:  # cross-drive on Windows
                return filepath.name
    return filepath.name


#: ASCII digit sets the literal parsers accept, keyed by base.
_BASE_DIGITS = {8: "01234567", 10: "0123456789", 16: "0123456789abcdefABCDEF"}


def _parse_ascii_int(text: str, base: int) -> int:
    """Parse *text* as a base-*base* integer, rejecting ``int()``'s leniencies.

    ``int()`` also accepts embedded underscores and any Unicode decimal digit,
    so a config value or a disassembly operand such as ``"1_0"`` or
    ``"١٢"`` parses to a number no writer meant.  Only ASCII digits of *base*
    count; anything else is a :class:`ValueError`.
    """
    digits = _BASE_DIGITS.get(base)
    if digits is None or not text or text.strip(digits):
        raise ValueError(f"not a base-{base} integer: {text!r}")
    try:
        return int(text, base)
    except ValueError:
        # Past the interpreter digit limit: a valid digit string no caller
        # can use as a bound-checked value. Report it in this parser's own
        # terms instead of leaking the conversion-limit message.
        raise ValueError(f"not a base-{base} integer: {text!r}") from None


_HEX_LITERAL_RE = re.compile(r"0[xX][0-9a-fA-F]+\Z")


def parse_int_literal(text: str, *, base: int = 10) -> int:
    """Parse an integer literal for config, addresses, and disassembly text.

    A ``0x``/``0X`` prefix selects base 16; anything else uses *base* (decimal
    by default), including a leading zero (``010`` is ten).  Raises
    ``ValueError`` on a malformed literal, so callers that want a fallback can
    catch it, and callers that must fail loud (the CLI's ``parse_va``) let it
    propagate.  Only ASCII digits are accepted; see :func:`_parse_ascii_int`.

    C source constants (octal ``010``, a ``u``/``l`` suffix) go through
    :func:`parse_c_integer_literal` instead. Python's ``int(s, 0)`` rejects
    octal literals spelled like ``010``.
    """
    if base == 10 and text.isascii() and text.isdigit():
        try:
            return int(text)
        except ValueError:
            raise ValueError(f"not a base-10 integer: {text!r}") from None
    if _HEX_LITERAL_RE.match(text) is not None:
        return int(text, 16)
    stripped = text.strip()
    sign = -1 if stripped.startswith("-") else 1
    s = stripped[1:] if stripped.startswith(("+", "-")) else stripped
    if s[:2].lower() == "0x":
        if not s[2:]:
            raise ValueError(f"not an integer literal: {stripped!r}")
        return sign * _parse_ascii_int(s[2:], 16)
    return sign * _parse_ascii_int(s, base)


def parse_decimal_int(text: str) -> int:
    """Parse *text* as a decimal integer; raise ``ValueError`` when malformed.

    Like :func:`parse_int_literal` with ``base=10``, but a ``0x`` prefix
    is rejected rather than read as hex: env knobs and counts are
    decimal-only, and ``"0x10"`` naming sixteen there is a typo, not an
    address.  Underscores and non-ASCII digits are rejected as in
    :func:`parse_int_literal`.  A leading ``+``/``-`` sign is accepted.
    """
    if text.isascii() and text.isdigit():
        try:
            return int(text)
        except ValueError:
            raise ValueError(f"not a base-10 integer: {text!r}") from None
    stripped = text.strip()
    sign = -1 if stripped.startswith("-") else 1
    digits = stripped[1:] if stripped.startswith(("+", "-")) else stripped
    return sign * _parse_ascii_int(digits, 10)


def parse_finite_float(text: str) -> float:
    """Parse *text* as a finite float; raise ``ValueError`` when malformed.

    The float counterpart of :func:`parse_decimal_int`: ``float()`` also
    accepts embedded underscores (``"1_0.5"``) and non-ASCII decimal
    digits (``"١٢.٥"``, ``"１２"``), spellings no writer of these knobs,
    headers, or config values meant — the integer lanes beside them
    refuse both. Non-finite results (``nan``, ``inf``, ``1e999``) raise
    too, so callers never re-check. Surrounding whitespace and a leading
    sign are accepted, like ``float()``.
    """
    stripped = text.strip()
    if not stripped.isascii() or "_" in stripped:
        raise ValueError(f"not a finite float: {text!r}")
    try:
        value = float(stripped)
    except ValueError:
        raise ValueError(f"not a finite float: {text!r}") from None
    if not math.isfinite(value):
        raise ValueError(f"not a finite float: {text!r}")
    return value


def try_parse_int(value: Any, *, base: int = 10) -> int | None:
    """Parse *value* as an int, or ``None`` when it is not a valid integer.

    Ints and integral floats pass through. Bools (``int(True)`` is 1) and
    non-integral floats (``int(12.9)`` truncates; ``±inf``/NaN raise or fail)
    yield ``None``, as do floats past ``2**53``: past that magnitude a float
    cannot name every integer, so ``int(12345678901234567890.0)`` invents
    ``...567168`` (``float(2**60 + 1)`` converts to ``2**60``) — a VA or size
    nobody wrote. Strings go through :func:`parse_int_literal`. Prefer this
    over a bare ``int()`` or ``try``/``except`` around ``int()`` at call sites.
    """
    kind = type(value)
    if kind is int:
        return value
    if value is None or kind is bool:
        return None
    if kind is str:
        if base == 10 and value.isascii() and value.isdigit():
            try:
                return int(value)
            except ValueError:
                return None
        try:
            return parse_int_literal(value, base=base)
        except ValueError:
            return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer() or abs(value) > 2**53:
            return None
        return int(value)
    try:
        return parse_int_literal(str(value), base=base)
    except ValueError:
        return None


def parse_c_integer_literal(text: str) -> int:
    """Parse one C integer constant.

    Accepts an optional sign, a ``0x`` hex form, a leading-zero octal form
    (``010`` is eight), a decimal form, and a trailing ``u``/``l`` suffix.
    A leading-zero token that is not valid octal (``08``) is the zero-padded
    decimal of that magnitude: C rejects it, and dropping the bound sized
    the array as one element.  Raises ``ValueError`` when *text* is not an
    integer constant, including for a non-ASCII digit: ``int()`` would read
    ``"١٢"`` as twelve, and a bound nobody wrote is not a bound.
    """
    body = text.strip()
    if not body or body[0] == "'":
        raise ValueError(f"not a C integer constant: {text!r}")
    body = body.rstrip("uUlL")
    if not body:
        raise ValueError(f"not a C integer constant: {text!r}")
    sign = -1 if body[0] == "-" else 1
    if body[0] in "+-":
        body = body[1:].strip()
    if not body:
        raise ValueError(f"not a C integer constant: {text!r}")
    if body[:2].lower() == "0x":
        if len(body) == 2:
            raise ValueError(f"not a C integer constant: {text!r}")
        return sign * _parse_ascii_int(body[2:], 16)
    if len(body) > 1 and body[0] == "0" and body[1] in _BASE_DIGITS[10]:
        try:
            return sign * _parse_ascii_int(body, 8)
        except ValueError:
            return sign * _parse_ascii_int(body, 10)
    return sign * _parse_ascii_int(body, 10)


def is_json_int(value: Any) -> bool:
    """True for a JSON integer. ``bool`` is an ``int`` subclass and is rejected."""
    return isinstance(value, int) and not isinstance(value, bool)


def va_hex(value: object) -> str:
    """*value* as ``0x%08x`` when an int, else ``str(value)``.

    A negative int keeps the sign outside the prefix (``-0x00000001``):
    formatting it directly would put the sign inside the digits
    (``0x-0000001``), which no hex parser reads back.
    """
    if isinstance(value, int) and not isinstance(value, bool):
        return f"-0x{-value:08x}" if value < 0 else f"0x{value:08x}"
    return str(value)


def clamped_nonneg_int(value: Any, *, base: int = 10) -> int:
    """Parse *value* as a non-negative int, or 0 when unusable or negative.

    The one form for a size/VA read off a corrupt row: ``try_parse_int``
    alone keeps ``-5`` (truthy, so ``or 0`` does not clamp it). A negative
    extent must not build a back-facing clip window or negative count.
    """
    parsed = try_parse_int(value, base=base)
    return parsed if parsed is not None and parsed >= 0 else 0


def clamp_finite_float(value: Any, hi: float, *, inf_hi: bool) -> float:
    """*value* confined to ``[0.0, hi]``; unusable values read as ``0.0``.

    ``bool`` is unusable. Comparison precedes ``isfinite``/``float``
    conversion so a huge int caps at *hi* instead of raising
    ``OverflowError``; NaN reads as 0.0 either way. With *inf_hi* a
    ``+inf`` caps at *hi* through that comparison; without it ``+inf``
    is rejected by the ``isfinite`` check first (the verify-cache
    percent contract).
    """
    if isinstance(value, bool):
        return 0.0
    if not inf_hi and isinstance(value, float) and not math.isfinite(value):
        return 0.0
    try:
        if value <= 0:
            return 0.0
        if value >= hi:
            return float(hi)
    except OverflowError, TypeError:
        return 0.0
    if isinstance(value, float) and not math.isfinite(value):
        return 0.0
    try:
        return float(value)
    except OverflowError, TypeError, ValueError:
        return 0.0

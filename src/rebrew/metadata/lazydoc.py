"""Round-trip large TOML documents while preserving untouched record text.

When :func:`parse_roundtrip` can segment a document exactly, tomlkit parses
only the records a writer touches and :func:`render` emits the others
verbatim. Before lazy parsing, parsing a 21 MB function store with tomlkit
took about 18 s for a single-record edit.
"""

import logging
import re
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterator, MutableMapping
from typing import Any, cast, override
lazy import hashlib
lazy import tomllib

lazy import rtoml
lazy import tomlkit
lazy from tomlkit import TOMLDocument
lazy from tomlkit.items import Item

lazy from rebrew.metadata import rendered_toml
lazy from rebrew.utils import BARE_TOML_KEY_CHARS, clone_plain

logger = logging.getLogger(__name__)

#: Below this size a full tomlkit parse is cheap and keeps the plain path.
LAZY_MIN_CHARS = 256 * 1024

# The line ends TOML defines (LF, and the LF of CRLF; a lone CR is no TOML
# line end and fails the piece's own parse). str.splitlines also ends lines at
# U+2028, U+2029, U+0085 and others, which TOML keeps inside a comment, so a
# `[name]` after one is comment text, not a header.
_LINE_BREAKS = "\n\r"
_HEADER_BODY = re.compile(r"\[\[?([^" + _LINE_BREAKS + "]*)")
_BARE_KEY_MATCH = re.compile(r"[A-Za-z0-9_-]+\Z").match

#: A document split at its top-level records: preamble text, preamble values and
#: ``(key, record text, value)`` per record, in document order.
Split = tuple[str, dict[str, Any], tuple[tuple[str, str, Any], ...]]

#: Parsed top-level records by exact text: ``text -> (text, value)``. A store
#: write re-renders only touched records, so reparsing the next version parses
#: only those. Bound is in source characters; keep it above the working set or
#: a full pass evicts each record before reuse. One guild-rebrew store
#: measured 25 MB on disk.
_RECORDS: OrderedDict[str, tuple[str, Any]] = OrderedDict()
_RECORDS_CHARS = 0
_RECORDS_MAX_CHARS = 64 * 1024 * 1024
_RECORDS_LOCK = threading.Lock()
#: Last documents split, keyed by ``(len, blake2b-128)`` rather than pinning
#: full multi-megabyte document strings as dict keys.
_SPLITS: OrderedDict[tuple[int, str], Split] = OrderedDict()
_SPLITS_MAX = 4


#: The last few ``(text, key)`` pairs, matched by identity: one process asks
#: for the key of the same cached replica text once per read.
_SPLIT_KEYS: list[tuple[str, tuple[int, str]]] = []
_SPLIT_KEYS_MAX = 4
_SPLIT_KEYS_LOCK = threading.Lock()


def _split_key(text: str) -> tuple[int, str]:
    """Compact cache key for a full document text."""
    with _SPLIT_KEYS_LOCK:
        for seen, key in _SPLIT_KEYS:
            if seen is text:
                return key
    key = (len(text), hashlib.blake2b(text.encode("utf-8"), digest_size=16).hexdigest())
    with _SPLIT_KEYS_LOCK:
        _SPLIT_KEYS.append((text, key))
        del _SPLIT_KEYS[:-_SPLIT_KEYS_MAX]
    return key


def clear_caches() -> None:
    """Drop retained record and split caches to release memory."""
    global _RECORDS_CHARS
    with _RECORDS_LOCK:
        _RECORDS.clear()
        _RECORDS_CHARS = 0
        _SPLITS.clear()
    with _SPLIT_KEYS_LOCK:
        _SPLIT_KEYS.clear()


class _Chunk:
    __slots__ = ("doc", "keys", "raw")

    def __init__(self, raw: str, key: str) -> None:
        self.raw = raw
        self.keys = [key]
        self.doc: TOMLDocument | None = None

    def parsed(self) -> TOMLDocument:
        # Callers hold the owning document's lock; the check-then-publish
        # here then runs under that lock, so two workers cannot publish
        # two parses (or read a half-tombstoned chunk) concurrently.
        if self.doc is None:
            self.doc = tomlkit.parse(self.raw)
        return self.doc


_PLAIN_TOML_SCALARS = (str, int, float, bool)


def _is_plain_toml_value(value: Any) -> bool:
    """True when *value* contains only plain Python TOML types safe for ``rtoml.dumps``."""
    vtype = type(value)
    if vtype in _PLAIN_TOML_SCALARS:
        return True
    if vtype is dict:
        return all(type(k) is str and _is_plain_toml_value(v) for k, v in value.items())
    if vtype is list:
        return all(_is_plain_toml_value(item) for item in value)
    return False


class LazyDocument(MutableMapping[str, Any]):
    """A TOML document whose top-level tables are tomlkit-parsed on first access."""

    def __init__(self, preamble: str, chunks: list[_Chunk], plain: dict[str, Any]) -> None:
        self._preamble = tomlkit.parse(preamble)
        self._chunks = chunks
        self._index = {key: chunk for chunk in chunks for key in chunk.keys}
        self._plain = plain
        # Serializes every mapping/render operation: concurrent metadata
        # workers share one document, and unlocked chunk mutation
        # (delete tombstone vs. render compaction, setitem append vs.
        # __iter__, parsed() publish vs. render dumps) corrupts the
        # document or raises IndexError/KeyError. RLock because peek
        # re-enters through __getitem__.
        self._lock = threading.RLock()

    def peek(self, key: str) -> Any:
        """Read-only view of a top-level record that parses nothing for an untouched one.

        An untouched record answers from the ``tomllib`` values read at load; a record
        already parsed for writing answers from its tomlkit table. Callers must not
        mutate the result: edits go through ``doc[key]``.
        """
        with self._lock:
            chunk = self._index.get(key)
            if chunk is None or chunk.doc is not None:
                return self[key]
            return self._plain[key]

    @override
    def __getitem__(self, key: str) -> Any:
        with self._lock:
            if key in self._preamble:
                return self._preamble[key]
            return self._index[key].parsed()[key]

    @override
    def __setitem__(self, key: str, value: Any) -> None:
        with self._lock:
            self._setitem_locked(key, value)

    def _setitem_locked(self, key: str, value: Any) -> None:
        if key in self._preamble:
            self._preamble[key] = value
        elif key in self._index:
            self._index[key].parsed()[key] = value
        elif not isinstance(value, dict):
            # tomlkit places a new scalar before the first table.
            self._preamble[key] = value
        else:
            # One chunk per new table, so batch inserts avoid one giant tail
            # TOMLDocument (O(N^2) tomlkit AST/dumps). Trailing blank lines stay
            # with the preceding chunk/preamble so every chunk starts at '['
            # and _rendered_chunks hits the split cache.
            prev_live: _Chunk | None = None
            for cand in reversed(self._chunks):
                if cand.keys:
                    prev_live = cand
                    break
            if prev_live is not None:
                if prev_live.doc is None:
                    if prev_live.raw and not prev_live.raw.endswith("\n"):
                        prev_live.raw += "\n\n"
                    elif prev_live.raw and not prev_live.raw.endswith("\n\n"):
                        prev_live.raw += "\n"
                else:
                    prev_text = tomlkit.dumps(prev_live.doc)
                    if prev_text and not prev_text.endswith("\n\n"):
                        prev_live.doc.add(tomlkit.nl())
            elif self._preamble:
                pre_text = tomlkit.dumps(self._preamble)
                if pre_text and not pre_text.endswith("\n\n"):
                    self._preamble.add(tomlkit.nl())
            if type(value) is dict and _is_plain_toml_value(value):
                piece = rtoml.dumps({key: value})
                chunk = _Chunk(piece, key)
                self._chunks.append(chunk)
                self._index[key] = chunk
                self._plain[key] = clone_plain(value)
            else:
                chunk = _Chunk("", key)
                doc = tomlkit.document()
                doc[key] = value
                chunk.doc = doc
                self._chunks.append(chunk)
                self._index[key] = chunk

    @override
    def __delitem__(self, key: str) -> None:
        with self._lock:
            self._delitem_locked(key)

    def _delitem_locked(self, key: str) -> None:
        if key in self._preamble:
            del self._preamble[key]
            return
        chunk = self._index.pop(key)
        chunk.keys.remove(key)
        if chunk.keys:
            del chunk.parsed()[key]
        else:
            # O(1) tombstone, not O(N) list.remove; render() compacts and
            # __iter__ skips empty chunks.
            chunk.raw = ""
            chunk.doc = None

    @override
    def __iter__(self) -> Iterator[str]:
        # Snapshot under the lock: yielding live chunks while a peer
        # appends/tombstones them would race the caller's iteration.
        with self._lock:
            keys: list[str] = list(self._preamble)
            keys.extend(key for chunk in self._chunks if chunk.keys for key in chunk.keys)
            yield from keys

    @override
    def __len__(self) -> int:
        with self._lock:
            return len(self._preamble) + len(self._index)

    @override
    def __contains__(self, key: object) -> bool:
        with self._lock:
            return key in self._preamble or key in self._index

    def unwrap(self) -> dict[str, Any]:
        """Plain Python values, like ``TOMLDocument.unwrap``."""
        with self._lock:
            return {
                key: value.unwrap() if isinstance(value, Item) else value
                for key, value in self.items()
            }

    def render(self) -> str:
        """The document text: untouched records verbatim, touched records re-dumped.

        Also remembers the text's :func:`split_records` result when it follows
        from the pieces, so the replication digest of a write does not segment
        the whole document again.
        """
        with self._lock:
            preamble = tomlkit.dumps(self._preamble)
            live_chunks = [chunk for chunk in self._chunks if chunk.keys]
            if len(live_chunks) != len(self._chunks):
                self._chunks = live_chunks
            pieces = [
                chunk.raw if chunk.doc is None else tomlkit.dumps(chunk.doc)
                for chunk in live_chunks
            ]
            text = preamble + "".join(pieces)
            chunks = _rendered_chunks(preamble, live_chunks, pieces)
            if chunks is not None:
                split = _records(preamble, chunks)
                if split is not None:
                    _remember_split(text, split)
            return text


def _first_key(header: str) -> str | None:
    """The first dotted component of a table header body, or None if unparsable."""
    text = header.lstrip(" \t")
    if not text:
        return None
    quote = text[0]
    if quote in "\"'":
        end = text.find(quote, 1)
        # Without an escape the key is the quoted text; a control character
        # fails the record's own parse, so the document still falls back.
        if end > 0 and (quote == "'" or "\\" not in text[1:end]):
            return text[1:end]
        end = 1
        while end < len(text):
            char = text[end]
            if quote == '"' and char == "\\":
                end += 2
                continue
            if char == quote:
                break
            end += 1
        else:
            return None
        try:
            return str(tomllib.loads(f"k = {text[: end + 1]}")["k"])
        except tomllib.TOMLDecodeError:
            return None
    end = 0
    while end < len(text) and text[end] in BARE_TOML_KEY_CHARS:
        end += 1
    return text[:end] or None


def _segment(text: str) -> tuple[str, list[_Chunk]] | None:
    """Split at top-level headers; None when the text cannot be split exactly."""
    if '"""' in text or "'''" in text:
        return None
    preamble = ""
    chunks: list[_Chunk] = []
    chunks_append = chunks.append
    key = ""
    key_len = 0
    key_is_bare = False
    key_quoted = ""
    key_quoted_len = 0
    start = 0
    seen: set[str] = set()
    seen_add = seen.add
    line_breaks = _LINE_BREAKS
    bare_match = _BARE_KEY_MATCH
    if "\r" not in text and "\n [" not in text and "\n\t[" not in text:
        text_find = text.find
        text_len = len(text)
        pos = 0
        if text.startswith("["):
            line = 0
            bstart = 2 if text_len > 1 and text[1] == "[" else 1
            bend = text_find("\n", bstart)
            body = text[bstart:] if bend < 0 else text[bstart:bend]
            pos = text_len if bend < 0 else bend
            first = _first_key(body)
            if first is None:
                return None
            seen_add(first)
            key = first
            key_len = len(first)
            key_is_bare = bool(key_len) and bare_match(first) is not None
            if not key_is_bare and '"' not in first and "\\" not in first:
                key_quoted = f'"{first}"'
                key_quoted_len = key_len + 2
            else:
                key_quoted = ""
                key_quoted_len = 0
            start = 0
        while True:
            idx = text_find("\n[", pos)
            if idx < 0:
                break
            line = idx + 1
            bstart = idx + 3 if idx + 2 < text_len and text[idx + 2] == "[" else idx + 2
            bend = text_find("\n", bstart)
            body = text[bstart:] if bend < 0 else text[bstart:bend]
            pos = text_len if bend < 0 else bend
            if (
                key_quoted
                and body.startswith(key_quoted)
                and len(body) > key_quoted_len
                and body[key_quoted_len] in ".]"
            ):
                continue
            if (
                key_is_bare
                and body.startswith(key)
                and len(body) > key_len
                and body[key_len] in ".]"
            ):
                continue
            first = _first_key(body)
            if first is None:
                return None
            if first == key:
                continue
            if first in seen:
                return None
            seen_add(first)
            if key:
                chunks_append(_Chunk(text[start:line], key))
            else:
                preamble = text[start:line]
            key = first
            key_len = len(first)
            key_is_bare = bool(key_len) and bare_match(first) is not None
            if not key_is_bare and '"' not in first and "\\" not in first:
                key_quoted = f'"{first}"'
                key_quoted_len = key_len + 2
            else:
                key_quoted = ""
                key_quoted_len = 0
            start = line
        if key:
            chunks_append(_Chunk(text[start:], key))
        else:
            preamble = text[start:]
        return preamble, chunks
    for header in _HEADER_BODY.finditer(text):
        line = header.start()
        if line:
            prev = text[line - 1]
            if prev not in line_breaks:
                if prev not in " \t":
                    continue
                while line and text[line - 1] in " \t":
                    line -= 1
                if line and text[line - 1] not in line_breaks:
                    continue
        body = header[1]
        if (
            key_quoted
            and body.startswith(key_quoted)
            and len(body) > key_quoted_len
            and body[key_quoted_len] in ".]"
        ):
            continue
        if key_is_bare and body.startswith(key) and len(body) > key_len and body[key_len] in ".]":
            continue
        first = _first_key(body)
        if first is None:
            return None
        if first == key:
            continue
        if first in seen:
            return None
        seen_add(first)
        if key:
            chunks_append(_Chunk(text[start:line], key))
        else:
            preamble = text[start:line]
        key = first
        key_len = len(first)
        key_is_bare = bool(key_len) and bare_match(first) is not None
        if not key_is_bare and '"' not in first and "\\" not in first:
            key_quoted = f'"{first}"'
            key_quoted_len = key_len + 2
        else:
            key_quoted = ""
            key_quoted_len = 0
        start = line
    if key:
        chunks_append(_Chunk(text[start:], key))
    else:
        preamble = text[start:]
    return preamble, chunks


def split_records(text: str) -> Split | None:
    """*text* split at its top-level records: preamble, its values, ``(key, text, value)`` each.

    Every value is what ``tomllib.loads(text)`` holds under its key. A record is
    parsed on its own, once per process for each exact text; values are shared
    between calls and must not be mutated. None when the text cannot be split
    exactly: a piece fails its own parse (a value spanning a split line leaves one
    piece unterminated), a record parses to other keys, or the preamble defines
    a record's key.
    """
    key = _split_key(text)
    with _RECORDS_LOCK:
        split = _SPLITS.get(key)
        if split is not None:
            _SPLITS.move_to_end(key)
            return split
    segmented = _segment(text)
    split = None if segmented is None else _records(*segmented)
    if split is not None:
        _remember_split(text, split, key=key)
    return split


def segment_records(text: str) -> tuple[str, list[tuple[str, str]]] | None:
    """*text* split at its top-level records without parsing: preamble, ``(key, record text)`` each.

    None when the headers do not split it exactly (as for :func:`split_records`).
    Pieces are not checked to parse alone: a caller parses the ones it uses.
    """
    segmented = _segment(text)
    if segmented is None:
        return None
    preamble, chunks = segmented
    return preamble, [(chunk.keys[0], chunk.raw) for chunk in chunks]


def _remember_split(text: str, split: Split, *, key: tuple[int, str] | None = None) -> None:
    split_key = _split_key(text) if key is None else key
    with _RECORDS_LOCK:
        _SPLITS[split_key] = split
        _SPLITS.move_to_end(split_key)
        while len(_SPLITS) > _SPLITS_MAX:
            _SPLITS.popitem(last=False)


def _rendered_chunks(preamble: str, chunks: list[_Chunk], pieces: list[str]) -> list[_Chunk] | None:
    """What :func:`_segment` makes of ``preamble + "".join(pieces)``, from the pieces alone.

    An untouched chunk is a segment of the text it was split from. A re-dumped
    piece is segmented on its own. The pieces' segments are the whole text's when
    the preamble holds no header, each piece but the last ends a line, every
    chunk starts at a header and no key repeats. None otherwise, or when the
    text cannot be segmented.
    """
    pre = _segment(preamble)
    if pre is None or pre[1] or (pieces and preamble and not preamble.endswith(("\n", "\r"))):
        return None
    result: list[_Chunk] = []
    last = len(pieces) - 1
    for position, (chunk, piece) in enumerate(zip(chunks, pieces, strict=True)):
        if position < last and not piece.endswith(("\n", "\r")):
            return None
        if chunk.doc is None:
            result.append(chunk)
            continue
        segmented = _segment(piece)
        if segmented is None or segmented[0]:
            return None
        result.extend(segmented[1])
    if not result or len({chunk.keys[0] for chunk in result}) != len(result):
        return None
    return result


def _records(preamble: str, chunks: list[_Chunk]) -> Split | None:
    """Parse segmented *chunks* into a :data:`Split`; None when a piece does not parse alone."""
    global _RECORDS_CHARS
    try:
        head = rendered_toml.loads(preamble)
    except tomllib.TOMLDecodeError:
        return None
    with _RECORDS_LOCK:
        records_get = _RECORDS.get
        known = [records_get(chunk.raw) for chunk in chunks]
    records: list[tuple[str, str, Any]] = []
    parsed: list[tuple[str, Any]] = []
    bulk_values: dict[str, Any] | None = None
    missing_chunks = [
        (chunk.keys[0], chunk.raw)
        for chunk, record in zip(chunks, known, strict=True)
        if record is None
    ]
    if len(missing_chunks) >= 32:
        missing_keys = [k for k, _ in missing_chunks]
        if len(set(missing_keys)) == len(missing_keys) and all(
            raw.endswith(("\n", "\r")) for _, raw in missing_chunks[:-1]
        ):
            try:
                candidate = rendered_toml.loads("".join(raw for _, raw in missing_chunks))
            except tomllib.TOMLDecodeError:
                candidate = None
            if (
                candidate is not None
                and len(candidate) == len(missing_keys)
                and all(k in candidate for k in missing_keys)
            ):
                bulk_values = candidate
    for chunk, record in zip(chunks, known, strict=True):
        key = chunk.keys[0]
        if key in head:
            return None
        if record is None:
            if bulk_values is not None:
                record = (chunk.raw, bulk_values[key])
                parsed.append(record)
            else:
                try:
                    values = rendered_toml.loads(chunk.raw)
                except tomllib.TOMLDecodeError:
                    return None
                if list(values) != [key]:
                    return None
                record = (chunk.raw, values[key])
                parsed.append(record)
        records.append((key, *record))
    with _RECORDS_LOCK:
        for record in known:
            if record is not None and record[0] in _RECORDS:
                _RECORDS.move_to_end(record[0])
        for raw, value in parsed:
            if raw not in _RECORDS:
                _RECORDS[raw] = (raw, value)
                _RECORDS_CHARS += len(raw)
        while _RECORDS_CHARS > _RECORDS_MAX_CHARS:
            evicted, _ = _RECORDS.popitem(last=False)
            _RECORDS_CHARS -= len(evicted)
    return preamble, head, tuple(records)


def loads(text: str, *, copy: bool = True) -> dict[str, Any]:
    """``tomllib.loads(text)``, copied from :func:`split_records` when it split *text* recently.

    A store write splits its new text (for the replication digest or its own
    parse), so the reads of the version it wrote copy record values instead of
    parsing the whole document.  The result is the caller's to mutate.  With
    ``copy=False`` a recent split's record values are shared, not copied:
    only the top-level dict is the caller's, and the values must stay read-only.
    """
    split = None
    if len(text) >= LAZY_MIN_CHARS:
        key = _split_key(text)
        with _RECORDS_LOCK:
            split = _SPLITS.get(key)
            if split is not None:
                _SPLITS.move_to_end(key)
    if split is None:
        return rendered_toml.loads(text)
    _preamble, head, records = split
    if not copy:
        doc = dict(head)
        doc.update((key, value) for key, _raw, value in records)
        return doc
    doc = {key: clone_plain(value) for key, value in head.items()}
    for key, _raw, value in records:
        doc[key] = clone_plain(value)
    return doc


def parse_roundtrip(
    text: str, validate: Callable[[dict[str, Any]], Any] | None = None
) -> dict[str, Any]:
    """Parse *text* for round-trip editing, optionally validating the result.

    Return a :class:`LazyDocument` for a large, exactly segmentable document.
    Its validator receives a plain ``tomllib`` view with shared values that
    must stay read-only. Smaller or unsplittable documents use a full
    ``TOMLDocument``, which is passed to the validator. A multiline string or
    a record split across non-adjacent headers can prevent segmentation. The
    fallback retains tomlkit's parse errors for invalid TOML.
    """
    if len(text) >= LAZY_MIN_CHARS and (split := split_records(text)) is not None:
        preamble, head, records = split
        plain = dict(head)
        plain.update((key, value) for key, _raw, value in records)
        lazy = LazyDocument(preamble, [_Chunk(raw, key) for key, raw, _value in records], plain)
        if list(lazy._preamble) == list(head):
            if validate is not None:
                validate(plain)
            # Typed as dict; writers use only mapping operations, which
            # LazyDocument implements, and render() serializes it.
            return cast("dict[str, Any]", lazy)
    doc = tomlkit.parse(text)
    if validate is not None:
        validate(doc)
    return doc


def render(doc: Any) -> str:
    """Render a round-trip document, writing a :class:`LazyDocument`'s untouched records verbatim."""
    if isinstance(doc, LazyDocument):
        return doc.render()
    if type(doc) is dict and _is_plain_toml_value(doc):
        try:
            return rtoml.dumps(doc)
        except (rtoml.TomlSerializationError, ValueError, TypeError) as exc:
            logger.debug("rtoml render failed (%s); falling back to tomlkit", exc)
    return tomlkit.dumps(doc)


def peek(doc: Any, key: str) -> Any:
    """Read-only record *key* of a round-trip document; see :meth:`LazyDocument.peek`."""
    return doc.peek(key) if isinstance(doc, LazyDocument) else doc[key]

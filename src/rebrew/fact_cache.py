"""Persistent per-source facts, addressed by content.

Commands that derive something from each C source alone (declaration blocks,
identifier counts, security findings) keep it under
``$XDG_CACHE_HOME/rebrew/source-facts/``, one file per kind and project, so the
next run parses only sources whose bytes changed. The files live outside the
project because a cloned tree must not supply its own scan results. A fact is
keyed by the SHA-256 of the source, and the file by the code that derived it:
every ``rebrew.c_syntax`` module, the caller's modules, and the Rebrew, parser
and interpreter versions. Outside a command scope
(:data:`rebrew.cache_scope.PERSISTENT_CACHES`) nothing is read or written.
Delete the directory at any time.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Self
lazy import contextlib
lazy import hashlib
lazy import importlib.metadata
lazy import logging
lazy import os
lazy import sys
lazy import threading
lazy from collections.abc import Callable
lazy from functools import partial
lazy from types import TracebackType

lazy import msgspec

lazy from rebrew.cache_scope import AT_COMMAND_END, PERSISTENT_CACHES
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.utils import atomic_write_bytes, resolved_path, xdg_cache_home

#: Size bound of one file, read or written.
_FILE_LIMIT = 128 << 20
#: Facts kept beyond the ones a run used (another target, a narrower scan).
_SPARE_FACTS = 20_000
#: Files kept; saving past this deletes the least recently written.
_MAX_FILES = 64
_DECODERS = ("tree-sitter", "tree-sitter-c", "capstone")
#: Open :func:`command_facts` caches by name.
_COMMAND_FACTS: dict[str, FactCache] = {}
_COMMAND_FACTS_LOCK = threading.Lock()


def _code_identity(modules: tuple[str, ...]) -> str:
    """Digest of the code whose change must retire the stored facts."""
    from rebrew import __version__

    digest = hashlib.sha256(f"{__version__}\0{sys.version}".encode())
    for name in _DECODERS:
        digest.update(f"\0{name} {importlib.metadata.version(name)}".encode())
    package = Path(__file__).parent
    for path in (Path(__file__), *sorted((package / "c_syntax").glob("*.py")), *map(Path, modules)):
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


class FactCache:
    """Facts of one kind for the sources of one project, saved on a clean exit.

    *modules* are the ``__file__`` of the modules that compute the facts.
    Facts must be plain ``dict``/``list``/``str``/``int``/``bool``/``None``
    data and depend on the source bytes only. A hit returns a value the caller
    owns; a ``None`` fact is not stored. Threads may share :meth:`get`; two
    that miss together both compute.
    Any cache failure recomputes.
    """

    def __init__(self, root: Path, name: str, *modules: str) -> None:
        self._facts: dict[bytes, bytes] = {}
        self._used: dict[bytes, bytes] = {}
        self._changed = False
        self._identity: str | None = None
        if not PERSISTENT_CACHES.get():
            return
        try:
            project = hashlib.sha256(os.fsencode(resolved_path(root))).hexdigest()[:32]
            directory = xdg_cache_home() / "rebrew" / "source-facts"
            self._path = directory / f"{name}.{project}.cache"
            self._identity = _code_identity(modules)
            with self._path.open("rb") as stream:
                blob = stream.read(_FILE_LIMIT + 1)
            if len(blob) <= _FILE_LIMIT and blob[:32] == hashlib.sha256(blob[32:]).digest():
                identity, facts = msgspec.msgpack.decode(
                    memoryview(blob)[32:], type=tuple[str, dict[bytes, bytes]]
                )
                if identity == self._identity:
                    self._facts = facts
        except OSError, ValueError, importlib.metadata.PackageNotFoundError:
            pass

    def get(self, source: bytes, compute: Callable[[], Any]) -> Any:
        """The stored fact for *source*, or ``compute()``'s result, which is then stored."""
        if self._identity is None:
            return compute()
        key = hashlib.sha256(source).digest()
        fact = self._find(key, Any)
        if fact is None:
            fact = compute()
            self._put(key, fact)
        return fact

    def find(self, source: bytes, kind: Any = Any) -> Any:
        """The stored fact for *source* decoded as the type *kind*, or None."""
        return None if self._identity is None else self._find(hashlib.sha256(source).digest(), kind)

    def put(self, source: bytes, fact: Any) -> None:
        """Store *fact* for *source*."""
        if self._identity is not None:
            self._put(hashlib.sha256(source).digest(), fact)

    def _find(self, key: bytes, kind: Any) -> Any:
        stored = self._used.get(key) or self._facts.get(key)
        if stored is None:
            return None
        self._used[key] = stored
        return msgspec.msgpack.decode(stored, type=kind)

    def _put(self, key: bytes, fact: Any) -> None:
        if fact is None:
            return
        # An undecodable source byte (a surrogate escape) has no stored form.
        with contextlib.suppress(ValueError):
            self._used[key] = msgspec.msgpack.encode(fact)
            self._changed = True

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self, kind: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        if kind is None:
            self.save()

    def save(self) -> None:
        """Write the facts when this run added any."""
        if self._changed and self._identity is not None:
            self._changed = False
            self._save(self._identity)

    def _save(self, identity: str) -> None:
        facts = dict(self._used)
        for key, stored in self._facts.items():
            if len(facts) >= len(self._used) + _SPARE_FACTS:
                break
            facts.setdefault(key, stored)
        payload = msgspec.msgpack.encode((identity, facts))
        if len(payload) + 32 > _FILE_LIMIT:
            return
        try:
            atomic_write_bytes(
                self._path, hashlib.sha256(payload).digest() + payload, mode=0o600, durable=False
            )
            files = sorted(self._path.parent.glob("*.cache"), key=lambda p: p.stat().st_mtime_ns)
            for stale in files[:-_MAX_FILES]:
                stale.unlink(missing_ok=True)
        except OSError as exc:
            logging.getLogger(__name__).debug("cannot write %s: %s", self._path, exc)


_DISABLED_FACTS = FactCache.__new__(FactCache)
_DISABLED_FACTS._facts = {}
_DISABLED_FACTS._used = {}
_DISABLED_FACTS._changed = False
_DISABLED_FACTS._identity = None


def image_key(info: BinaryInfo, *parts: Any) -> bytes:
    """:meth:`FactCache.get` key of a fact about a loaded image, its layout and *parts*."""
    return msgspec.json.encode(
        [
            hashlib.sha256(info.data).hexdigest(),
            [info.arch, info.format, info.endian],
            list(info.sections.values()),
            info.data_directories,
            *parts,
        ]
    )


def command_facts(name: str, *modules: str) -> FactCache:
    """The one *name* cache of the running command, saved when the command ends.

    For a reader called once per source with no batch to scope a
    :class:`FactCache` to. The working directory names the project.
    """
    if not PERSISTENT_CACHES.get():
        return _DISABLED_FACTS
    with _COMMAND_FACTS_LOCK:
        facts = _COMMAND_FACTS.get(name)
        if facts is None:
            facts = FactCache(Path.cwd(), name, *modules)
            _COMMAND_FACTS[name] = facts
            AT_COMMAND_END.append(partial(_close_command_facts, name))
        return facts


def _close_command_facts(name: str) -> None:
    with _COMMAND_FACTS_LOCK:
        facts = _COMMAND_FACTS.pop(name)
    facts.save()

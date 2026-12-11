"""compiler/context.py: the declarations document a compile is pinned to.

Model and loader for ``--context``: :class:`CompileContext` carries the text
``compile`` prepends to a unit and its digest, which ``test``/``verify``
record beside a verdict.  ``rebrew export context`` (``rebrew.context``) produces
the document.
"""

from __future__ import annotations

from dataclasses import dataclass
lazy import hashlib
lazy from pathlib import Path

#: Name of the context's declarations when merged into the source
#: (``compile.contextualized_source``) and of the generated document; shared so
#: they cannot drift.
CONTEXT_UNIT_NAME = "ctx.c"


@dataclass(frozen=True, slots=True)
class CompileContext:
    """The project-supplied types/prototypes a compile is pinned to.

    Attributes:
        path: File the context was read from.
        text: Exact text the compile prepends (empty means "no declarations",
            which leaves the compile unit and its cache key unchanged).
        sha256: Hex digest of ``text`` encoded with
            ``errors="surrogateescape"`` (also used to read it), so it covers
            the file's original bytes and an undecodable legacy context still
            pins a compile instead of erroring.  Recorded beside a verdict to
            name the context it was earned under; a changed digest is a
            different compile input, not a still-valid match.

    """

    path: Path
    text: str
    sha256: str


def context_sha256(text: str) -> str:
    """SHA-256 hex digest of a context document.

    Encodes with ``errors="surrogateescape"``, matching
    :func:`load_compile_context`, so a legacy-encoded context round-trips and
    the digest names the bytes the compile consumed; strict UTF-8 would reject
    the preserved surrogates.
    """
    return hashlib.sha256(text.encode("utf-8", errors="surrogateescape")).hexdigest()


def load_compile_context(path: Path | None) -> CompileContext | None:
    """Read *path* as the compile context, or return ``None``.

    ``None`` only when *path* is ``None``.  An empty file yields an empty
    ``text``: its digest pins "an empty context was supplied" while the
    compile unit stays byte-identical to the bare source.  A missing named
    file fails loud instead of compiling without the requested context.
    """
    if path is None:
        return None
    text = path.read_text(encoding="utf-8", errors="surrogateescape")
    return CompileContext(path=path, text=text, sha256=context_sha256(text))

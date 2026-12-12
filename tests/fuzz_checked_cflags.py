"""Atheris (libFuzzer) target: caller-supplied compiler flag gate.

``rebrew.ops.core.checked_cflags`` is the trust boundary for every
bearer-supplied cflags string: the ``rebrew.check_cflags`` op and the
compile handlers hand ``req.cflags`` to it, and the normalized tokens go
verbatim to a compiler invocation (locally and on the remote backend).
A token that names a file, an output, an include dir, a plugin, or a
pass-through to another program must be refused with ``OpsError``;
anything else escaping (a regex error, a Unicode-normalization crash,
...) is a 500 instead of the documented 400.  Accepted output must be
idempotent, within ``CFLAGS_MAX_CHARS`` NFC characters, and every token
must keep the plain-option shape: an accepted token reaching the
compiler must not be able to hide a path or a second dispatch after its
leading ``/`` or ``-``.

Same harness body and invariants as ``tests/test_fuzz_checked_cflags.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  The first byte selects how the
rest is fed: selector 0 decodes the whole input as UTF-8 with
surrogateescape, so NFD spellings, lone surrogates, NULs and control
characters reach the gate exactly as a JSON string body can carry
them; every other selector decodes with ``errors="replace"``, the
lossy path a non-UTF-8 transport lands on.

    uv run --frozen --group fuzz --group dev python tests/fuzz_checked_cflags.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_checked_cflags.py tests/fixtures/checked_cflags -runs=1000

Seed corpus: ``tests/fixtures/checked_cflags/*.txt`` (committed real
flag shapes: plain MSVC/POSIX options, file-naming refusals, an
over-long spelling, and an NFD spelling at the NFC limit -- never
production traffic).
"""

from __future__ import annotations

import re
import unicodedata

from fuzz_harness import run_main

from rebrew.ops.core import CFLAGS_MAX_CHARS, OpsError, checked_cflags

_MAX_INPUT = 65536
_TOKEN = re.compile(r"[/-][A-Za-z0-9_:=.+-]+")


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point.

    No exception other than ``OpsError`` may escape.  An accepted string
    must re-check to itself (pair assertion across the gate boundary:
    the compiler receives exactly the normalized tokens), stay within
    the NFC character bound, and keep every token a plain option.
    """
    if len(data) > _MAX_INPUT:
        return
    if not data:
        data = b"/O1"
    selector, body = data[0], data[1:]
    errors = "surrogateescape" if selector == 0 else "replace"
    text = body.decode("utf-8", errors)
    try:
        out = checked_cflags(text)
    except OpsError:
        return
    # Pair: re-feeding the accepted output yields itself verbatim.
    assert checked_cflags(out) == out
    assert len(unicodedata.normalize("NFC", out)) <= CFLAGS_MAX_CHARS
    for token in out.split():
        assert _TOKEN.fullmatch(token), token
        assert "/" not in token[1:] and "\\" not in token, token


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)

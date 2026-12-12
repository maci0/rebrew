"""Atheris (libFuzzer) target: HTTP body charset decoding.

``rebrew.utils.decode_http_body`` decodes a capped reply body with the
charset an untrusted server declared in its ``Content-Type`` header
(recompile service and Ghidra client replies).  A hostile ``charset``
must never raise past its callers, who pinned replacement semantics:
bytes-to-bytes codecs (``base64_codec``, ``rot13``) lookup cleanly but
are not text encodings, a text encoding can refuse the replacement
handler (``idna``), and a surrogate/control name is unusable.  A BOM
outranks the declared charset.

Same harness body and invariants as ``tests/test_fuzz_http_body.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  The first bytes select the
surface: a selector picks a declared-charset token, the next byte
picks the header casing, and the rest is the body handed to the decoder.

    uv run --frozen --group fuzz --group dev python tests/fuzz_http_body.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_http_body.py tests/fixtures/http_body -runs=1000

Seed corpus: ``tests/fixtures/http_body/*`` (committed real response
shapes, never production traffic).
"""

from __future__ import annotations

import codecs

from fuzz_harness import run_main

from rebrew.utils import decode_http_body

_MAX_INPUT = 65536

#: Declared charsets drawn from real and hostile headers: legitimate
#: labels, bytes-to-bytes codecs, handler-refusing text encodings,
#: and unknown names.
_CHARSETS: tuple[str, ...] = (
    "utf-8",
    "windows-1252",
    "iso-8859-1",
    "shift_jis",
    "utf-16",
    "utf-32",
    "base64_codec",
    "rot13",
    "hex_codec",
    "idna",
    "punycode",
    "unicode_escape",
    "utf-7",
    "bogus-xyz",
    "",
)


def _headers(charset: str, *, upper: bool) -> dict[str, str]:
    key = "Content-Type" if upper else "content-type"
    value = "text/plain"
    if charset:
        value += f"; charset={charset}"
    return {key: value}


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point.

    Pair assertions across the trust boundary: the same body re-decoded
    under the same headers yields the identical text, and a BOM-prefixed
    body decodes identically under every declared charset (the BOM
    outranks the declaration, so the hostile name cannot change it).
    """
    if len(data) > _MAX_INPUT:
        return
    if not data:
        data = b"\x00\x00hi"
    selector, casing, body = data[0], data[1] if len(data) > 1 else 0, data[2:]
    charset = _CHARSETS[selector % len(_CHARSETS)]
    headers = _headers(charset, upper=bool(casing & 1))
    # No exception may escape: any LookupError/UnicodeError here is the bug.
    text = decode_http_body(body, headers)
    assert isinstance(text, str)
    assert decode_http_body(body, headers) == text
    # Pair: a UTF-16 BOM body is declaration-independent.
    bom_body = b"\xff\xfe" + '{"a": 1}'.encode("utf-16-le")
    assert decode_http_body(bom_body, headers) == '{"a": 1}'
    assert decode_http_body(bom_body, _headers("base64_codec", upper=True)) == '{"a": 1}'
    # Pair: repairing an unusable charset to UTF-8 changes nothing for
    # bodies that carry no BOM and no declared-text decode.
    if charset in {"base64_codec", "rot13", "idna", "bogus-xyz"} and not body.startswith(
        (
            codecs.BOM_UTF32_LE,
            codecs.BOM_UTF32_BE,
            codecs.BOM_UTF16_LE,
            codecs.BOM_UTF16_BE,
            codecs.BOM_UTF8,
        )
    ):
        assert text == body.decode("utf-8", errors="replace")


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)

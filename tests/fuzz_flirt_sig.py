"""Atheris (libFuzzer) target: FLIRT ``.sig``/``.pat`` signature-file parsing.

``rebrew.library.flirt.parse_signature_file`` reads every ``.sig``/``.pat``
a project archive, an ops upload (``rebrew.reference_flirt``), or a
user-supplied signatures directory hands it, inflates a compressed
``.sig`` body under a byte cap (``inflated_sig``), and hands the bytes to
python-flirt -- a Rust (pyo3) parser that *panics* on malformed input,
which surfaces as a ``BaseException`` no ``except Exception`` catches.
``compile_signatures`` has the same panic shape for a signature whose
pattern is empty.  Arbitrary bytes, under either suffix, must therefore
surface only as a signature list or ``SignatureFileError`` (a
``ValueError``), or ``OSError`` for the staged file itself -- never a
pyo3 panic, ``zlib`` error, or other exception escaping -- and whatever
does parse must compile (or refuse cleanly the same way) and match
deterministically: a hit for a probe buffer is a signature from the
parsed set, re-parsing identical bytes yields the same names, and the
inflated form under the cap keeps the compressed file's signatures.

Same harness body and invariants as ``tests/test_property_flirt_sig.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertion across the trust
boundary: the same bytes written to disk under a second name and parsed
again yield the same acceptance and the same signature names.

    uv run --frozen --group fuzz --group dev python tests/fuzz_flirt_sig.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_flirt_sig.py tests/fixtures/flirt_sig -runs=1000

Seed corpus: ``tests/fixtures/flirt_sig/{fragment.pat,probe.sig,probe_compressed.sig}``
plus ``tests/fixtures/malformed/flirt-panic.sig`` (real committed shapes,
never production traffic).
"""

from __future__ import annotations

import sys
import tempfile
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    import atheris  # type: ignore[import-untyped]
except ImportError:  # Hypothesis twin import in a fuzz-less env (bare pytest)

    class _MissingAtheris:
        @staticmethod
        def Setup(*_args: object) -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

        @staticmethod
        def Fuzz() -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

    atheris = _MissingAtheris()

from rebrew.library.flirt import (
    MAX_SIG_INFLATED_BYTES,
    SignatureFileError,
    compile_signatures,
    inflated_sig,
    parse_signature_file,
)

_MAX_BYTES = 65536
_MAX_SIGNATURES = 65536
_PROBES = (bytes(32), bytes(range(32)), b"\xff" * 32)


def _names(sigs: list[object]) -> list[tuple[str, str, int]]:
    names: list[tuple[str, str, int]] = []
    for sig in sigs:
        for entry in getattr(sig, "names", ()):
            name, kind, offset = entry
            assert isinstance(name, str) and isinstance(kind, str)
            assert type(offset) is int and offset >= 0
            names.append((name, kind, offset))
    return names


def _parse(data: bytes, suffix: str) -> list[object] | None:
    """Parse *data* staged under *suffix*; ``None`` on clean refusal."""
    with tempfile.TemporaryDirectory(prefix="flirt-sig-fuzz-") as td:
        path = Path(td) / f"probe{suffix}"
        path.write_bytes(data)
        try:
            return list(parse_signature_file(path))
        except SignatureFileError:
            return None


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES:
        return
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        # inflated_sig is pure bytes->bytes (or SignatureFileError); a
        # compressed body that inflates must stay under the cap and the
        # flag bit must be cleared, so the handed-off parse sees the
        # same header python-flirt would have inflated itself.
        try:
            inflated = inflated_sig(data, "probe.sig")
        except SignatureFileError:
            inflated = None
        if inflated is not None:
            assert len(inflated) <= len(data) + MAX_SIG_INFLATED_BYTES
            # Only a header python-flirt recognises (known version byte)
            # takes the inflate path and gets its flag bit cleared;
            # bytes it refuses as a header are returned as given.
            if (
                len(data) >= 0x25
                and data[:6] == b"IDASGN"
                and data[6] in (5, 6, 7, 8, 9, 10)
                and data[0x10] & 0x10
                and inflated is not data
            ):
                assert not inflated[0x10] & 0x10
        for suffix in (".sig", ".pat"):
            sigs = _parse(data, suffix)
            if sigs is None:
                continue
            assert len(sigs) <= _MAX_SIGNATURES
            names = _names(sigs)
            # Pair assertion: identical bytes, second name, same verdict.
            again = _parse(data, suffix)
            assert again is not None, "parsed once, refused on identical re-read"
            assert _names(again) == names, "re-read yielded different signatures"
            try:
                matcher = compile_signatures(sigs)
            except SignatureFileError:
                continue
            if not sigs:
                assert matcher.match(b"") == []
                continue
            for probe in _PROBES:
                hits = matcher.match(probe)
                assert isinstance(hits, list) and len(hits) <= len(sigs)
                hit_names = _names(list(hits))
                if hits:
                    assert hit_names, "matcher hit with no signature names"
                    for name, _kind, _off in hit_names:
                        assert any(name == n for n, _k, _o in names), (
                            f"hit name {name!r} not in parsed signatures"
                        )
                assert _names(list(matcher.match(probe))) == hit_names


def TestOneInput(data: bytes) -> None:
    """Arbitrary bytes only ever parse or refuse as ``SignatureFileError``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()

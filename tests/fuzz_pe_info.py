"""Atheris (libFuzzer) target: whole-file binary identity dump.

``rebrew.binary.pe_info.pe_info`` parses whatever binary the user points
``rebrew binary pe`` at (PE via LIEF, ELF, Mach-O, NE, plain MZ) and walks
the parsed object's sections, directories, exports, resources, Rich header
and load config.  Arbitrary bytes either yield a payload or refuse with
``ValueError`` (``UnsupportedBinaryFormat`` is one) -- never another
exception escaping LIEF or the payload builders, and never a payload that
is not JSON-serializable or that misreports the file's own size.

Same harness body and invariants as tests/test_property_pe_info.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertion across the trust
boundary: the same bytes parsed a second time yield the same payload.

    uv run --frozen --group fuzz --group dev python tests/fuzz_pe_info.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_pe_info.py tests/fixtures/mini_pe.exe -runs=1000

Seed corpus: tests/fixtures/{mini_pe.exe,mini.elf,mini_ne.exe,tc16_hello.exe}
(real committed shapes, never production traffic).
"""

from __future__ import annotations

import json
import sys
import tempfile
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

from rebrew.binary.pe_info import pe_info

_IDENTITY_KEYS = {"format", "arch", "bits", "image_base", "entry_point", "size"}


def _run(blob: bytes) -> dict[str, object] | None:
    """``pe_info`` over *blob* on disk; ``None`` when it reports ``ValueError``."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "target.bin"
        path.write_bytes(blob)
        try:
            return pe_info(path)
        except ValueError:
            return None


def run_one_input(data: bytes) -> None:
    """Only failure mode is ``ValueError``; a parsed payload carries the
    identity keys, reports the file's own size, round-trips through JSON,
    and is identical when the same bytes are parsed again.

    Pair assertion across the trust boundary: ``_run`` writes the fuzzed
    bytes to disk and ``pe_info`` reads them back, so the payload on the
    second parse must equal the first -- a first-run success that becomes
    a rejection (or a different payload) on identical bytes is a crash the
    fuzzer must see, not pass over.
    """
    payload = _run(data)
    if payload is None:
        return
    assert payload.keys() >= _IDENTITY_KEYS
    assert payload["size"] == len(data)
    assert json.loads(json.dumps(payload, sort_keys=True)) == payload
    repeat = _run(data)
    assert repeat is not None, (
        "pe_info parsed on the first run and rejected the same bytes on the second"
    )
    if "binary" in payload:
        assert Path(str(payload["binary"])).name == Path(str(repeat["binary"])).name == "target.bin"
        payload.pop("binary")
        repeat.pop("binary")
    assert json.dumps(repeat, sort_keys=True) == json.dumps(payload, sort_keys=True)


def TestOneInput(data: bytes) -> None:
    """Atheris entry point; delegates to ``run_one_input``."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()

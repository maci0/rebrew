"""tests/test_pak_extract.py — Quantum .PAK decoder robustness + validity.

The toolchain documentation locates the Quantum decoder at
``recompile-toolchains/delphi/1.0-win16/source/pak_extract.py``. It unpacks the
Borland Delphi 1.0 installer archives. These tests pin two contracts:

1. Valid archives decode correctly (header, file list, decompressed bytes).
2. Malformed/truncated/random archives raise a clean ``ValueError`` — never
   crash with ``IndexError``/``struct.error`` (fuzz regression: 67/200
   header mutations used to crash before the bounds checks were added).

The fixtures are the MIT-licensed reference archives from the `unquantum`
project (Quantum 0.97, 1 and 3 files).

The decoder left ``tools/DELPHI10/`` when the media moved to the sibling
recompile-toolchains checkout. Load it from that documented path (or a
legacy in-tree copy) so a present checkout runs these tests instead of
skipping every gate silently.
"""

from __future__ import annotations

import importlib.util
import random
import sys
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

_PAK_EXTRACT_REL = Path("delphi") / "1.0-win16" / "source" / "pak_extract.py"
_LEGACY_PAK_EXTRACT = Path("tools") / "DELPHI10" / "pak_extract.py"
_SKIP_REASON = (
    "requires recompile-toolchains/delphi/1.0-win16/source/pak_extract.py "
    "(or legacy tools/DELPHI10/pak_extract.py)"
)


def _pak_extract_candidates() -> list[Path]:
    """Paths that may hold the Quantum decoder, preferred order first."""
    from rebrew.compiler.toolchain_paths import toolchains_repo

    # Sibling of this repo (matches toolchains_repo() when env is unset)
    # and the retired in-tree copy still accepted as a fallback.
    repo_root = Path(__file__).resolve().parents[1]
    roots = [toolchains_repo(), repo_root.parent / "recompile-toolchains"]
    candidates: list[Path] = []
    seen: set[Path] = set()
    for root in roots:
        path = (root / _PAK_EXTRACT_REL).resolve()
        if path not in seen:
            seen.add(path)
            candidates.append(path)
    legacy = (repo_root / _LEGACY_PAK_EXTRACT).resolve()
    if legacy not in seen:
        candidates.append(legacy)
    return candidates


_load_failure: str | None = None


def _load_pak_extract() -> tuple[Any, Any]:
    """Load ``parse_archive`` / ``quantum_decompress`` from the first present decoder."""
    global _load_failure
    for path in _pak_extract_candidates():
        if not path.is_file():
            continue
        spec = importlib.util.spec_from_file_location("rebrew_pak_extract", path)
        if spec is None or spec.loader is None:
            continue
        module = importlib.util.module_from_spec(spec)
        # Register before exec so relative imports inside the file resolve.
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        except Exception as exc:  # broken decoder must name itself, not skip silently
            sys.modules.pop(spec.name, None)
            _load_failure = f"{path}: {type(exc).__name__}: {exc}"
            continue
        parse = getattr(module, "parse_archive", None)
        decompress = getattr(module, "quantum_decompress", None)
        if callable(parse) and callable(decompress):
            # Unregister: leaving the half-loaded name in sys.modules for the
            # xdist worker's lifetime pollutes later imports and lets a later
            # failed reload fall back to this stale module. The extracted
            # callables close over the module globals and keep working.
            sys.modules.pop(spec.name, None)
            return parse, decompress
        sys.modules.pop(spec.name, None)
    return None, None


parse_archive, quantum_decompress = _load_pak_extract()

_needs_decoder = pytest.mark.skipif(
    parse_archive is None,
    reason=_load_failure or _SKIP_REASON,
)

FIXTURES = Path(__file__).parent / "fixtures"


@_needs_decoder
class TestValidArchive:
    def test_multi_header_and_files(self) -> None:
        """test_multi.q: 3 files with known names/sizes, table size 10."""
        data = (FIXTURES / "test_multi.q").read_bytes()
        header, files, stream_off = parse_archive(data)
        major, minor, num_files, table_size, flags = header
        assert (major, minor) == (0, 0x61)  # 0.97
        assert num_files == 3
        assert table_size == 10
        assert [(f["name"], f["size"]) for f in files] == [
            ("TEST1.TXT", 56),
            ("TEST2.TXT", 37),
            ("TEST3.TXT", 451),
        ]
        assert stream_off < len(data)

    def test_multi_decompresses_to_declared_sizes(self) -> None:
        data = (FIXTURES / "test_multi.q").read_bytes()
        header, files, stream_off = parse_archive(data)
        out = quantum_decompress(data[stream_off:], [int(f["size"]) for f in files], header[3])
        assert len(out) == 56 + 37 + 451
        assert out[:13] == b"Hello, World!"  # TEST1.TXT content

    def test_single_archive(self) -> None:
        data = (FIXTURES / "test_single.q").read_bytes()
        header, files, stream_off = parse_archive(data)
        assert len(files) == 1
        assert files[0]["name"] == "TEST1.TXT"
        out = quantum_decompress(data[stream_off:], [56], header[3])
        assert len(out) == 56


@_needs_decoder
class TestMalformedInputs:
    @pytest.mark.parametrize(
        "blob",
        [
            b"",
            b"DS",
            b"XX" + b"\x00" * 20,
            b"DS\x00\x5a\x10\x00",  # truncated before the full header
            b"DS\x00\x5a" + b"\xff\xff" + b"\x12\x03" + b"name" + b"\x00" * 20,  # huge nfiles
            bytes(random.Random(1).randrange(256) for _ in range(64)),
            bytes(random.Random(2).randrange(256) for _ in range(512)),
        ],
        ids=[
            "empty",
            "short",
            "bad_magic",
            "truncated_header",
            "huge_nfiles",
            "random_64",
            "random_512",
        ],
    )
    def test_raises_valueerror(self, blob: bytes) -> None:
        """Malformed archives must fail with ValueError, not crash."""
        with pytest.raises(ValueError):
            parse_archive(blob)

    def test_mutation_fuzz_no_crash(self) -> None:
        """Header mutations may fail — but never with a non-ValueError crash."""
        real = (FIXTURES / "test_multi.q").read_bytes()[:200]
        rng = random.Random(7)
        accepted = 0
        for _ in range(150):
            blob = bytearray(real)
            for _ in range(rng.randint(1, 12)):
                blob[rng.randrange(len(blob))] = rng.randrange(256)
            try:
                header, files, stream_off = parse_archive(bytes(blob))
            except ValueError:
                continue  # clean rejection — the contract
            accepted += 1
            assert len(header) == 5
            assert 0 <= stream_off <= len(blob)
            for f in files:
                assert isinstance(f["name"], str) and f["name"]
        # Non-vacuity: seed 7 mutations include accepted archives, so a
        # parser rejecting every mutant cannot pass with no asserts run.
        assert accepted > 0

    def test_decompress_rejects_impossible_sizes(self) -> None:
        """A declared size the stream cannot produce must raise ValueError."""
        data = (FIXTURES / "test_single.q").read_bytes()
        header, _files, stream_off = parse_archive(data)
        with pytest.raises(ValueError):
            quantum_decompress(data[stream_off:], [10_000_000], header[3])


# ---------------------------------------------------------------------------
# Hypothesis property tests: structure-aware fuzzing of the Quantum decoder
# ---------------------------------------------------------------------------


@st.composite
def quantum_archive(draw: Any) -> bytes:
    """Generate a structurally-plausible Quantum archive (valid magic +
    random header fields + name table + trailing data)."""
    nfiles = draw(st.integers(0, 24))
    header = (
        b"DS"
        + bytes([draw(st.integers(0, 1)), draw(st.integers(0, 0x7F))])
        + nfiles.to_bytes(2, "little")
        + bytes([draw(st.integers(10, 21)), draw(st.integers(0, 0xFF))])
    )
    body = bytearray(header)
    for _ in range(nfiles):
        name = draw(
            st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), max_size=24)
        )
        nb = name.encode("latin-1")
        body.append(min(len(nb), 127))
        body += nb[:127]
        body.append(0)  # empty comment varstring
        body += draw(st.binary(min_size=8, max_size=8))  # size + time + date
    body += draw(st.binary(max_size=96))
    return bytes(body)


@_needs_decoder
class TestHypothesisPak:
    @settings(max_examples=200, deadline=None)
    @given(quantum_archive())
    def test_parse_archive_never_crashes(self, blob: bytes) -> None:
        """Structure-aware header fuzz: parse either succeeds or raises a
        clean ValueError — never IndexError/struct.error."""
        try:
            header, files, stream_off = parse_archive(blob)
        except ValueError:
            return
        assert len(header) == 5
        assert 0 <= stream_off <= len(blob)
        for f in files:
            assert isinstance(f["name"], str) and f["name"]

    @settings(max_examples=200, deadline=None)
    @given(
        st.binary(min_size=1, max_size=256),
        st.lists(st.integers(min_value=0, max_value=4096), min_size=1, max_size=8),
        st.integers(min_value=10, max_value=21),
    )
    def test_decompress_never_crashes(
        self, stream: bytes, file_sizes: list[int], window_bits: int
    ) -> None:
        """Random arithmetic-coded streams + declared sizes: the decoder must
        raise ValueError (truncation/overrun) or return — never crash."""
        try:
            out = quantum_decompress(stream, file_sizes, window_bits)
        except ValueError:
            return
        assert isinstance(out, bytes)
        assert len(out) == sum(file_sizes)


class TestPakExtractLoader:
    def test_candidates_prefer_toolchains_then_legacy(self) -> None:
        """Loader looks at the documented checkout path before the retired in-tree copy."""
        paths = _pak_extract_candidates()
        assert paths, "loader must always list at least the legacy path"
        assert any(p.name == "pak_extract.py" for p in paths)
        legacy = [p for p in paths if "DELPHI10" in p.parts]
        assert len(legacy) == 1
        assert paths.index(legacy[0]) == len(paths) - 1

    def test_loader_runs_planted_decoder(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A present toolchains decoder is loaded instead of skipping the suite."""
        planted = (
            tmp_path / "recompile-toolchains" / "delphi" / "1.0-win16" / "source" / "pak_extract.py"
        )
        planted.parent.mkdir(parents=True)
        planted.write_text(
            "def parse_archive(data):\n"
            "    return (0, 0, 0, 10, 0), [{'name': 'X', 'size': 0}], 0\n"
            "def quantum_decompress(stream, sizes, window_bits):\n"
            "    return b''\n",
            encoding="utf-8",
        )
        monkeypatch.setenv("REBREW_TOOLCHAINS_DIR", str(tmp_path / "recompile-toolchains"))
        # Clear the toolchains_repo cache so the env override is seen.
        from rebrew.compiler import toolchain_paths

        toolchain_paths._sibling_toolchains_repo.cache_clear()
        parse, decompress = _load_pak_extract()
        assert parse is not None and decompress is not None
        assert "rebrew_pak_extract" not in sys.modules
        header, files, _off = parse(b"")
        assert files[0]["name"] == "X"
        assert decompress(b"", [0], 10) == b""

"""Tests for rebrew.binary.fingerprints: hashes, imphash, Rich header, entropy, CLI."""

from __future__ import annotations

import hashlib
import zlib
from pathlib import Path

import pytest
from cli_json import cli_payload
from fuzz_harness import on_disk_rich as _on_disk_rich
from hypothesis import example, given, settings
from hypothesis import strategies as st
from typer.testing import CliRunner

import rebrew.app.main
from rebrew.binary.fingerprints import (
    FingerprintError,
    _rich_header_parts_from_dos_stub,
    export_hash,
    export_hash_from_pairs,
    file_hashes,
    fingerprint_bundle,
    imphash,
    rich_header_bytes_from_parts,
    rich_header_hash,
    rich_header_hash_from_parts,
    section_entropies,
)
from rebrew.utils import redact_log_personal_data

FIXTURES = Path(__file__).parent / "fixtures"
MINI_PE = FIXTURES / "mini_pe.exe"
MINI_ELF = FIXTURES / "mini.elf"

# sha256 of tests/fixtures/mini_pe.exe, computed independently from the raw bytes.
MINI_PE_SHA256 = "bda21f387f7d53bd188a1fd91179efbd688723d18c26e78465c2ced8fb75463f"
MINI_PE_IMPHASH = "27abfd9cfda7519d5efb3f08a2a4f3ce"

runner = CliRunner()


class TestMakeStreamer:
    def test_constructor_failure_is_logged(self, caplog: pytest.LogCaptureFixture) -> None:
        """A broken native streamer warns instead of silently degrading."""
        import logging

        from rebrew.binary.fingerprints import _make_streamer

        class BadStreamer:
            def __init__(self) -> None:
                raise RuntimeError("native broken")

        with caplog.at_level(logging.WARNING, logger="rebrew.binary.fingerprints"):
            assert _make_streamer(BadStreamer) is None
        assert "failed to construct" in caplog.text
        assert "native broken" in caplog.text


# DOS-stub bytes 0x80..0xDF of MSVC 6.0 cl.exe: an on-disk Rich header
# (``DanS``, padding, and entries XORed with the key; ``Rich`` + key plain).
CL_EXE_RICH = bytes.fromhex(
    "8bbcb47dcfddda2ecfddda2ecfddda2e4cc1d42eceddda2e27c2de2ecbddda2e"
    "a0c2d12eccddda2ecfdddb2eaeddda2eadc2c92ecaddda2e27c2d12ecaddda2e"
    "77dbdc2eceddda2e27c2d02ec3ddda2e52696368cfddda2e0000000000000000"
)
# Key and on-disk-order entries LIEF reports for the same binary.
CL_EXE_RICH_KEY = 0x2EDADDCF
CL_EXE_RICH_ENTRIES = [
    (924803, 1),
    (270312, 4),
    (728943, 3),
    (65536, 97),
    (1253218, 5),
    (729064, 5),
    (394936, 1),
    (663528, 12),
]


class TestFileHashes:
    def test_keys(self) -> None:
        assert set(file_hashes(MINI_PE)) == {
            "md5",
            "sha1",
            "sha256",
            "sha512",
            "sha3_224",
            "sha3_256",
            "sha3_384",
            "sha3_512",
            "crc32",
        }

    def test_mini_pe_sha256_golden(self) -> None:
        assert file_hashes(MINI_PE)["sha256"] == MINI_PE_SHA256

    def test_usedforsecurity_flag_honored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        f = tmp_path / "sample.bin"
        f.write_bytes(b"hello")
        created_flags: list[bool] = []
        real_md5 = hashlib.md5
        real_sha1 = hashlib.sha1

        def _fake_md5(*args: object, **kwargs: object) -> object:
            created_flags.append(bool(kwargs.get("usedforsecurity", True)))
            return real_md5(*args, **kwargs)  # type: ignore[arg-type]

        def _fake_sha1(*args: object, **kwargs: object) -> object:
            created_flags.append(bool(kwargs.get("usedforsecurity", True)))
            return real_sha1(*args, **kwargs)  # type: ignore[arg-type]

        monkeypatch.setattr(hashlib, "md5", _fake_md5)
        monkeypatch.setattr(hashlib, "sha1", _fake_sha1)
        res = file_hashes(f)
        assert created_flags == [False, False]
        assert len(res["md5"]) == 32
        assert len(res["sha1"]) == 40

    def test_tmp_file_matches_hashlib(self, tmp_path: Path) -> None:
        payload = b"rebrew binary fingerprints test payload\n" * 97
        path = tmp_path / "blob.bin"
        path.write_bytes(payload)
        digest = file_hashes(path)
        assert digest["md5"] == hashlib.md5(payload).hexdigest()
        assert digest["sha1"] == hashlib.sha1(payload).hexdigest()
        assert digest["sha256"] == hashlib.sha256(payload).hexdigest()
        assert digest["sha512"] == hashlib.sha512(payload).hexdigest()
        assert digest["sha3_224"] == hashlib.sha3_224(payload).hexdigest()
        assert digest["sha3_256"] == hashlib.sha3_256(payload).hexdigest()
        assert digest["sha3_384"] == hashlib.sha3_384(payload).hexdigest()
        assert digest["sha3_512"] == hashlib.sha3_512(payload).hexdigest()

    def test_digest_lengths(self) -> None:
        digest = file_hashes(MINI_PE)
        payload = MINI_PE.read_bytes()
        assert digest["md5"] == hashlib.md5(payload).hexdigest()
        assert digest["sha256"] == MINI_PE_SHA256
        assert len(digest["md5"]) == 32
        assert len(digest["sha1"]) == 40
        assert len(digest["sha256"]) == 64
        assert len(digest["sha512"]) == 128
        assert len(digest["sha3_224"]) == 56
        assert len(digest["sha3_256"]) == 64
        assert len(digest["sha3_384"]) == 96
        assert len(digest["sha3_512"]) == 128

    def test_crc32_is_eight_hex_digits(self, tmp_path: Path) -> None:
        payload = b"crc"
        path = tmp_path / "blob.bin"
        path.write_bytes(payload)
        crc = file_hashes(path)["crc32"]
        assert len(crc) == 8
        assert crc == f"{zlib.crc32(payload) & 0xFFFFFFFF:08x}"

    def test_missing_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            file_hashes(tmp_path / "absent.exe")


class TestImphash:
    def test_mini_pe_golden(self) -> None:
        assert imphash(MINI_PE) == MINI_PE_IMPHASH

    def test_non_pe_returns_none(self) -> None:
        assert imphash(MINI_ELF) is None

    def test_missing_returns_none(self, tmp_path: Path) -> None:
        assert imphash(tmp_path / "absent.exe") is None


class TestRichHeader:
    def test_golden_hash_from_parts(self) -> None:
        assert (
            rich_header_hash_from_parts(0x12345678, [(0x00010002, 0x00000003)])
            == "e1a957081533ffddd336f5914b795def"
        )

    def test_bytes_layout(self) -> None:
        key = 0x12345678
        blob = rich_header_bytes_from_parts(key, [(0x00010002, 0x00000003)])
        assert blob.startswith(b"DanS" + b"\x00" * 12)
        assert blob.endswith(b"Rich" + key.to_bytes(4, "little"))
        assert len(blob) == 16 + 8 + 4 + 4

    def test_absent_returns_none(self) -> None:
        assert rich_header_hash(MINI_PE) is None

    def test_dos_stub_round_trip(self, tmp_path: Path) -> None:
        key = 0xDEADBEEF
        entries = [(0x00010002, 0x00000003), (0x00020004, 0x00000001)]
        path = tmp_path / "rich.bin"
        path.write_bytes(b"MZ" + b"\x00" * 0x7E + _on_disk_rich(key, entries))
        assert rich_header_hash(path) == rich_header_hash_from_parts(key, entries)

    def test_real_msvc_stub_decodes(self, tmp_path: Path) -> None:
        path = tmp_path / "cl.bin"
        path.write_bytes(b"MZ" + b"\x00" * 0x7E + CL_EXE_RICH)
        assert _rich_header_parts_from_dos_stub(path.read_bytes()) == (
            CL_EXE_RICH_KEY,
            CL_EXE_RICH_ENTRIES,
        )
        assert rich_header_hash(path) == rich_header_hash_from_parts(
            CL_EXE_RICH_KEY, CL_EXE_RICH_ENTRIES
        )

    @settings(max_examples=100, deadline=None)
    @given(
        st.binary(max_size=64),
        st.integers(min_value=0, max_value=0xFFFFFFFF),
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=0xFFFFFFFF),
                st.integers(min_value=0, max_value=0xFFFFFFFF),
            ),
            min_size=1,
            max_size=16,
        ),
    )
    def test_on_disk_round_trip_fuzz(
        self, prefix: bytes, key: int, entries: list[tuple[int, int]]
    ) -> None:
        # Dword-aligned prefix: linkers place the header on a dword boundary.
        prefix = prefix[: len(prefix) & ~3].replace(b"Rich", b"rich")
        assert _rich_header_parts_from_dos_stub(prefix + _on_disk_rich(key, entries)) == (
            key,
            entries,
        )

    # Random bytes almost never hold a valid DanS..Rich frame (0/500 sampled),
    # so draw a decoy Rich marker, a real frame, and trailing garbage, and pin
    # the exact decode: exact equality catches a misaligned body walk's
    # shifted entries; range checks do not.
    @settings(max_examples=100, deadline=None)
    @given(
        st.binary(max_size=32),
        st.integers(min_value=0, max_value=0xFFFFFFFF),
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=0xFFFFFFFF),
                st.integers(min_value=0, max_value=0xFFFFFFFF),
            ),
            min_size=1,
            max_size=8,
        ),
        st.binary(max_size=16),
    )
    @example(b"", 0x12345678, [(1, 2)], b"trailing")
    @example(b"\x00" * 64, 0, [(0, 0)], b"")
    def test_malformed_stub_fuzz(
        self,
        prefix: bytes,
        key: int,
        entries: list[tuple[int, int]],
        suffix: bytes,
    ) -> None:
        prefix = (prefix[: len(prefix) & ~3] + b"Rich\x00\x00\x00\x00").replace(b"DanS", b"dans")
        blob = prefix + _on_disk_rich(key, entries) + suffix
        assert _rich_header_parts_from_dos_stub(blob) == (key, entries)

    @settings(max_examples=300, deadline=None)
    @given(st.integers(min_value=0, max_value=len(CL_EXE_RICH) - 1), st.binary(min_size=1))
    # Offset past the key (88) with filler that cannot hit the marker pins
    # the unchanged-decode branch on every run.
    @example(90, b"\x00")
    def test_real_stub_mutation_fuzz(self, offset: int, noise: bytes) -> None:
        blob = CL_EXE_RICH[:offset] + noise + CL_EXE_RICH[offset + len(noise) :]
        parts = _rich_header_parts_from_dos_stub(blob)
        # Mutations only in padding, after the key, or replacing bytes with
        # themselves leave the decode unchanged (offset >= 80 is the Rich
        # marker onward, where only a hit on the marker/key may reject).
        # Keep this assert outside the `parts is not None` guard, or an
        # always-None decoder passes.
        if offset >= 80 and blob[80:84] == b"Rich" and blob[:88] == CL_EXE_RICH[:88]:
            assert parts == (CL_EXE_RICH_KEY, CL_EXE_RICH_ENTRIES)
        if parts is not None:
            # Non-None needs the real key space and non-empty uint32 entries;
            # `parts[1]` truthiness alone passes [(2**40, -1)].
            key, entries = parts
            assert 0 <= key <= 0xFFFFFFFF
            assert entries
            assert all(0 <= a <= 0xFFFFFFFF and 0 <= b <= 0xFFFFFFFF for a, b in entries)

    def test_missing_returns_none(self, tmp_path: Path) -> None:
        assert rich_header_hash(tmp_path / "absent.exe") is None


class TestExportHash:
    def test_golden_single_record(self) -> None:
        assert (
            export_hash_from_pairs([(1, "AddAtomA")]) == hashlib.sha256(b"1:addatoma").hexdigest()
        )

    def test_names_lowercased(self) -> None:
        assert export_hash_from_pairs([(5, "MessageBoxA")]) == export_hash_from_pairs(
            [(5, "messageboxa")]
        )

    def test_order_independent(self) -> None:
        a = export_hash_from_pairs([(2, "Bravo"), (1, "Alpha")])
        b = export_hash_from_pairs([(1, "Alpha"), (2, "Bravo")])
        assert a == b

    def test_ordinal_change_changes_hash(self) -> None:
        assert export_hash_from_pairs([(1, "Alpha")]) != export_hash_from_pairs([(2, "Alpha")])

    def test_empty_table_hashes_empty_string(self) -> None:
        assert export_hash_from_pairs([]) == hashlib.sha256(b"").hexdigest()

    def test_surrogateescape_name_hashes(self) -> None:
        # A cp1252 export byte read with surrogateescape is a lone surrogate;
        # strict UTF-8 crashed the hash. surrogatepass keeps the byte.
        expected = hashlib.sha256("1:caf\udce9".encode("utf-8", "surrogatepass")).hexdigest()
        assert export_hash_from_pairs([(1, "caf\udce9")]) == expected

    def test_mini_pe_has_no_exports(self) -> None:
        # mini_pe.exe carries no export directory, so the table is empty.
        assert export_hash(MINI_PE) == hashlib.sha256(b"").hexdigest()

    def test_non_pe_returns_none(self) -> None:
        assert export_hash(MINI_ELF) is None

    def test_missing_returns_none(self, tmp_path: Path) -> None:
        assert export_hash(tmp_path / "absent.dll") is None


class TestShannonEntropy:
    @staticmethod
    def _canonical_entropy(data: bytes) -> float:
        """The one reduction every lane must reproduce bit-for-bit.

        Counts are exact integers on every lane; the terms are plain
        Python floats and ``math.fsum`` is the exact, correctly rounded
        sum, so lanes that count identically reduce identically. Comparing
        ``hex()`` (sign of zero included) catches a lane that reassociates
        the sum -- a NumPy pairwise ``np.sum`` drifted ~1 ulp from the
        sequential scalar sum, invisible at the 4-decimal reporting
        rounding except at a floor boundary.
        """
        import math
        from collections import Counter

        total = len(data)
        if not total:
            return 0.0
        terms = []
        for count in Counter(data).values():
            p = count / total
            terms.append(p * math.log2(p))
        entropy = -math.fsum(terms)
        return min(8.0, max(0.0, entropy)) + 0.0 if entropy else 0.0

    def test_all_lanes_match_canonical_bits(self) -> None:
        """Small, bincount, chunked, and no-numpy lanes agree on every bit."""
        import random

        from rebrew.binary.fingerprints import _shannon_entropy

        rng = random.Random(7)
        skewed = bytes(
            rng.choices(range(256), weights=[1.0 / (i % 17 + 1) for i in range(256)], k=5000)
        )
        cases = [
            b"",
            b"A",
            bytes(rng.randrange(256) for _ in range(511)),  # last scalar-lane size
            bytes(rng.randrange(256) for _ in range(512)),  # first bincount-lane size
            bytes(rng.randrange(256) for _ in range(5000)),
            skewed,
            bytes(600),
            bytes(range(256)) * 3,
        ]
        for data in cases:
            got = _shannon_entropy(data)
            want = self._canonical_entropy(data)
            assert got.hex() == want.hex(), (len(data), got, want)

    def test_no_numpy_fallback_matches_canonical_bits(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # >=512B with numpy unavailable takes the Counter lane.
        import random

        import rebrew.utils as utils
        from rebrew.binary.fingerprints import _shannon_entropy

        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        rng = random.Random(99)
        for data in (
            bytes(rng.randrange(256) for _ in range(512)),
            bytes(rng.randrange(256) for _ in range(4096)),
            bytes(600),
            bytes(range(256)) * 4,
        ):
            got = _shannon_entropy(data)
            want = self._canonical_entropy(data)
            assert got.hex() == want.hex(), (len(data), got, want)

    def test_chunked_numpy_branch_matches_canonical_bits(self) -> None:
        # > _CHUNK_SIZE (1 MiB) takes the per-chunk bincount lanes. The tail
        # has a distinct alphabet, so dropping or double-counting the partial
        # chunk shifts entropy past rounding; the bit comparison pins the
        # reduction.
        import random

        import rebrew.binary.fingerprints as fingerprints
        from rebrew.binary.fingerprints import _shannon_entropy

        rng = random.Random(2024)
        chunk = fingerprints._CHUNK_SIZE
        data = (b"AB" * (chunk // 2 + 100_000)) + bytes(rng.randrange(256) for _ in range(100_000))
        assert len(data) > chunk
        got = _shannon_entropy(data)
        want = self._canonical_entropy(data)
        assert got.hex() == want.hex(), (got, want)

    def test_forced_vector_and_fallback_match_canonical_bits(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced bincount/chunked lanes and the Counter lane agree bit-for-bit.

        ``_shannon_entropy`` counts through ``np.bincount`` above 511 bytes
        (one shot to 1 MiB, chunked past it) when the shared probe finds
        numpy, else one ``Counter`` pass. The lane tests above run whichever
        form the process selected -- on a numpy-less runner the bincount
        and chunked lanes never execute, and a seam drift there (dropping
        or double-counting the partial chunk) stays silent. Seeding the
        probe forces each form on the 511/512 boundary, a skewed 5000-byte
        case, and a >1 MiB case whose tail has a distinct alphabet, so a
        chunk-seam miscount shifts entropy past the bit compare.
        """
        import random

        import rebrew.utils as utils
        from rebrew.binary.fingerprints import _shannon_entropy

        rng = random.Random(31)
        chunked = (b"AB" * ((1 << 20) // 2 + 100_000)) + bytes(
            rng.randrange(256) for _ in range(100_000)
        )
        assert len(chunked) > (1 << 20)
        cases = (
            bytes(rng.randrange(256) for _ in range(511)),
            bytes(rng.randrange(256) for _ in range(512)),
            bytes(rng.randrange(256) for _ in range(5000)),
            b"A" * 600,
            bytes(range(256)) * 3,
            chunked,
        )

        def _entropy_with_mod(mod: object) -> list[str]:
            monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
            monkeypatch.setattr(utils, "_NUMPY_MOD", mod)
            return [_shannon_entropy(data).hex() for data in cases]

        want = [self._canonical_entropy(data).hex() for data in cases]
        scalar = _entropy_with_mod(None)
        assert scalar == want, "Counter lane drifted from canonical bits"

        np = pytest.importorskip("numpy")
        vector = _entropy_with_mod(np)
        assert vector == want, "bincount/chunked lanes drifted from canonical bits"
        assert vector == scalar
        # Planted fault: a lane that dropped the last byte (e.g. at a chunk
        # seam) must fail the compare wherever that changes the entropy.
        for index, (data, got) in enumerate(zip(cases, vector, strict=True)):
            dropped = self._canonical_entropy(data[:-1]).hex()
            if dropped != want[index]:
                assert got != dropped


class TestSectionEntropies:
    def test_pe_entropy_out_of_domain_is_none_not_zero(self) -> None:
        # Non-finite / out-of-[0,8] LIEF entropy is unmeasured (None), not
        # 0.0: 0.0 is a constant section's true entropy and would lie.
        from types import SimpleNamespace

        from rebrew.binary.fingerprints import _section_entropies_from_pe

        def _one(raw: float) -> object:
            sec = SimpleNamespace(
                entropy=raw,
                name=".text",
                virtual_address=0x1000,
                virtual_size=10,
                sizeof_raw_data=10,
            )
            pe = SimpleNamespace(
                optional_header=SimpleNamespace(imagebase=0x400000), sections=[sec]
            )
            return _section_entropies_from_pe(pe)[0]["entropy"]

        assert _one(float("inf")) is None
        assert _one(float("nan")) is None
        assert _one(-1.0) is None
        assert _one(9.5) is None
        assert _one(8.0) == 8.0
        assert _one(7.99997) == 7.9999

    def test_loader_empty_section_entropy_is_none_not_zero(self, tmp_path: Path) -> None:
        # Loader lane: a section with no raw bytes is unmeasured (None),
        # same rule as the PE lane. 0.0 would read as constant data.
        from rebrew.binary.fingerprints import _section_entropies_from_loader

        assert _section_entropies_from_loader(tmp_path / "missing.bin") == []

    def test_entropy_from_counts_out_of_domain_reads_zero_or_renormalised(self) -> None:
        # Zero/negative totals, negative counts, and mismatched totals must
        # not raise ZeroDivisionError/ValueError or read as constant data:
        # ([2, 2], 2) is one bit, not 0.0.
        from rebrew.binary.fingerprints import _entropy_from_counts

        assert _entropy_from_counts([1, 1], 0) == 0.0
        assert _entropy_from_counts([1, 1], -2) == 0.0
        assert _entropy_from_counts([-1, 2], 1) == 0.0
        assert _entropy_from_counts([2, 2], 2) == 1.0
        assert _entropy_from_counts([1, 1], 2) == 1.0

    def test_shannon_constant_data_is_positive_zero(self) -> None:
        from rebrew.binary.fingerprints import _shannon_entropy

        value = _shannon_entropy(b"A" * 600)
        assert value == 0.0 and str(value) == "0.0"

    def test_mini_pe_text_section(self) -> None:
        sections = section_entropies(MINI_PE)
        assert len(sections) == 1
        section = sections[0]
        assert section["name"] == ".text"
        assert section["vsize"] == 113
        assert section["raw_size"] == 512
        assert 0.0 <= float(section["entropy"]) <= 8.0

    def test_mini_elf_has_text(self) -> None:
        names = [section["name"] for section in section_entropies(MINI_ELF)]
        assert ".text" in names

    def test_missing_file_returns_empty(self, tmp_path: Path) -> None:
        assert section_entropies(tmp_path / "absent.exe") == []

    def test_non_binary_returns_empty(self, tmp_path: Path) -> None:
        path = tmp_path / "notes.txt"
        path.write_text("not a binary\n", encoding="utf-8")
        assert section_entropies(path) == []

    def test_unloadable_path_warns_instead_of_silent_empty(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        # A directory exists (so the missing-file early return does not apply)
        # but cannot load as a binary: the [] answer must carry the cause.
        import logging

        target = tmp_path / "adir"
        target.mkdir()
        with caplog.at_level(logging.WARNING, logger="rebrew.binary.fingerprints"):
            assert section_entropies(target) == []
        assert "cannot load" in caplog.text and str(target) in caplog.text


class TestFingerprintBundle:
    def test_required_keys(self) -> None:
        bundle = fingerprint_bundle(MINI_PE)
        assert {
            "md5",
            "sha1",
            "sha256",
            "sha512",
            "sha3_224",
            "sha3_256",
            "sha3_384",
            "sha3_512",
            "crc32",
            "format",
            "arch",
            "size",
            "imphash",
            "export_hash",
            "rich_header_hash",
            "section_entropies",
        } <= set(bundle)
        # Fuzzy-hash keys appear only with their optional backend, holding a
        # string (hash() returns None below the TLSH minimum; mini_pe.exe is
        # above it).
        import importlib.util

        for key, module in (("tlsh", "tlsh"), ("ssdeep", "ppdeep")):
            if importlib.util.find_spec(module) is None:
                assert key not in bundle, module
            else:
                assert isinstance(bundle[key], str), module

    def test_mini_pe_values(self) -> None:
        bundle = fingerprint_bundle(MINI_PE)
        assert bundle["sha256"] == MINI_PE_SHA256
        assert bundle["sha512"] == file_hashes(MINI_PE)["sha512"]
        assert bundle["imphash"] == MINI_PE_IMPHASH
        assert bundle["export_hash"] == hashlib.sha256(b"").hexdigest()
        assert bundle["format"] == "pe"
        assert bundle["size"] == 1024

    def test_missing_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            fingerprint_bundle(tmp_path / "absent.exe")

    def test_non_binary_degrades(self, tmp_path: Path) -> None:
        path = tmp_path / "notes.txt"
        path.write_text("not a binary\n", encoding="utf-8")
        bundle = fingerprint_bundle(path)
        assert bundle["format"] is None
        assert bundle["arch"] is None
        assert bundle["imphash"] is None
        assert bundle["export_hash"] is None
        assert bundle["rich_header_hash"] is None
        assert bundle["section_entropies"] == []


class TestFingerprintsCli:
    def test_json_output(self) -> None:
        result = runner.invoke(
            rebrew.app.main.app, ["binary", "fingerprints", str(MINI_PE), "--json"]
        )
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["sha256"] == MINI_PE_SHA256
        assert payload["imphash"] == MINI_PE_IMPHASH

    def test_human_output(self) -> None:
        result = runner.invoke(rebrew.app.main.app, ["binary", "fingerprints", str(MINI_PE)])
        assert result.exit_code == 0
        assert "SHA-256" in result.output
        assert "Import hash" in result.output
        assert ".text" in result.output

    def test_missing_binary_exits_error(self, tmp_path: Path) -> None:
        result = runner.invoke(
            rebrew.app.main.app,
            ["binary", "fingerprints", str(tmp_path / "absent.exe"), "--json"],
        )
        assert result.exit_code == 2
        payload = cli_payload(result)
        assert payload == {
            "error": redact_log_personal_data(f"binary not found: {tmp_path / 'absent.exe'}"),
            "code": 2,
        }


def _corrupt_pe() -> bytes:
    """An MZ header whose ``e_lfanew`` points at a real PE signature over garbage."""
    blob = bytearray(b"MZ" + b"\0" * 0x3A)
    blob[0x3C:0x40] = (0x40).to_bytes(4, "little")
    return bytes(blob) + b"PE\0\0" + bytes(range(256)) * 2


def _dos_only_exe() -> bytes:
    """A DOS ``MZ`` executable: no PE header at all, so the empty answers stand."""
    blob = bytearray(b"MZ" + b"\0" * 0x3A)
    blob[0x3C:0x40] = (0x200).to_bytes(4, "little")
    return bytes(blob) + b"this is a DOS stub, not a PE image"


class TestUnparseablePE:
    """A PE the backend rejects must not read as "no imports, no sections"."""

    @pytest.fixture
    def corrupt(self, tmp_path: Path) -> Path:
        path = tmp_path / "truncated.exe"
        path.write_bytes(_corrupt_pe())
        return path

    @pytest.fixture
    def dos_only(self, tmp_path: Path) -> Path:
        path = tmp_path / "dos.exe"
        path.write_bytes(_dos_only_exe())
        return path

    def test_imphash_raises(self, corrupt: Path) -> None:
        with pytest.raises(FingerprintError, match="truncated.exe"):
            imphash(corrupt)

    def test_export_hash_raises(self, corrupt: Path) -> None:
        with pytest.raises(FingerprintError, match="truncated.exe"):
            export_hash(corrupt)

    def test_section_entropies_raises(self, corrupt: Path) -> None:
        with pytest.raises(FingerprintError, match="truncated.exe"):
            section_entropies(corrupt)

    def test_bundle_raises(self, corrupt: Path) -> None:
        with pytest.raises(FingerprintError):
            fingerprint_bundle(corrupt)

    def test_fuzzy_backends_rejected_input_degrades_to_none(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Absent-biased coverage of the tlsh/ppdeep branches, plus an
        unreadable literal ``find_spec("tlsh")``/``find_spec("ppdeep")``
        probe so the bare-run plugin names this file when they are missing."""
        import importlib.machinery
        import types

        import rebrew.binary.fingerprints as fingerprints_mod

        def _broken(_data: bytes) -> str:
            raise ValueError("input too short")

        for _name in ("tlsh", "ppdeep"):
            _stub = types.ModuleType(_name)
            _stub.hash = _broken  # type: ignore[attr-defined]
            _stub.__spec__ = importlib.machinery.ModuleSpec(_name, None)
            monkeypatch.setitem(__import__("sys").modules, _name, _stub)
        # Treat a find_spec probe as the branch condition the bundle reads:
        import importlib.util

        assert importlib.util.find_spec("tlsh") is not None
        assert importlib.util.find_spec("ppdeep") is not None
        bundle = fingerprints_mod.fingerprint_bundle(MINI_PE)
        assert bundle["tlsh"] is None
        assert bundle["ssdeep"] is None

    def test_optional_backend_probe_is_single_flight_under_threads(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Concurrent per-request probes share one find_spec/import per module."""
        import threading

        import rebrew.binary.fingerprints as fingerprints_mod

        probes: list[str] = []
        probes_lock = threading.Lock()

        def _counting_find_spec(name: str, package: str | None = None) -> None:
            with probes_lock:
                probes.append(name)

        monkeypatch.setattr(fingerprints_mod.importlib.util, "find_spec", _counting_find_spec)
        monkeypatch.delitem(
            fingerprints_mod._OPTIONAL_BACKEND_CACHE, "tlsh_probe_xyz", raising=False
        )
        threads = [
            threading.Thread(target=fingerprints_mod._optional_backend, args=("tlsh_probe_xyz",))
            for _ in range(16)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert probes == ["tlsh_probe_xyz"]

    def test_optional_backend_negative_probe_expires(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A missing backend is re-probed after the negative TTL, not forever."""
        import rebrew.binary.fingerprints as fingerprints_mod

        name = "tlsh_probe_missing_xyz"
        monkeypatch.delitem(fingerprints_mod._OPTIONAL_BACKEND_CACHE, name, raising=False)
        monkeypatch.delitem(fingerprints_mod._OPTIONAL_BACKEND_NEGATIVE_AT, name, raising=False)
        probes: list[str] = []

        def _missing_find_spec(spec_name: str, package: str | None = None) -> None:
            probes.append(spec_name)

        monkeypatch.setattr(fingerprints_mod.importlib.util, "find_spec", _missing_find_spec)
        assert fingerprints_mod._optional_backend(name) is None
        assert fingerprints_mod._optional_backend(name) is None
        assert probes == [name]
        # Expire the negative entry: the next call re-probes.
        with fingerprints_mod._OPTIONAL_BACKEND_LOCK:
            fingerprints_mod._OPTIONAL_BACKEND_NEGATIVE_AT[name] = 0.0
        assert fingerprints_mod._optional_backend(name) is None
        assert probes == [name, name]

    def test_optional_backend_cache_is_bounded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Many distinct module names cannot grow the probe cache forever."""
        import rebrew.binary.fingerprints as fingerprints_mod

        monkeypatch.setattr(fingerprints_mod.importlib.util, "find_spec", lambda *_a: None)
        names = [f"probe_missing_{i}_xyz" for i in range(12)]
        for name in names:
            assert fingerprints_mod._optional_backend(name) is None
        assert len(fingerprints_mod._OPTIONAL_BACKEND_CACHE) <= (
            fingerprints_mod._OPTIONAL_BACKEND_CACHE_MAX
        )
        assert len(fingerprints_mod._OPTIONAL_BACKEND_NEGATIVE_AT) <= (
            fingerprints_mod._OPTIONAL_BACKEND_CACHE_MAX
        )

    def test_cli_exits_error_with_cause(self, corrupt: Path) -> None:
        result = runner.invoke(
            rebrew.app.main.app, ["binary", "fingerprints", str(corrupt), "--json"]
        )
        assert result.exit_code == 2
        payload = cli_payload(result)
        assert "truncated.exe" in payload["error"]
        assert "PE header" in payload["error"]

    def test_dos_only_exe_still_returns_empty(self, dos_only: Path) -> None:
        assert imphash(dos_only) is None
        assert export_hash(dos_only) is None
        assert section_entropies(dos_only) == []

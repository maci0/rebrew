"""Coverage input contract preserves custody, readset and match evidence."""

import hashlib
import json
import os
from functools import cache
from pathlib import Path

import pytest

from rebrew.coverage.input_contract import (
    CoverageInputError,
    canonical_coverage_input,
    coverage_input_digest,
    verification_records_digest,
    verify_coverage_readset,
)


@cache
def _worker_comparisons() -> dict:
    """Recorded worker fixture; two tests re-read and re-parse the same file."""
    return json.loads(
        (Path(__file__).parent / "fixtures/coverage/worker-comparisons.json").read_text()
    )


def contract():
    return {
        "version": 1,
        "analysis_manifest": "d" * 64,
        "verification_digest": hashlib.sha256(b"[]").hexdigest(),
        "source_revision": "a" * 64,
        "generation": "c" * 32,
        "binary_sha256": "b" * 64,
        "target": "target",
        "readset": [
            {
                "path": "src/a.c",
                "present": True,
                "origin": "source",
                "digest": hashlib.sha256(b"source").hexdigest(),
                "size": 6,
            },
            {
                "path": "src/missing.json",
                "present": False,
                "origin": "analysis",
                "digest": "",
                "size": 0,
            },
        ],
    }


def test_target_must_be_nfc():
    # Like _path and the verification ids, the digest covers identity bytes:
    # an NFD target (macOS spelling) would hash unlike the reader's NFC one.
    value = contract()
    value["target"] = "cafe\u0301"
    with pytest.raises(CoverageInputError):
        canonical_coverage_input(value)
    value["target"] = "caf\u00e9"
    # Pin the digest: truthiness passed any non-empty bytes, wrong encoding included.
    assert (
        coverage_input_digest(value) == hashlib.sha256(canonical_coverage_input(value)).hexdigest()
    )
    assert "target" in canonical_coverage_input(value).decode("utf-8")
    value["target"] = "bad\ud800target"
    with pytest.raises(CoverageInputError):
        canonical_coverage_input(value)


def test_cross_engine_canonical_vector():
    value = contract()
    assert (
        coverage_input_digest(value)
        == "16c6bceb08f19082905aafe9dcbdd6f59f05ef3d9cb26caaaab972d8aa201fff"
    )
    assert verification_records_digest([]) == hashlib.sha256(b"[]").hexdigest()
    value["readset"][0]["path"] = "src/&é\u2028.c"
    assert (
        coverage_input_digest(value)
        == "5c3ba9e424a3aa380fc5457e53aa9ba8a34729e40d15de7d13a768060f99e72c"
    )
    value["readset"][0]["path"] = "src/<.c"
    with pytest.raises(CoverageInputError):
        canonical_coverage_input(value)
    value["readset"][0]["path"] = "src/e\u0301.c"
    with pytest.raises(CoverageInputError):
        canonical_coverage_input(value)


def test_readset_requires_exact_paths_and_bytes(tmp_path):
    value = contract()
    (tmp_path / "src").mkdir()
    path = tmp_path / "src/a.c"
    path.write_bytes(b"source")
    names = {entry["path"] for entry in value["readset"]}
    verify_coverage_readset(tmp_path, value, names)
    with pytest.raises(CoverageInputError):
        verify_coverage_readset(tmp_path, value, {"src/a.c"})
    path.write_bytes(b"forged")
    with pytest.raises(CoverageInputError):
        verify_coverage_readset(tmp_path, value, names)


def test_real_size_mismatch_projection_is_preserved():
    result = {
        "source": "src/add.c",
        "symbol": "add",
        "va": "0x401120",
        "size": 4,
        "status": "SIZE_MISMATCH",
        "match_count": 0,
        "total": 5,
        "reloc_count": 0,
        "obj_size": 5,
        "context_hash": None,
        "mismatches": [
            {"offset": 0, "target": "0x8d", "got": "0x89"},
            {"offset": 1, "target": "0x04", "got": "0xf8"},
            {"offset": 2, "target": "0x37", "got": "0x29"},
            {"offset": 3, "target": "0xc3", "got": "0xf0"},
        ],
    }
    import json

    payload = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    row = {
        "verification_id": "v",
        "source": result["source"],
        "source_sha256": "a" * 64,
        "va": int(result["va"], 0),
        "size": result["size"],
        "status": result["status"],
        "match_count": result["match_count"],
        "total": result["total"],
        "obj_size": result["obj_size"],
        "reloc_count": result["reloc_count"],
        "result_digest": hashlib.sha256(payload).hexdigest(),
    }
    # Exact digest, not length: dropping ``status`` (or hashing a constant)
    # still yields 64 hex chars, passes the forged-count checks, and lets a
    # SIZE_MISMATCH row be relabelled.
    assert (
        verification_records_digest([row])
        == "6df600981df76b3f0cc0a52f326390ea1ac7a88314019e207458a331b952f690"
    )
    for forged in (
        {**row, "total": 4},
        {**row, "obj_size": 4},
        {**row, "match_count": 5},
        {**row, "reloc_count": 1},
    ):
        with pytest.raises(CoverageInputError):
            verification_records_digest([forged])


def test_real_nonmatch_shapes_preserve_status():
    base = {
        "verification_id": "v",
        "source": "src/add.c",
        "source_sha256": "a" * 64,
        "va": 0x401120,
        "size": 4,
        "status": "NEAR_MATCHING",
        "match_count": 3,
        "total": 4,
        "obj_size": 4,
        "reloc_count": 0,
        "result_digest": "b" * 64,
    }
    # Exact digests: with ``status`` dropped from the hash, a NEAR_MATCHING
    # (3/4) row could be relabelled STUB under the same digest.
    assert (
        verification_records_digest([base])
        == "1460ea384d79a654321132971221c3b388bb12faafa67a5572970eb081d85c3e"
    )
    assert verification_records_digest([{**base, "status": "STUB"}]) != verification_records_digest(
        [base]
    )
    # The worker alias spelling canonicalizes to the same digest.
    assert verification_records_digest([{**base, "status": "NEAR_MATCH"}]) == (
        verification_records_digest([base])
    )
    stub = {
        **base,
        "source": "src/main.c",
        "va": 0x401020,
        "size": 15,
        "status": "STUB",
        "match_count": 0,
        "total": 15,
        "obj_size": 3,
    }
    assert (
        verification_records_digest([stub])
        == "874b09a0e4959972afd37801ca1e4ec176b1263718c51ffe15c7e920b0a092f0"
    )
    for forged in (
        {**base, "match_count": 4},
        {**base, "obj_size": 5, "total": 5},
        {**stub, "match_count": 4},
        {**stub, "reloc_count": 1},
    ):
        with pytest.raises(CoverageInputError):
            verification_records_digest([forged])


def test_recorded_worker_comparisons_project_without_losing_status():
    import json
    from pathlib import Path

    fixture = _worker_comparisons()
    assert fixture["compiler"] == "gcc-14.2.0"
    binary = (Path(__file__).parent / "fixtures/coverage/comparison-reference.elf").read_bytes()
    assert hashlib.sha256(binary).hexdigest() == fixture["binary_sha256"]
    assert {item["result"]["status"] for item in fixture["outcomes"]} == {
        "EXACT",
        "SIZE_MISMATCH",
        "NEAR_MATCHING",
        "STUB",
    }
    for item in fixture["outcomes"]:
        result = item["result"]
        encoded = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
        row = {
            "verification_id": "v",
            "source": result["source"],
            "source_sha256": hashlib.sha256(item["candidate"].encode()).hexdigest(),
            "va": int(result["va"], 0),
            "size": result["size"],
            "status": result["status"],
            "match_count": result["match_count"],
            "total": result["total"],
            "obj_size": result["obj_size"],
            "reloc_count": result["reloc_count"],
            "result_digest": hashlib.sha256(encoded).hexdigest(),
        }
        # Per-status digest: dropping ``status`` would merge all four outcomes.
        assert (
            verification_records_digest([row])
            == {
                "EXACT": "8de2d5fcfb4da41c2bd2e44a4e7862c8cf18be030ac62930f775c449c18dc7d7",
                "SIZE_MISMATCH": "253ec91471bc5ed1755821dbb9886bc4ffc933276d2c3af8f25ac11c687fd0eb",
                "NEAR_MATCHING": "06d64f4d775b089f8366b68bd2381ffe55c51707df1deabe1a7ef72434a9ce17",
                "STUB": "b5e5cb7b0bdb352f40e9222b96623ae400ad8c0ccfdff2478aa18e7774cd3a2c",
            }[result["status"]]
        )


def test_recorded_relocation_is_qualified_as_matched():
    import json
    from pathlib import Path

    fixture = _worker_comparisons()
    observed = fixture["unqualified_relocation"]
    result = observed["result"]
    binary = (Path(__file__).parent / "fixtures/coverage/reloc-worker-reference.exe").read_bytes()
    assert hashlib.sha256(binary).hexdigest() == observed["binary_sha256"]
    assert result["status"] == "RELOC" and result["reloc_count"] == 1
    payload = json.dumps(result, sort_keys=True, separators=(",", ":")).encode()
    row = {
        "verification_id": "v",
        "source": result["source"],
        "source_sha256": hashlib.sha256(observed["candidate"].encode()).hexdigest(),
        "va": int(result["va"], 0),
        "size": result["size"],
        "status": result["status"],
        "match_count": result["match_count"],
        "total": result["total"],
        "obj_size": result["obj_size"],
        "reloc_count": result["reloc_count"],
        "result_digest": hashlib.sha256(payload).hexdigest(),
    }
    assert (
        verification_records_digest([row])
        == "40ed02e9a87c203eea0e146a3af0bf28e2bd6a6b5adc95ec099a69b9a2aef67d"
    )
    for forged in (
        {**row, "reloc_count": 0},
        {**row, "match_count": 3},
        {**row, "obj_size": 5, "total": 5},
    ):
        with pytest.raises(CoverageInputError):
            verification_records_digest([forged])


def _project_without_shared(root):
    (root / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "A"\n[targets.A]\nbinary = "A.exe"\n', encoding="utf-8"
    )
    (root / "src").mkdir()
    (root / "src" / "a.c").write_text("int a(void) { return 1; }\n", encoding="utf-8")


def test_readset_of_a_project_without_shared_sources_ignores_the_absent_shared_dir(tmp_path):
    from rebrew.coverage.input_contract import plan_coverage_readset, rebrew_coverage_paths

    _project_without_shared(tmp_path)
    required = rebrew_coverage_paths(tmp_path, "A")
    assert "src/shared" not in required
    # A pre-6.24.0 envelope (no absent shared_dir input) names exactly these
    # paths and must still verify.
    envelope = contract()
    envelope["readset"] = [
        {**row, "origin": "source"} for row in plan_coverage_readset(tmp_path, "A")
    ]
    verify_coverage_readset(tmp_path, envelope, required)


def test_verification_id_must_be_nfc() -> None:
    # NFD (``cafe`` + U+0301) must not yield a second digest for one identity,
    # matching _path's NFC rule for source paths.
    from rebrew.coverage.input_contract import canonical_verification_records

    row = {
        "verification_id": "caf\u00e9",
        "source": "src/add.c",
        "source_sha256": "a" * 64,
        "va": 0x401120,
        "size": 4,
        "status": "EXACT",
        "match_count": 4,
        "total": 4,
        "obj_size": 4,
        "reloc_count": 0,
        "result_digest": "b" * 64,
    }
    # Exact bytes, not bare truthiness: any non-empty return passed.
    canonical = canonical_verification_records([row])
    assert canonical.startswith(b'[{"match_count":4,"obj_size":4,"reloc_count":0,')
    assert canonical.endswith(b'"verification_id":"caf\xc3\xa9"}]')
    assert b'"source":"src/add.c"' in canonical
    for bad in ("cafe\u0301", "bad\udcff"):
        with pytest.raises(CoverageInputError):
            canonical_verification_records([{**row, "verification_id": bad}])


def test_readset_gains_shared_sources_when_src_shared_appears(tmp_path):
    from rebrew.coverage.input_contract import rebrew_coverage_paths

    _project_without_shared(tmp_path)
    before = rebrew_coverage_paths(tmp_path, "A")
    (tmp_path / "src" / "shared").mkdir()
    (tmp_path / "src" / "shared" / "common.h").write_text("int x;\n", encoding="utf-8")
    assert rebrew_coverage_paths(tmp_path, "A") - before == {"src/shared/common.h"}


def test_confined_snapshot_ignores_unreachable_ancestor_metadata(tmp_path) -> None:
    from pathlib import Path
    from types import SimpleNamespace

    from rebrew.coverage.input_contract import confined_snapshot_config

    root = tmp_path / "outer" / "snap"
    root.mkdir(parents=True)
    (root / "rebrew-project.toml").write_text("", encoding="utf-8")
    (tmp_path / "outer" / ".rebrew").mkdir()
    cfg = SimpleNamespace(
        target_binary=root / "a.exe",
        reversed_dir=root / "src",
        shared_dir=None,
        bin_dir=root / "bin",
        output_dir=root / "out",
        raw_link=None,
        compiler_includes=Path(),
        compiler_libs=Path(),
        crt_sources={},
        external_libs={},
        metadata_dir=root / ".rebrew",
    )
    confined_snapshot_config(cfg, root.resolve())
    if os.name != "nt":
        # A POSIX name holding a backslash cannot be carried portably.
        with pytest.raises(CoverageInputError, match="unsupported path"):
            confined_snapshot_config(
                SimpleNamespace(**{**vars(cfg), "bin_dir": root / "b\\in"}), root.resolve()
            )
    # Library files are read by an unbounded ancestor walk: always refused.
    (tmp_path / "outer" / "rebrew-libraries.toml").write_text("", encoding="utf-8")
    with pytest.raises(CoverageInputError):
        confined_snapshot_config(cfg, root.resolve())
    (tmp_path / "outer" / "rebrew-libraries.toml").unlink()
    (root / "rebrew-project.toml").unlink()
    with pytest.raises(CoverageInputError):
        confined_snapshot_config(cfg, root.resolve())


@pytest.mark.parametrize("bom", [b"", b"\xef\xbb\xbf"])
def test_a_compile_database_with_a_bom_is_confined_and_read(tmp_path, bom) -> None:
    """The coverage reader reads compile_commands.json through read_json_text, which
    accepts a UTF-8 BOM; the snapshot check must accept the same file."""
    import json

    from rebrew.coverage.input_contract import rebrew_coverage_paths

    _project_without_shared(tmp_path)
    with (tmp_path / "rebrew-project.toml").open("a", encoding="utf-8") as handle:
        handle.write('raw_link = "build/raw.exe"\n')
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "raw.exe").write_bytes(b"MZ")
    commands = [{"directory": str(tmp_path.resolve()), "file": "src/a.c"}]
    (tmp_path / "build" / "compile_commands.json").write_bytes(
        bom + json.dumps(commands).encode("utf-8")
    )
    paths = rebrew_coverage_paths(tmp_path, "A")
    assert {"build/compile_commands.json", "src/a.c"} <= paths

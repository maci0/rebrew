"""Organization previews preserve inputs and expose cross-target link constraints."""

from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from bin_util import append_pe_section, make_pe
from hash_seeds import outputs_under_hash_seeds
from tree_snapshot import snapshot_with_stat

from rebrew.config import ProjectConfig
from rebrew.metadata.bindings import SourceRefusal
from rebrew.metadata.functions import record_function_identity, set_fields
from rebrew.source.organization import check_reorganization, review_organization


def _project(tmp_path: Path) -> tuple[ProjectConfig, ProjectConfig, list[Path]]:
    source = tmp_path / "src"
    source.mkdir()
    files = [source / "a.c", source / "b.c"]
    for path, name in zip(files, ["a", "b"], strict=True):
        path.write_text(f"int {name}(void) {{ return 1; }}\n")
    configs = [
        ProjectConfig(root=tmp_path, reversed_dir=source, module=marker, target_name=marker)
        for marker in ("A", "B")
    ]
    for marker, addresses in [("A", [0x401000, 0x401100]), ("B", [0x501100, 0x501000])]:
        for path, name, va in zip(files, ["a", "b"], addresses, strict=True):
            record_function_identity(
                tmp_path,
                module=marker,
                va=va,
                file=f"src/{path.name}",
                name=name,
                symbol=f"_{name}",
                kind="FUNCTION",
                size=4,
            )
    return configs[0], configs[1], files


class TestOrganizationReview:
    def test_conflicting_orders_are_explicit_and_preview_writes_nothing(
        self, tmp_path: Path
    ) -> None:
        a, b, files = _project(tmp_path)
        before = snapshot_with_stat(tmp_path)
        report = review_organization([a, b], files, destination=Path("src/merged.c"))
        assert report["cycle"] and not report["common_definition_order"]
        assert any(p["kind"] == "conflicting_target_orders" for p in report["problems"])
        assert not report["safe_to_reorganize"] and not report["source_changed"]
        assert before == snapshot_with_stat(tmp_path)

    def test_one_target_order_does_not_claim_link_safety(self, tmp_path: Path) -> None:
        a, _b, files = _project(tmp_path)
        report = review_organization([a], files)
        assert report["common_definition_order"] == ["src/a.c::a", "src/b.c::b"]
        assert not report["problems"] and not report["unknown"]
        assert not report["safe_to_reorganize"]
        assert not report["targets"][0]["raw_link_before"]["available"]
        assert "raw" in report["targets"][0]["raw_link_after"]

    def test_foreign_bodies_and_original_settings_are_not_silently_combined(
        self, tmp_path: Path
    ) -> None:
        a, b, files = _project(tmp_path)
        foreign = a.reversed_dir / "foreign.c"
        foreign.write_text("int foreign(void) { return 2; }\n")
        record_function_identity(
            tmp_path,
            module="B",
            va=0x501200,
            file="src/foreign.c",
            name="foreign",
            symbol="_foreign",
            kind="FUNCTION",
            size=4,
        )
        set_fields(tmp_path, 0x501200, {"cflags": "/Od /Gd"}, module="B")
        report = review_organization([a, b], [*files, foreign], destination=Path("src/merged.c"))
        assert any(
            p["kind"] == "foreign_definitions_in_merged_tu" and p["target"] == "A"
            for p in report["problems"]
        )
        assert any(p["kind"] == "incompatible_tu_compile_settings" for p in report["problems"])
        assert len(report["targets"][1]["contexts"]) == 3

    def test_inputs_include_headers_and_raw_baselines(self, tmp_path: Path) -> None:
        a, _b, files = _project(tmp_path)
        header = a.reversed_dir / "api.h"
        header.write_text("int shared(void);\n")
        files[0].write_text('#include "api.h"\n' + files[0].read_text())
        raw = tmp_path / "raw.exe"
        raw.write_bytes(make_pe(b"\xc3"))
        a.raw_link = raw
        report = review_organization([a], files)
        assert str(header) in report["input_hashes"] and str(raw) in report["input_hashes"]
        first = report["input_digest"]
        header.write_text("int shared(int x);\n")
        assert review_organization([a], files)["input_digest"] != first

    def test_shared_candidates_preserve_distinct_native_bindings(self, tmp_path: Path) -> None:
        a, b, files = _project(tmp_path)
        files[1].write_text(files[0].read_text())
        # Review deliberately reports metadata whose b binding now lacks its definition.
        report = review_organization([a, b], files, shared=True)
        assert len(report["definitions"]) == 1
        assert any(row.get("name") == "b" for row in report["unknown"])


class TestRawOrganizationCheck:
    def test_complete_unchanged_images_keep_source_verdicts_separate(self, tmp_path: Path) -> None:
        before, after = tmp_path / "before.exe", tmp_path / "after.exe"
        before.write_bytes(make_pe(b"\xc3\xcc\xcc\xcc"))
        after.write_bytes(before.read_bytes())
        result = check_reorganization(before, after)
        assert result["match"] and result["regions"][0]["different_or_missing"] == 0
        assert not result["reference_verified"] and not result["verdicts_changed"]

    def test_initialized_data_drift_fails_even_when_text_is_identical(self, tmp_path: Path) -> None:
        before, after = tmp_path / "before.exe", tmp_path / "after.exe"
        code = make_pe(b"\xc3\xcc\xcc\xcc")
        before.write_bytes(append_pe_section(code, ".data", b"\x01\x02\x03\x04" + bytes(508)))
        after.write_bytes(append_pe_section(code, ".data", b"\x01\x02\x03\x05" + bytes(508)))
        result = check_reorganization(before, after)
        assert not result["match"]
        regions = {row["section"]: row for row in result["regions"]}
        assert regions[".text"]["different_or_missing"] == 0
        assert regions[".data"]["different_or_missing"] == 1

    def test_region_same_bytes_matches_scalar_count_at_large_and_short_sections(
        self, tmp_path: Path
    ) -> None:
        """Region ``same_bytes`` equals the scalar per-byte count exactly.

        ``check_reorganization`` counts common bytes with NumPy lanes
        (``count=min(a, b)``) for every region; the small drift case above
        exercises that path only at 512B.  Large sections cross chunk and
        lane boundaries, short batches (1B) and a short final section
        (``after`` shorter than ``before``) pin the ``count`` truncation:
        a lane drift counting past ``common`` or dropping the tail changes
        ``different_or_missing`` and flips the raw-link verdict.
        """
        import random

        rng = random.Random(11)
        code = make_pe(b"\xc3" + bytes(rng.randrange(256) for _ in range(5000)))
        # 5120B is file-aligned, so append_pe_section's raw range is
        # exactly the bytes written (no trailing padding to account for).
        before_data = bytes(rng.randrange(256) for _ in range(5120))
        after_data = bytearray(before_data)
        for off in (0, 4095, 4096, 5119):
            after_data[off] ^= 0xFF
        before = tmp_path / "before.exe"
        after = tmp_path / "after.exe"
        before.write_bytes(append_pe_section(code, ".data", before_data))
        after.write_bytes(append_pe_section(code, ".data", bytes(after_data)))

        def _scalar_same(a: bytes, b: bytes) -> int:
            return sum(1 for x, y in zip(a, b, strict=False) if x == y)

        result = check_reorganization(before, after)
        assert not result["match"]
        regions = {row["section"]: row for row in result["regions"] if row["section"] == ".data"}
        assert regions
        row = regions[".data"]
        assert row["same_bytes"] == _scalar_same(before_data, bytes(after_data))
        assert (
            row["different_or_missing"]
            == max(len(before_data), len(after_data)) - row["same_bytes"]
        )

        # Short section: one changed byte in a 1B-equivalent window (first
        # byte, padded tail) must move the count by one; a lanes-only final
        # reduction would hide it.
        short_before = append_pe_section(code, ".data", b"\x01" + bytes(511))
        short_after = append_pe_section(code, ".data", b"\x02" + bytes(511))
        before.write_bytes(short_before)
        after.write_bytes(short_after)
        row = {r["section"]: r for r in check_reorganization(before, after)["regions"]}[".data"]
        assert row["same_bytes"] == _scalar_same(b"\x01" + bytes(511), b"\x02" + bytes(511))
        # Planted fault: under-counting by one must fail the exact compare.
        assert row["same_bytes"] != _scalar_same(b"\x01" + bytes(511), b"\x02" + bytes(511)) - 1

    def test_region_same_bytes_forced_vector_and_fallback_match_scalar(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Forced NumPy and no-numpy XOR lanes equal the scalar count exactly.

        ``_region_same_bytes`` mirrors ``ne_compare._count_matching_bytes``
        through the shared probe; the end-to-end PE check above runs
        whichever lane the process already selected, so a chunk-seam or
        ``min``-tail drift in the other lane stays silent. Seeding the
        probe forces each lane; a short chunk size pins the seam loop;
        mismatched lengths exercise the truncated common prefix. Dropping
        one matching byte is a planted fault the compare must reject.
        """
        import random

        import rebrew.source.organization as org
        import rebrew.utils as utils
        from rebrew.source.organization import _region_same_bytes

        rng = random.Random(29)
        left = rng.randbytes(2000)
        right = bytearray(left)
        for i in (0, 511, 512, 1023, 1024, 1999):
            right[i] ^= 0xFF
        right = bytes(right)
        want = sum(x == y for x, y in zip(left, right, strict=False))
        longer = right + b"extra"
        want_longer = sum(x == y for x, y in zip(left, longer, strict=False))

        monkeypatch.setattr(org, "_REGION_MATCH_CHUNK", 1024)
        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        assert _region_same_bytes(left, right) == want
        assert _region_same_bytes(left, longer) == want_longer
        assert _region_same_bytes(left, left) == len(left)
        assert _region_same_bytes(b"", right) == 0

        np = pytest.importorskip("numpy")
        monkeypatch.setattr(utils, "_NUMPY_MOD", np)
        assert _region_same_bytes(left, right) == want
        assert _region_same_bytes(left, longer) == want_longer
        assert _region_same_bytes(left, left) == len(left)
        # Planted fault: flipping one more matching byte must fail the compare.
        planted = bytearray(right)
        planted[1] ^= 0xFF
        assert _region_same_bytes(left, bytes(planted)) != want

    def test_region_same_bytes_scalar_lane_short_batches_match_exact_count(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Below the lane threshold the scalar zip walk counts the common prefix.

        The forced test above uses 2000B, so every assertion there takes a
        chip lane; the <512B zip lane (and its mismatched-length truncation
        at short sizes) never runs under a forced probe. Pin it byte-exact
        against a hand count at the threshold seam: a zip ``strict=True``
        drift raises on the mismatched cases, an off-by-one count flips
        the raw-link ``different_or_missing`` verdict.
        """
        import random

        import rebrew.utils as utils
        from rebrew.source.organization import _region_same_bytes

        rng = random.Random(7)
        monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
        monkeypatch.setattr(utils, "_NUMPY_MOD", None)
        for n in (1, 2, 3, 511):
            left = rng.randbytes(n)
            right = bytearray(left)
            right[-1] ^= 0xFF
            assert _region_same_bytes(left, bytes(right)) == n - 1
            longer = bytes(right) + b"zz"
            assert _region_same_bytes(left, longer) == n - 1
            assert _region_same_bytes(b"", bytes(right)) == 0

    def test_invalid_images_cannot_pass_by_matching_errors(self, tmp_path: Path) -> None:
        before, after = tmp_path / "before.exe", tmp_path / "after.exe"
        before.write_bytes(b"garbage")
        after.write_bytes(b"garbage")
        with pytest.raises(ValueError, match="complete PE"):
            check_reorganization(before, after)

    def test_actual_truncated_section_does_not_claim_a_full_byte_check(
        self, tmp_path: Path
    ) -> None:
        before, after = tmp_path / "before.exe", tmp_path / "after.exe"
        before.write_bytes(make_pe(b"\xc3\xcc\xcc\xcc"))
        after.write_bytes(before.read_bytes()[:513])
        with pytest.raises(ValueError, match="fully file-backed"):
            check_reorganization(before, after)


class TestOrganizationRejectingControls:
    def test_missing_declared_section_table_cannot_pass(self, tmp_path: Path) -> None:
        before, after = tmp_path / "before.exe", tmp_path / "after.exe"
        before.write_bytes(make_pe(b"\xc3")[:0x178])
        after.write_bytes(before.read_bytes())
        with pytest.raises(ValueError, match="section table"):
            check_reorganization(before, after)

    def test_local_function_and_storage_collisions_are_visible(self, tmp_path: Path) -> None:
        a, _b, files = _project(tmp_path)
        for path, name in zip(files, ["a", "b"], strict=True):
            path.write_text(
                f"static int counter;\nstatic int helper(void) {{ return counter; }}\nint {name}(void) {{ return helper(); }}\n"
            )
        for index, file in enumerate(files):
            record_function_identity(
                tmp_path,
                module="A",
                va=0x402000 + index * 0x100,
                file=f"src/{file.name}",
                name="helper",
                symbol="_helper",
                kind="FUNCTION",
                size=4,
            )
        report = review_organization([a], files, destination=Path("src/merged.c"))
        collisions = {
            problem["name"]
            for problem in report["problems"]
            if problem["kind"] == "merged_ordinary_namespace_collision"
        }
        assert collisions == {"helper", "counter"}
        assert {item["name"] for item in report["storage_definitions"]} == {"counter"}
        assert all(item["static"] for item in report["storage_definitions"])

    def test_check_cannot_compare_one_artifact_to_itself(self, tmp_path: Path) -> None:
        image = tmp_path / "raw.exe"
        image.write_bytes(make_pe(b"\xc3"))
        with pytest.raises(ValueError, match="independent before"):
            check_reorganization(image, image)

    def test_guarded_header_storage_does_not_collapse_silently(self, tmp_path: Path) -> None:
        a, _b, files = _project(tmp_path)
        header = a.reversed_dir / "state.h"
        header.write_text("#ifndef STATE_H\n#define STATE_H\nstatic int counter;\n#endif\n")
        for path, name in zip(files, ["a", "b"], strict=True):
            path.write_text(f'#include "state.h"\nint {name}(void) {{ return ++counter; }}\n')
        report = review_organization([a], files, destination=Path("src/merged.c"))
        assert any(
            problem["kind"] == "header_local_instances_would_change"
            and problem["name"] == "counter"
            for problem in report["problems"]
        )
        instances = report["targets"][0]["header_local_instances"]
        assert len(instances) == 1 and len(instances[0]["contexts"]) == 2

    def test_replacement_between_validation_and_snapshot_cannot_pass(self, tmp_path: Path) -> None:
        from rebrew.binary.gate import snapshot_binary

        before, after = tmp_path / "before.exe", tmp_path / "after.exe"
        original = make_pe(b"\xc3")
        before.write_bytes(original)
        after.write_bytes(original)
        changed = False

        def swapped(path: Path) -> dict[str, Any]:
            nonlocal changed
            if not changed:
                changed = True
                before.write_bytes(original[:0x178])
                after.write_bytes(original[:0x178])
            return snapshot_binary(path)

        with (
            patch("rebrew.source.organization.snapshot_binary", side_effect=swapped),
            pytest.raises(ValueError, match="changed after"),
        ):
            check_reorganization(before, after)


class TestIncompleteOrganizationSources:
    @pytest.mark.parametrize("header", [False, True])
    def test_parse_recovery_is_reported_as_unknown(self, tmp_path: Path, header: bool) -> None:
        cfg, _other, files = _project(tmp_path)
        malformed = files[0]
        if header:
            malformed = cfg.reversed_dir / "broken.h"
            files[0].write_text('#include "broken.h"\nint a(void) { return 1; }\n')
        malformed.write_text("int broken(void) { if (\n")
        report = review_organization([cfg], files)
        assert any(
            row.get("file") == str(malformed) and "parse errors" in row["reason"]
            for row in report["unknown"]
        )
        assert not report["safe_to_reorganize"]

    def test_a_refused_stored_source_stops_the_review(self, tmp_path: Path) -> None:
        cfg, _other, files = _project(tmp_path)
        files[0].write_text("/* STATUS: EXACT */\n" + files[0].read_text())
        with pytest.raises(SourceRefusal, match="STATUS is not a source field"):
            review_organization([cfg], files)


def test_unbound_definitions_come_in_one_order_in_every_process(tmp_path: Path) -> None:
    """Definitions with no native binding were reported in a set's order, which differs per process."""
    script = (
        "import os, sys\n"
        "from pathlib import Path\n"
        "from test_source_organization import _project\n"
        "from rebrew.source.organization import review_organization\n"
        "root = Path(sys.stdin.read()) / os.environ['PYTHONHASHSEED']\n"
        "root.mkdir()\n"
        "a, _b, files = _project(root)\n"
        "extra = ''.join(f'int u{k}(void) {{ return {k}; }}\\n' for k in range(6))\n"
        "files[0].write_text(files[0].read_text() + extra)\n"
        "report = review_organization([a], files)\n"
        "print([row['definition'] for row in report['unknown'] if 'definition' in row])\n"
    )
    outputs = outputs_under_hash_seeds(script, str(tmp_path))
    assert outputs[0] == repr([f"src/a.c::u{k}" for k in range(6)]) + "\n"
    assert set(outputs) == {outputs[0]}

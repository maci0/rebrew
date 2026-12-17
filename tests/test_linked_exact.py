"""Linked-image EXACT: ``rebrew verify --text`` promotion, stickiness, and invalidation.

The object compare is mocked (no toolchain container); everything else runs
for real: the project config, the reference and built PE images, the
metadata store, the verify cache, ``rebrew status``.
"""

from __future__ import annotations

import hashlib
import os
from typing import Any
lazy from pathlib import Path

import pytest
from bin_util import make_pe
from cli_json import cli_payload
from source_util import write_source
from typer.testing import CliRunner

from rebrew.compiler.compile import CompareResult, CompareStatus
from rebrew.config import load_config
from rebrew.metadata.functions import get_entry

_VA = 0x401000
# call rel32 (one relocation in the object) + ret
_CODE = b"\xe8\x10\x00\x00\x00\xc3"
_SIZE = len(_CODE)


def _project(root: Path) -> Path:
    (root / "rebrew-project.toml").write_text(
        '[project]\ndefault_target="server"\n'
        '[targets.server]\nbinary="server.dll"\nreversed_dir="src"\n'
    )
    (root / "server.dll").write_bytes(make_pe(_CODE + b"\xcc" * 10))
    (root / "src").mkdir()
    source = root / "src" / "foo.c"
    write_source(
        source,
        f"/* ADDRESS: SERVER 0x{_VA:x} */\n\nint foo(void) {{ return 1; }}\n",
        metadata_fields={f"SERVER.0x{_VA:x}": {"kind": "FUNCTION", "size": int(f"{_SIZE}", 0)}},
    )
    # Age the source before the link: freshness compares the source's latest
    # change against the image timestamp, and utime itself bumps change time.
    _age(source)
    built = root / "build" / "server"
    built.parent.mkdir()
    built.write_bytes(make_pe(_CODE + b"\xcc" * 10))
    return built


def _age(path: Path) -> None:
    """Make *path* older than the built image."""
    os.utime(path, ns=(1_000_000_000, 1_000_000_000))


#: The object verdict the mocked compare returns; a test may change it mid-run.
_VERDICT: dict[str, CompareStatus] = {"status": "RELOC"}


def _compare(*_args: Any, **_kwargs: Any) -> CompareResult:
    status = _VERDICT["status"]
    matched = status in {"EXACT", "RELOC"}
    return CompareResult(
        matched=matched,
        status=status,
        match_percent=100.0 if matched else 80.0,
        delta=0 if matched else 1,
        obj_bytes=_CODE,
        reloc_offsets=[1] if status == "RELOC" else [],
        message=status,
    )


def _mock(monkeypatch: pytest.MonkeyPatch, *, placed: bool = True) -> None:
    from rebrew.verify.hash import expected_text_functions

    _VERDICT["status"] = "RELOC"
    # rebrew.verify.test binds compile_and_compare lazily, on first access, and
    # monkeypatch reads it to save the original: patched second, it saved and
    # later restored this stand-in, which every later test in the process used.
    monkeypatch.setattr("rebrew.verify.test.compile_and_compare", _compare)
    monkeypatch.setattr("rebrew.compiler.compile.compile_and_compare", _compare)
    monkeypatch.setattr("rebrew.compiler.compile.precompile_batch", lambda *a, **k: {})
    monkeypatch.setattr(
        "rebrew.text_audit.collect_actual_vas",
        lambda root, built: expected_text_functions(load_config(root=root)) if placed else {},
    )


def _verify(root: Path, *args: str) -> dict[str, Any]:
    from rebrew.metadata.functions import clear_metadata_cache
    from rebrew.verify.cli import app

    clear_metadata_cache()
    result = CliRunner().invoke(app, [*args, "--json", "--root", str(root)])
    report: dict[str, Any] = cli_payload(result)
    # Pin the gate: EXACT/RELOC rows with clean placement pass (0); any
    # other verdict, or a misplaced/missing text placement, fails (1).
    # Accepting either here let a test pass on a RELOC row that should have
    # promoted to EXACT (or vice versa) purely on the row-status assert.
    assert result.exit_code in (0, 1), result.output
    text = report.get("text") or {}
    placement_clean = not text.get("misplaced") and not text.get("missing")
    expected = 0 if _row(report)["status"] in ("EXACT", "RELOC") and placement_clean else 1
    assert result.exit_code == expected, result.output
    return report


def _row(report: dict[str, Any]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = [r for r in report["results"] if r["va"] == f"0x{_VA:08x}"]
    (row,) = rows
    return row


def _stored(root: Path) -> dict[str, Any]:
    from rebrew.metadata.functions import clear_metadata_cache

    clear_metadata_cache()
    return get_entry(root, _VA, "SERVER")


class TestPromotion:
    def test_identical_raw_link_promotes_reloc_to_exact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        built = _project(tmp_path)
        _mock(monkeypatch)
        report = _verify(tmp_path, "--text", "--raw-link")
        assert _row(report)["status"] == "EXACT"
        linked = report["text"]["linked"]
        assert (linked["candidates"], linked["identical"], linked["promoted"]) == (1, 1, 1)
        entry = _stored(tmp_path)
        assert entry["status"] == "EXACT"
        evidence = entry["verification"]
        assert evidence["status"] == "EXACT"
        assert evidence["writer"] == "verify"
        assert evidence["linked_image"] == "build/server"
        assert evidence["linked_image_hash"] == hashlib.sha256(built.read_bytes()).hexdigest()

        from rebrew.status import collect_status

        counts = collect_status(load_config(root=tmp_path)).status_counts
        assert counts.get("EXACT") == 1
        assert not counts.get("RELOC")

    def test_promotion_reads_loaded_images_whatever_extract_raw_bytes_is(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One read path: a patched ``extract_raw_bytes`` selects no per-row image reader."""
        from rebrew.formats import binary_loader

        built = _project(tmp_path)
        _mock(monkeypatch)
        extract = binary_loader.extract_raw_bytes
        read: list[Path] = []

        def recorded(path: Path, va: int, size: int) -> bytes:
            read.append(path)
            return extract(path, va, size)

        monkeypatch.setattr(binary_loader, "extract_raw_bytes", recorded)
        report = _verify(tmp_path, "--text", "--raw-link")
        assert report["text"]["linked"]["promoted"] == 1
        assert built.resolve() not in {path.resolve() for path in read}

    def test_postlink_preserves_configured_promotion_evidence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from test_postlink import make_full_pe

        from rebrew.app.main import app

        monkeypatch.chdir(tmp_path)
        built = _project(tmp_path)
        with (tmp_path / "rebrew-project.toml").open("a", encoding="utf-8") as config:
            config.write('raw_link="build/server"\n')
        _mock(monkeypatch)
        reference = tmp_path / "server.dll"
        reference.write_bytes(make_full_pe(code=_CODE))
        raw = make_full_pe(code=_CODE, timestamp=42)
        built.write_bytes(raw)
        args = ["build", "postlink", str(built), str(reference), "--fix", "pe-metadata"]
        runner = CliRunner()
        denied = runner.invoke(app, args)
        assert denied.exit_code == 2
        assert "raw_link" in denied.output
        normalized = tmp_path / "normalized.dll"
        allowed = runner.invoke(app, [*args, "--output", str(normalized)])
        assert allowed.exit_code == 0, allowed.output
        assert built.read_bytes() == raw
        assert normalized.read_bytes() == reference.read_bytes()
        assert (
            _verify(tmp_path, "--text", "--built", str(normalized))["text"]["linked"]["promoted"]
            == 0
        )
        assert _verify(tmp_path, "--text", "--built", str(built))["text"]["linked"]["promoted"] == 1

    def test_repeat_raw_link_run_writes_one_verdict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The batch's RELOC is not written before the promotion rewrites it as EXACT."""
        built = _project(tmp_path)
        _mock(monkeypatch)
        _verify(tmp_path, "--text", "--raw-link")
        history = list(_stored(tmp_path).get("status_history", []))
        # A relink: another image hash, the same bytes at the function's VA.
        built.write_bytes(make_pe(_CODE + b"\x90" * 10))
        report = _verify(tmp_path, "--text", "--raw-link", "--no-cache")
        assert report["text"]["linked"]["promoted"] == 1
        entry = _stored(tmp_path)
        assert entry["status"] == "EXACT"
        assert list(entry.get("status_history", [])) == history

    def test_without_raw_link_ack_reports_but_writes_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        _mock(monkeypatch)
        report = _verify(tmp_path, "--text")
        linked = report["text"]["linked"]
        assert (linked["identical"], linked["promoted"]) == (1, 0)
        assert linked["raw_link_status_suppressed"] is True
        assert _row(report)["status"] == "RELOC"
        assert _stored(tmp_path)["status"] == "RELOC"

    def test_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _project(tmp_path)
        _mock(monkeypatch)
        _verify(tmp_path, "--no-promote")
        report = _verify(tmp_path, "--text", "--raw-link", "--dry-run")
        assert report["text"]["linked"]["promoted"] == 0
        assert _row(report)["status"] == "RELOC"

    def test_differing_linked_bytes_stay_reloc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        built = _project(tmp_path)
        built.write_bytes(make_pe(b"\xe8\x20\x00\x00\x00\xc3" + b"\xcc" * 10))
        _mock(monkeypatch)
        report = _verify(tmp_path, "--text", "--raw-link")
        assert _row(report)["status"] == "RELOC"
        (kept,) = report["text"]["linked"]["kept_reloc"]
        assert kept["reason"] == "linked bytes differ"
        assert kept["first_diff"] == 1
        assert _stored(tmp_path)["status"] == "RELOC"

    def test_built_image_outside_the_project_is_not_linked_evidence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The evidence travels with the project's metadata, so it names only a file of the
        project (D-engines10-1605)."""
        root = tmp_path / "project"
        root.mkdir()
        built = _project(root)
        outside = tmp_path / "server"
        outside.write_bytes(built.read_bytes())
        _mock(monkeypatch)
        report = _verify(root, "--text", "--raw-link", "--built", str(outside))
        assert _row(report)["status"] == "RELOC"
        linked = report["text"]["linked"]
        assert (linked["identical"], linked["promoted"]) == (1, 0)
        assert [row["reason"] for row in linked["kept_reloc"]] == [
            "built image outside the project"
        ]
        assert _stored(root)["status"] == "RELOC"

    def test_unplaced_function_stays_reloc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        _mock(monkeypatch, placed=False)
        report = _verify(tmp_path, "--text", "--raw-link")
        (kept,) = report["text"]["linked"]["kept_reloc"]
        assert kept["reason"] == "not placed at its reference VA"
        assert _stored(tmp_path)["status"] == "RELOC"

    def test_source_newer_than_build_stays_reloc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        built = _project(tmp_path)
        _age(built)
        os.utime(tmp_path / "src" / "foo.c", None)
        _mock(monkeypatch)
        report = _verify(tmp_path, "--text", "--raw-link")
        (kept,) = report["text"]["linked"]["kept_reloc"]
        assert kept["reason"] == "source newer than the built image"
        assert _stored(tmp_path)["status"] == "RELOC"

    def test_source_rewritten_with_restored_mtime_stays_reloc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An in-place rewrite that restores mtime still postdates the build."""
        built = _project(tmp_path)
        os.utime(built, ns=(1_500_000_000, 1_500_000_000))
        source = tmp_path / "src" / "foo.c"
        old = source.stat()
        source.write_bytes(source.read_bytes())
        os.utime(source, ns=(old.st_atime_ns, 1_200_000_000))
        after = source.stat()
        assert (after.st_mtime_ns, after.st_size) == (1_200_000_000, old.st_size)
        assert after.st_mtime_ns < built.stat().st_mtime_ns
        assert after.st_ctime_ns > built.stat().st_mtime_ns
        _mock(monkeypatch)
        report = _verify(tmp_path, "--text", "--raw-link")
        (kept,) = report["text"]["linked"]["kept_reloc"]
        assert kept["reason"] == "source newer than the built image"
        assert _stored(tmp_path)["status"] == "RELOC"


class TestStickiness:
    @pytest.mark.parametrize("full", [False, True])
    def test_plain_verify_keeps_linked_exact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, full: bool
    ) -> None:
        _project(tmp_path)
        _mock(monkeypatch)
        _verify(tmp_path, "--text", "--raw-link")
        evidence = _stored(tmp_path)["verification"]
        report = _verify(tmp_path, *(["--no-cache"] if full else []))
        assert _row(report)["status"] == "EXACT"
        entry = _stored(tmp_path)
        assert entry["status"] == "EXACT"
        kept = {key: value for key, value in evidence.items() if key != "measured_at"}
        assert {key: entry["verification"][key] for key in kept} == kept
        assert entry["verification"]["measured_at"] >= evidence["measured_at"]
        # The raw-link verdict has no container receipt. Both plain and
        # --no-cache verify remeasure it and keep the linked evidence.
        assert entry["similarity"] == 100.0
        assert entry["verification"]["aligned_pairs"] == 2

    def test_rebuilt_image_demotes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        built = _project(tmp_path)
        _mock(monkeypatch)
        _verify(tmp_path, "--text", "--raw-link")
        built.write_bytes(make_pe(_CODE + b"\x90" * 10))
        report = _verify(tmp_path)
        assert _row(report)["status"] == "RELOC"
        entry = _stored(tmp_path)
        assert entry["status"] == "RELOC"
        assert "linked_image_hash" not in entry["verification"]

    def test_stale_linked_evidence_reuses_the_cached_reloc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A RELOC row whose linked evidence no longer holds hits the cache."""
        image = "sha256:" + "a" * 64
        compiles: list[int] = []

        def counted(
            *args: Any, image_receipts: list[str] | None = None, **kwargs: Any
        ) -> CompareResult:
            compiles.append(1)
            if image_receipts is not None:
                image_receipts.append(image)
            return _compare(*args, **kwargs)

        built = _project(tmp_path)
        _mock(monkeypatch)
        monkeypatch.setattr("rebrew.compiler.compile.compile_and_compare", counted)
        monkeypatch.setattr("rebrew.verify.hash.current_compiler_image", lambda *_: image)
        _verify(tmp_path, "--text", "--raw-link")
        built.write_bytes(make_pe(_CODE + b"\x90" * 10))
        _verify(tmp_path, "--no-promote")
        compiles.clear()
        report = _verify(tmp_path, "--no-promote")
        assert _row(report)["status"] == "RELOC"
        assert "linked_image_hash" in _stored(tmp_path)["verification"]
        assert compiles == []

    @pytest.mark.parametrize("where", ["absolute", "dotdot", "fifo"])
    def test_stored_image_outside_the_project_or_not_a_file_is_not_read(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
    ) -> None:
        """``linked_image`` comes from the project's metadata: a path outside the root, or
        a FIFO under it, is never opened, so it cannot keep EXACT (D-engines10-1605)."""
        root = tmp_path / "project"
        root.mkdir()
        built = _project(root)
        _mock(monkeypatch)
        _verify(root, "--text", "--raw-link")
        outside = tmp_path / "host-file"
        outside.write_bytes(built.read_bytes())  # same digest as the recorded image
        if where == "fifo":
            built.unlink()
            os.mkfifo(built)
            ref = "build/server"
        else:
            ref = str(outside) if where == "absolute" else "../host-file"
        store = root / "src" / "rebrew-functions.toml"
        if not store.exists():
            store = root / "rebrew-functions.toml"
        text = store.read_text()
        assert 'linked_image = "build/server"' in text
        store.chmod(0o644)
        store.write_text(text.replace('"build/server"', f'"{ref}"'))
        store.chmod(0o444)
        report = _verify(root, "--no-cache")
        assert _row(report)["status"] == "RELOC"
        assert _stored(root)["status"] == "RELOC"

    def test_linked_image_outside_the_project_is_refused_at_write(self, tmp_path: Path) -> None:
        from rebrew.metadata.functions import validate_provenance_table

        evidence = {"status": "EXACT", "writer": "verify", "input_hash": "0" * 64}
        assert validate_provenance_table(
            "verification", {**evidence, "linked_image": "build/server"}
        )
        for ref in ("/etc/hostname", "../x", ""):
            with pytest.raises(ValueError, match="linked_image"):
                validate_provenance_table("verification", {**evidence, "linked_image": ref})

    def test_source_change_demotes(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _project(tmp_path)
        _mock(monkeypatch)
        _verify(tmp_path, "--text", "--raw-link")
        source = tmp_path / "src" / "foo.c"
        source.write_text(source.read_text().replace("return 1", "return 2"))
        report = _verify(tmp_path)
        assert _row(report)["status"] == "RELOC"
        assert _stored(tmp_path)["status"] == "RELOC"

    def test_real_byte_change_demotes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        _mock(monkeypatch)
        _verify(tmp_path, "--text", "--raw-link")
        _VERDICT["status"] = "NEAR_MATCHING"
        report = _verify(tmp_path, "--no-cache")
        assert _row(report)["status"] == "NEAR_MATCHING"
        assert _stored(tmp_path)["status"] == "NEAR_MATCHING"

    def test_rebrew_test_keeps_linked_exact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.app.main import app
        from rebrew.metadata.functions import clear_metadata_cache

        _project(tmp_path)
        _mock(monkeypatch)
        _verify(tmp_path, "--text", "--raw-link")
        evidence = _stored(tmp_path)["verification"]
        clear_metadata_cache()
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["test", "src/foo.c", "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["status"] == "EXACT"
        entry = _stored(tmp_path)
        assert entry["status"] == "EXACT"
        assert entry["verification"]["linked_image_hash"] == evidence["linked_image_hash"]

    @pytest.mark.parametrize(("symbol", "expected"), [("_foo", "EXACT"), ("_other", "RELOC")])
    def test_rebrew_test_linked_exact_respects_symbol_identity(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, symbol: str, expected: str
    ) -> None:
        from rebrew.app.main import app
        from rebrew.metadata.functions import clear_metadata_cache

        _project(tmp_path)
        _mock(monkeypatch)
        _verify(tmp_path, "--text", "--raw-link")
        clear_metadata_cache()
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(
            app,
            ["test", "src/foo.c", "--va", hex(_VA), "--symbol", symbol, "--no-promote", "--json"],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["status"] == expected
        assert _stored(tmp_path)["status"] == "EXACT"

    def test_rebrew_test_multi_function_file_keeps_linked_exact(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.app.main import app

        built = _project(tmp_path)
        source = tmp_path / "src" / "foo.c"
        source.write_text(
            source.read_text()
            + f"/* ADDRESS: SERVER 0x{_VA + 0x10:x} */\nint bar(void) {{ return 0; }}\n"
        )
        _age(source)
        # The edit postdates the link; age the source, then link again, so the
        # image under test is the one built from the multi-function file.
        os.utime(built, None)
        _mock(monkeypatch)
        _verify(tmp_path, "--text", "--raw-link")
        assert _stored(tmp_path)["status"] == "EXACT"
        obj = tmp_path / "foo.obj"
        obj.write_bytes(b"")
        monkeypatch.setattr("rebrew.verify.test.compile_to_obj", lambda *a, **k: (str(obj), ""))
        monkeypatch.setattr(
            "rebrew.verify.test.parse_obj_symbol_and_relocs", lambda *a, **k: (_CODE, {}, {})
        )
        monkeypatch.setattr(
            "rebrew.verify.test.smart_reloc_compare",
            lambda obj_bytes, *a, **k: (True, len(obj_bytes), len(obj_bytes), [1], []),
        )
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["test", "src/foo.c", "--json"])
        rows = {r["va"]: r["status"] for r in cli_payload(result)["results"]}
        assert rows[f"0x{_VA:08x}"] == "EXACT"
        entry = _stored(tmp_path)
        assert entry["status"] == "EXACT"
        assert "linked_image_hash" in entry["verification"]


def _write_map(built: Path, va: int) -> None:
    built.with_suffix(".map").write_text(
        " Start         Length     Name                   Class\n"
        " 0001:00000000 00000010H .text                   CODE\n\n"
        "  Address         Publics by Value              Rva+Base     Lib:Object\n\n"
        f" 0001:00000000       _foo                       {va:08x} f   foo.obj\n"
    )


class TestLinkMapPlacement:
    def test_map_places_function_without_object_walk(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        built = _project(tmp_path)
        _write_map(built, _VA)
        _mock(monkeypatch, placed=False)
        report = _verify(tmp_path, "--text", "--raw-link")
        assert report["text"]["linked"]["placement"] == str(built.with_suffix(".map"))
        assert report["text"]["linked"]["promoted"] == 1
        assert _stored(tmp_path)["status"] == "EXACT"

    def test_map_placing_function_elsewhere_keeps_reloc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        built = _project(tmp_path)
        _write_map(built, _VA + 0x10)
        _mock(monkeypatch)
        report = _verify(tmp_path, "--text", "--raw-link")
        (kept,) = report["text"]["linked"]["kept_reloc"]
        assert kept["reason"] == "not placed at its reference VA"
        assert _stored(tmp_path)["status"] == "RELOC"


class TestImageHashMemo:
    def test_hash_memo_is_bounded(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Rebuilt images must not retain one digest per revision forever."""
        import rebrew.buildsys.linked_exact as linked_exact

        # Fresh files sit inside the racily-clean window and are hashed but
        # never published to the stat-keyed memo; force aged stats here so
        # the bound itself is what is exercised.
        monkeypatch.setattr(linked_exact, "is_racy_stat", lambda _ns: False)
        linked_exact._hash_memo.clear()
        paths = []
        for index in range(linked_exact._HASH_MEMO_MAX + 2):
            path = tmp_path / f"image-{index}.bin"
            path.write_bytes(b"linked image")
            paths.append(path)
            linked_exact.image_sha256(path)
        assert len(linked_exact._hash_memo) == linked_exact._HASH_MEMO_MAX
        keys = {key[0] for key in linked_exact._hash_memo}
        assert str(paths[0].resolve()) not in keys
        assert str(paths[-1].resolve()) in keys

    def test_in_place_rewrite_with_restored_mtime_rehashes(self, tmp_path: Path) -> None:
        """Same size, inode and restored mtime still means new bytes."""
        import rebrew.buildsys.linked_exact as linked_exact

        path = tmp_path / "image.bin"
        path.write_bytes(b"AAAA")
        mtime = 1767225600
        os.utime(path, (mtime, mtime))
        old = path.stat()
        digest_old = linked_exact.image_sha256(path)
        path.write_bytes(b"BBBB")
        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
        after = path.stat()
        assert (after.st_mtime_ns, after.st_size, after.st_ino) == (
            old.st_mtime_ns,
            old.st_size,
            old.st_ino,
        )
        assert linked_exact.image_sha256(path) != digest_old

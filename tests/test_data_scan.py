"""Tests for shared source-scan helpers and source text reuse."""

from __future__ import annotations

from typing import Any
lazy from pathlib import Path

import pytest


def test_annotated_global_at_zero_has_a_location(tmp_path: Path) -> None:
    from source_util import write_source

    from rebrew.config import ProjectConfig
    from rebrew.data.scan import enrich_with_sections, scan_globals, verify_bss_layout

    source = tmp_path / "src"
    source.mkdir()
    cfg = ProjectConfig(root=tmp_path, reversed_dir=source, module="DOS", arch="x86_16")
    write_source(
        source / "globals.c",
        "/* ADDRESS: DOS 0x0 */\nint g_start;\nextern int g_unbound;\n",
        metadata_dir=tmp_path,
        metadata_fields={"DOS.0x0": {"kind": "GLOBAL", "size": 2}},
    )
    scan = scan_globals(source, cfg=cfg)
    assert scan.globals["g_start"].to_dict()["va"] == "0x00000000"
    assert "va" not in scan.globals["g_unbound"].to_dict()
    sections = {".bss": {"va": 0, "size": 4}}
    enrich_with_sections(scan, sections)
    assert scan.globals["g_start"].section == ".bss"
    assert [entry.name for entry in verify_bss_layout(scan, sections).known_entries] == ["g_start"]


def test_target_visibility_reads_the_cached_anchors(monkeypatch: pytest.MonkeyPatch) -> None:
    """The check passes the source as read, so a file ending in a newline is not parsed again."""
    import rebrew.metadata.anchors as anchors
    from rebrew.data.scan import _source_visible_to_target

    text = "// ADDRESS: VISCHECK 0x1000\nint visible_check;\n"
    anchors.parse_address_anchors(text)
    calls: list[str] = []
    real = anchors._parse_address_anchors

    def counted(source: str, syntax: Any) -> Any:
        calls.append(source)
        return real(source, syntax)

    monkeypatch.setattr(anchors, "_parse_address_anchors", counted)
    assert _source_visible_to_target(text, None)
    assert calls == []


def test_bool_and_float_metadata_size_do_not_become_one() -> None:
    """Corrupt SIZE must not invent a 1-byte extent via ``isinstance(True, int)``."""
    from types import SimpleNamespace

    from rebrew.data.scan import GlobalEntry, _bind_stored_data_rows

    by_key: dict[tuple[str, int | None], GlobalEntry] = {}
    remembered: list[GlobalEntry] = []

    def remember(bound: GlobalEntry, key: tuple[str, int | None]) -> None:
        by_key[key] = bound
        remembered.append(bound)

    binding = SimpleNamespace(is_data=True, module="GAME", va=0x401000, name="g_flag")
    _bind_stored_data_rows(
        cfg=None,
        bindings=[binding],
        data_entries={("GAME", 0x401000): {"name": "g_flag", "size": True}},
        fname="globals.c",
        is_header=False,
        extern_vars={},
        annotated_names=set(),
        by_key=by_key,
        remember=remember,
        type_by_name={},
        mark=lambda *_a, **_k: None,
    )
    assert remembered[0].size is None

    by_key.clear()
    remembered.clear()
    _bind_stored_data_rows(
        cfg=None,
        bindings=[binding],
        data_entries={("GAME", 0x401000): {"name": "g_flag", "size": 12.9}},
        fname="globals.c",
        is_header=False,
        extern_vars={},
        annotated_names=set(),
        by_key=by_key,
        remember=remember,
        type_by_name={},
        mark=lambda *_a, **_k: None,
    )
    assert remembered[0].size is None


class TestBssCoverage:
    def test_small_holes_zero_sizes_and_clipped_frontier(self) -> None:
        from rebrew.data.scan import GlobalEntry, ScanResult, verify_bss_layout

        rows = [
            ("outer", 0, 5),
            ("nested", 2, 3),
            ("empty", 7, 0),
            ("tail", 12, 100),
            ("covered", 14, 1),
        ]
        scan = ScanResult(
            globals={
                name: GlobalEntry(name=name, va=va, annotated=True, size=size)
                for name, va, size in rows
            }
        )
        report = verify_bss_layout(scan, {".bss": {"va": 0, "size": 16}})
        assert report.coverage_bytes == 9
        assert [entry.name for entry in report.known_entries] == [name for name, _, _ in rows]
        assert [gap.to_dict() for gap in report.gaps] == [
            {"offset": "0x00000007", "size": 5, "between": ["empty", "tail"]}
        ]

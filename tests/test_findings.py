"""Regression checks for project document/address lookup."""

from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.app.main import app
from rebrew.findings import find_documented_addresses


class TestFindings:
    def test_range_heading_context_and_nested_docs(self, tmp_path: Path) -> None:
        docs = tmp_path / "docs" / "nested"
        docs.mkdir(parents=True)
        (docs / "probes.md").write_text(
            "# Probe history\nfirst 0x10\n## Failed shape\nbefore\n"
            "0X0020 and 0x20 also 0x25\nafter\n0x30 beyond\n"
        )
        hits = find_documented_addresses(tmp_path, [0x21], window=1, context=1)
        assert len(hits) == 1
        assert hits[0]["doc"] == "docs/nested/probes.md"
        assert hits[0]["line"] == 5
        assert hits[0]["va"] == ["0x20"]
        assert hits[0]["section"] == "Failed shape"
        assert [row["line"] for row in hits[0]["context"]] == [4, 5, 6]
        assert len(find_documented_addresses(tmp_path, [0x10, 0x25])) == 2

    def test_uppercase_md_extension_is_scanned(self, tmp_path: Path) -> None:
        # rglob("*.md") misses NOTES.MD on case-sensitive filesystems; the
        # docs walk folds suffix case like the source discovery does.
        docs = tmp_path / "docs"
        docs.mkdir()
        (docs / "NOTES.MD").write_text("# Notes\nmeasured 0x1000\n")
        hits = find_documented_addresses(tmp_path, [0x1000])
        assert [hit["doc"] for hit in hits] == ["docs/NOTES.MD"]

    def test_explicit_document_and_missing_document(self, tmp_path: Path) -> None:
        path = tmp_path / "goal.md"
        path.write_text("0x1000 measured\n")
        assert find_documented_addresses(tmp_path, [0x1000]) == []
        assert len(find_documented_addresses(tmp_path, [0x1000], documents=[Path("goal.md")])) == 1
        with pytest.raises(FileNotFoundError):
            find_documented_addresses(tmp_path, [0x1000], documents=[Path("missing.md")])

    def test_json_through_cli(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "goal.md").write_text("# Test\n0x1000 [measured]\n")
        monkeypatch.setattr("rebrew.findings.require_root", lambda root=None, **_kw: tmp_path)
        result = CliRunner().invoke(
            app, ["source", "findings", "0x1000", "--doc", "goal.md", "--json"]
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["hits"][0]["text"] == "0x1000 [measured]"
        assert payload["count"] == 1
        assert payload["offset"] == 0
        assert payload["limit"] is None
        assert payload["truncated"] is False

    def test_json_paginates(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "goal.md").write_text("# Test\n0x1000 a\n0x1000 b\n0x1000 c\n")
        monkeypatch.setattr("rebrew.findings.require_root", lambda root=None, **_kw: tmp_path)
        result = CliRunner().invoke(
            app,
            [
                "source",
                "findings",
                "0x1000",
                "--doc",
                "goal.md",
                "--json",
                "--offset",
                "1",
                "--limit",
                "1",
            ],
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["count"] == 3
        assert payload["offset"] == 1
        assert payload["limit"] == 1
        assert payload["truncated"] is True
        assert len(payload["hits"]) == 1
        assert payload["hits"][0]["text"] == "0x1000 b"

    @pytest.mark.parametrize("bound", [-1])
    def test_rejects_negative_window(self, tmp_path: Path, bound: int) -> None:
        with pytest.raises(ValueError, match="non-negative"):
            find_documented_addresses(tmp_path, [1], window=bound)

    @pytest.mark.parametrize("bound", [-1])
    def test_rejects_negative_context(self, tmp_path: Path, bound: int) -> None:
        with pytest.raises(ValueError, match="non-negative"):
            find_documented_addresses(tmp_path, [1], context=bound)

    def test_prefilter_agrees_with_a_scan_of_every_document(self, tmp_path: Path) -> None:
        docs = tmp_path / "docs"
        docs.mkdir()
        spellings = ["0xFFF", "0x1000", "0X00001ABC", "0x1abd", "0x2000", "0x10FFF", "0x0"]
        for index, text in enumerate(spellings):
            (docs / f"{index}.md").write_text(f"at {text} here\n")
        for lo, window in ((0x1000, 0), (0x1ABC, 1), (0xFFF, 1), (0x1800, 0x900), (0, 0), (3, 9)):
            hits = find_documented_addresses(tmp_path, [lo], window=window)
            assert [hit["doc"] for hit in hits] == [
                f"docs/{index}.md"
                for index, text in enumerate(spellings)
                if lo - window <= int(text, 16) <= lo + window
            ]

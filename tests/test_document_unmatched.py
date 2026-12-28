"""tests/test_document_unmatched.py — ``rebrew source document-unmatched``.

Standalone version of intake's document-unmatched step: STUB .c + blocker
for every function in the function list that isn't already documented.
"""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import SourceFixture, write_source
from typer.testing import CliRunner

from rebrew.app.main import app

FIXTURES = Path(__file__).parent / "fixtures"

_PROJECT_TOML = """\
[project]
name = "docprobe"
default_target = "SERVER"
jobs = 1

[targets."SERVER"]
binary = "original/mini_pe.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src/SERVER"
bin_dir = "bin/SERVER"
source_ext = ".c"
module = "SERVER"

[compiler]
profile = "mingw-16.2.0"
runner = ""
command = "i686-w64-mingw32-gcc"
includes = ""
libs = ""
cflags = "-O2"
base_cflags = ""
timeout = 60
"""

_FUNCTIONS = [
    {"va": 0x00401000, "size": 11, "name": "_func1"},
    {"va": 0x00401010, "size": 10, "name": "_func2"},
    {"va": 0x00401020, "size": 8, "name": "_func3"},
]


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Assemble a project where only func3 is undocumented.

    - func1: matched (renamed file ``func1.c`` with a FUNCTION marker)
    - func2: stub file present (``fcn_00401010.c``)
    - func3: no file, no marker — the only unmatched VA
    """
    root = tmp_path / "project"
    (root / "original").mkdir(parents=True)
    (root / "src" / "SERVER").mkdir(parents=True)
    (root / "bin" / "SERVER").mkdir(parents=True)
    shutil.copy(FIXTURES / "mini_pe.exe", root / "original" / "mini_pe.exe")
    write_source(root / "rebrew-project.toml", _PROJECT_TOML, encoding="utf-8")
    (root / "src" / "SERVER" / "function_structure.json").write_text(
        json.dumps(_FUNCTIONS), encoding="utf-8"
    )
    write_source(
        root / "src" / "SERVER" / "func1.c",
        "/* ADDRESS: SERVER 0x00401000 */\nint __cdecl _func1(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x00401000": {"kind": "FUNCTION"}},
    )
    write_source(
        root / "src" / "SERVER" / "fcn_00401010.c",
        "/* ADDRESS: SERVER 0x00401010 */\nvoid fcn_00401010(void) {}\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x00401010": {"kind": "STUB"}},
    )
    monkeypatch.chdir(root)
    return root


class TestDocumentUnmatched:
    def test_documents_only_unmatched(self, project: Path) -> None:
        """Only func3 (no file, no marker) gets a STUB skeleton + blocker."""
        result = CliRunner().invoke(app, ["source", "document-unmatched"])
        assert result.exit_code == 0, result.output
        stub = project / "src" / "SERVER" / "fcn_00401020.c"
        assert stub.exists(), "undocumented function must get a stub file"
        from rebrew.metadata.bindings import read_source_bindings

        text = stub.read_text(encoding="utf-8")
        assert "// STUB:" not in text
        annotations = read_source_bindings(stub, metadata_dir=project)
        assert len(annotations) == 1
        assert annotations[0].va == 0x00401020
        assert annotations[0].module == "SERVER"
        assert annotations[0].kind == "STUB"
        assert annotations[0].name == "fcn_00401020"
        # func1/func2 must NOT be re-documented
        assert not (project / "src" / "SERVER" / "fcn_00401000.c").exists()
        assert (project / "src" / "SERVER" / "fcn_00401010.c").read_text(
            encoding="utf-8"
        ) == SourceFixture(
            "/* ADDRESS: SERVER 0x00401010 */\nvoid fcn_00401010(void) {}\n",
            {"SERVER.0x00401010": {"kind": "STUB"}},
        )
        # blocker metadata written for the new function (metadata root = project root)
        meta = project / "rebrew-functions.toml"
        assert "0x00401020" in meta.read_text(encoding="utf-8")

    def test_idempotent_rerun(self, project: Path) -> None:
        """Second run documents nothing (all VAs covered)."""
        r1 = CliRunner().invoke(app, ["source", "document-unmatched", "--json"])
        assert r1.exit_code == 0, r1.output
        assert cli_payload(r1)["written"] == 1
        r2 = CliRunner().invoke(app, ["source", "document-unmatched", "--json"])
        assert r2.exit_code == 0, r2.output
        payload = cli_payload(r2)
        assert payload["written"] == 0
        assert payload["unmatched"] == 0

    def test_dry_run_writes_nothing(self, project: Path) -> None:
        """--dry-run reports the count without creating files or metadata."""
        result = CliRunner().invoke(app, ["source", "document-unmatched", "--dry-run", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["written"] == 0
        assert payload["unmatched"] == 1
        assert payload["dry_run"] is True
        assert not (project / "src" / "SERVER" / "fcn_00401020.c").exists()
        assert (project / "rebrew-functions.toml").is_file()

    def test_json_purity(self, project: Path) -> None:
        """stdout is exactly one JSON document."""
        result = CliRunner().invoke(app, ["source", "document-unmatched", "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        # Key presence alone also passes a zero-count shell that never
        # documented func3 while still looking like a JSON reply.
        assert payload["written"] == 1
        assert payload["unmatched"] == 1
        # No Rich/stderr bleed into the machine-readable stream.
        assert result.stdout.lstrip().startswith("{")
        assert result.stdout.rstrip().endswith("}")

    def test_a_second_run_has_nothing_to_document(self, project: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.app.main import app

        first = CliRunner().invoke(app, ["source", "document-unmatched"])
        assert "Next: rebrew doctor, then rebrew status" in first.output
        second = CliRunner().invoke(app, ["source", "document-unmatched"])
        assert second.exit_code == 0, second.output
        assert re.search(r"Nothing to document: \d+ functions already documented", second.output)
        assert "Next:" not in second.output

    def test_backfill_blockers(self, project: Path) -> None:
        """Existing STUB functions missing a BLOCKER get one (W005 class)."""

        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.metadata.functions import get_entry, update_field, update_source_status

        update_source_status(project / "src", "STUB", "SERVER", 0x401000)
        update_source_status(project / "src", "STUB", "SERVER", 0x401010)
        # 0x1000 already has a blocker; must be preserved
        update_field(project / "src", 0x401000, "blocker", "mine: documented", module="SERVER")

        result = CliRunner().invoke(
            app, ["source", "document-unmatched", "--backfill-blockers", "--json"]
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["backfilled_blockers"] == 1  # only 0x1010
        # 0x1010 now has a blocker; 0x1000's is untouched
        assert get_entry(project / "src", 0x401010, "SERVER").get("blocker")
        assert get_entry(project / "src", 0x401000, "SERVER").get("blocker") == "mine: documented"

    def test_backfill_writes_missing_size(self, project: Path) -> None:
        """Backfilling a blocker preserves an already stored size."""

        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.metadata.functions import get_entry, update_field, update_source_status

        # The stub already has a size in metadata.
        write_source(
            project / "src" / "SERVER" / "fcn_00401020.c",
            "/* ADDRESS: SERVER 0x00401020 */\n\nvoid fcn_00401020(void) {}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x00401020": {"kind": "STUB", "size": 8}},
        )
        update_source_status(project / "src", "STUB", "SERVER", 0x401020)
        # 0x401000 is already documented as non-target; must stay untouched
        update_field(project / "src", 0x401000, "blocker", "mine: documented", module="SERVER")

        result = CliRunner().invoke(
            app, ["source", "document-unmatched", "--backfill-blockers", "--json"]
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        # 0x401010 (no blocker) + 0x401020 (no blocker) both backfilled
        assert payload["backfilled_blockers"] == 2
        # The existing size needs no write.
        assert payload["sizes_written"] == 0
        assert get_entry(project / "src", 0x401020, "SERVER").get("size") == 8

    def test_backfill_small_game_stub_does_not_claim_import_origin(self, project: Path) -> None:
        """A small source-bound stub has no import or exclusion evidence."""
        from rebrew.metadata.functions import get_entry, update_field, update_source_status

        update_source_status(project / "src", "STUB", "SERVER", 0x401010)
        update_field(project / "src", 0x401010, "size", 6, module="SERVER")
        result = CliRunner().invoke(
            app, ["source", "document-unmatched", "--backfill-blockers", "--json"]
        )
        assert result.exit_code == 0, result.output
        entry = get_entry(project / "src", 0x401010, "SERVER")
        assert entry["blocker"] == "Short body or unknown size, needs native review"
        assert entry["status"] == "STUB"

    def test_backfill_dry_run(self, project: Path) -> None:
        """--dry-run backfill writes nothing."""

        from typer.testing import CliRunner

        from rebrew.app.main import app
        from rebrew.metadata.functions import get_entry, update_source_status

        update_source_status(project / "src", "STUB", "SERVER", 0x401000)
        result = CliRunner().invoke(
            app, ["source", "document-unmatched", "--backfill-blockers", "--dry-run", "--json"]
        )
        assert result.exit_code == 0, result.output
        # both fixture stubs (0x401000, 0x401010) lack blockers
        assert cli_payload(result)["backfilled_blockers"] == 2
        assert not get_entry(project / "src", 0x401000, "SERVER").get("blocker")
        assert not get_entry(project / "src", 0x401010, "SERVER").get("blocker")

    def test_target_prefixed_stub_counts_as_documented(self, project: Path) -> None:
        """A per-target file name (``SERVER.fcn_<va>.c``) still covers its VA.

        The tree moved to ``<TARGET>.fcn_<va>.c``; the intake glob must not
        re-document a function whose stub is already there under that name.
        """
        write_source(
            project / "src" / "SERVER" / "SERVER.fcn_00401020.c",
            "/* ADDRESS: SERVER 0x00401020 */\nvoid fcn_00401020(void) {}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x00401020": {"kind": "STUB"}},
        )
        result = CliRunner().invoke(app, ["source", "document-unmatched"])
        assert result.exit_code == 0, result.output
        assert not (project / "src" / "SERVER" / "fcn_00401020.c").exists(), (
            "the target-prefixed stub already documents this VA"
        )

    def test_unreadable_inventory_fails_instead_of_reporting_zero(self, project: Path) -> None:
        """A corrupt inventory must not read as "nothing left to document"."""
        (project / "src" / "SERVER" / "function_structure.json").write_text(
            "{ this is not json", encoding="utf-8"
        )
        result = CliRunner().invoke(app, ["source", "document-unmatched", "--json"])
        assert result.exit_code == 2, result.output
        assert "inventory" in result.output
        assert "Documented 0" not in result.output

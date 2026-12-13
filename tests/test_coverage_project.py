"""Live project coverage must reflect canonical inputs without export files."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest
from bin_util import make_pe
from cli_json import cli_payload
from source_util import write_source
from tree_snapshot import project_files

from rebrew.coverage import project as coverage_project
from rebrew.coverage.project import ProjectCoverageError, load_project_coverage
from rebrew.metadata.functions import update_source_status


def _project(root: Path, *, extra: str = "") -> None:
    (root / "rebrew-project.toml").write_text(
        '[project]\nname = "live"\ndefault_target = "good"\nshared_dir = ""\n'
        '[compiler]\nprofile = "msvc-6.0"\nincludes = ""\nlibs = ""\n'
        '[targets.good]\nbinary = "game.exe"\nreversed_dir = "src"\nmodule = "GOOD"\n' + extra
    )
    (root / "game.exe").write_bytes(make_pe(b"\xc3"))
    source = root / "src" / "function.c"
    source.parent.mkdir()
    write_source(
        source,
        "// ADDRESS: GOOD 0x401000\nint foo(void) { return 0; }\n",
        metadata_dir=root,
        metadata_fields={
            "GOOD.0x401000": {"kind": "FUNCTION", "name": "foo", "size": 1, "status": "EXACT"}
        },
    )


class TestTrustedVerdict:
    def test_a_verdict_binds_its_source_and_resolves_the_root_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        project = tmp_path / "project"
        (project / "src").mkdir(parents=True)
        (project / "src/function.c").write_text("int foo(void) { return 0; }\n")
        (tmp_path / "link").symlink_to(project)
        root = tmp_path / "link"
        record = TrustedVerification("src/function.c", 0x401000, 1, "EXACT", 1)
        trusted = TrustedCoverage((record,))
        resolved: list[Path] = []
        resolve = Path.resolve

        def counted(self: Path, strict: bool = False) -> Path:
            resolved.append(self)
            return resolve(self, strict=strict)

        monkeypatch.setattr(Path, "resolve", counted)
        for _ in range(3):
            assert trusted.verdict(root, root / "src/function.c", 0x401000) is record
            assert trusted.verdict(root, project / "src/function.c", 0x401000) is record
        assert trusted.verdict(root, root / "src/other.c", 0x401000) is None
        assert trusted.verdict(root, tmp_path / "function.c", 0x401000) is None
        assert trusted.verdict(root, root / "src/function.c", 0x402000) is None
        assert resolved.count(root) == 1

    def test_verdict_matches_nfd_filename_to_nfc_record(self, tmp_path: Path) -> None:
        # A decomposing volume (macOS) spells the file NFD while the record
        # carries the NFC identity; the verdict must still bind, both ways.
        import unicodedata

        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        nfd = unicodedata.normalize("NFD", "café.c")
        nfc = unicodedata.normalize("NFC", nfd)
        (tmp_path / nfd).write_text("int foo(void) { return 0; }\n")
        record = TrustedVerification(nfc, 0x401000, 1, "EXACT", 1)
        assert TrustedCoverage((record,)).verdict(tmp_path, tmp_path / nfd, 0x401000) is record
        nfd_record = TrustedVerification(nfd, 0x401000, 1, "EXACT", 1)
        assert nfd_record.source == nfc
        assert (
            TrustedCoverage((nfd_record,)).verdict(tmp_path, tmp_path / nfc, 0x401000) is nfd_record
        )

    def test_verdict_rechecks_a_retargeted_source_directory(self, tmp_path: Path) -> None:
        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        root = tmp_path / "project"
        source = root / "src/function.c"
        source.parent.mkdir(parents=True)
        source.write_text("int foo(void) { return 0; }\n")
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / source.name).hardlink_to(source)
        alias = root / "alias"
        alias.symlink_to(source.parent, target_is_directory=True)
        record = TrustedVerification("src/function.c", 0x401000, 1, "EXACT", 1)
        trusted = TrustedCoverage((record,))

        assert trusted.verdict(root, alias / source.name, record.va) is record
        alias.unlink()
        alias.symlink_to(outside, target_is_directory=True)
        assert trusted.verdict(root, alias / source.name, record.va) is None


class TestLiveProjectCoverage:
    def test_trusted_near_match_uses_verified_byte_count(self, tmp_path: Path) -> None:
        from rebrew.config import load_config
        from rebrew.coverage.report import generate_decomp_dev_report
        from rebrew.metadata.functions import update_field
        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        _project(tmp_path)
        (tmp_path / "game.exe").write_bytes(make_pe(b"\x90\x90\x90\xc3"))
        (tmp_path / "src" / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 4, "name": "foo"}])
        )
        update_field(tmp_path, 0x401000, "size", 4, "GOOD")
        cfg = load_config(tmp_path, target="good")
        verdict = TrustedCoverage(
            (TrustedVerification("src/function.c", 0x401000, 4, "NEAR_MATCHING", 3),)
        )
        out = tmp_path / "near.json"
        generate_decomp_dev_report(cfg, out, trusted=verdict)
        doc = json.loads(out.read_text())
        assert doc["measures"]["matched_functions"] == 0
        assert doc["units"][0]["functions"][0]["fuzzy_match_percent"] == 75

    def test_trusted_coverage_ignores_metadata_and_uses_validated_verdict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config import load_config
        from rebrew.coverage.project import trusted_project_coverage
        from rebrew.coverage.report import generate_decomp_dev_report, generate_report
        from rebrew.metadata.data import set_data_field
        from rebrew.status import collect_status
        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        _project(tmp_path)
        set_data_field(tmp_path, 0x402000, "name", "g_forged", "GOOD")
        set_data_field(tmp_path, 0x402000, "status", "VERIFIED", "GOOD")
        (tmp_path / "src" / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 1, "name": "foo"}])
        )
        cfg = load_config(tmp_path, target="good")
        empty = TrustedCoverage(())
        verdict = TrustedCoverage((TrustedVerification("src/function.c", 0x401000, 1, "EXACT", 1),))
        assert trusted_project_coverage(cfg, empty).functions[0].status == "UNKNOWN"
        assert collect_status(cfg).data_verified == 1

        def forbidden(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("trusted report read an unbound cache or build artifact")

        monkeypatch.setattr("rebrew.status.collect.load_verify_info", forbidden)
        monkeypatch.setattr("rebrew.status.collect.attach_file_similarity", forbidden)
        assert collect_status(cfg, trusted=empty).data_verified == 0
        assert collect_status(cfg, trusted=empty).matched_functions == 0
        assert trusted_project_coverage(cfg, verdict).functions[0].status == "EXACT"
        assert collect_status(cfg, trusted=verdict).matched_functions == 1
        out = tmp_path / "report.json"
        generate_decomp_dev_report(cfg, out, trusted=empty)
        assert json.loads(out.read_text())["measures"]["matched_functions"] == 0
        generate_decomp_dev_report(cfg, out, trusted=verdict)
        assert json.loads(out.read_text())["measures"]["matched_functions"] == 1
        site = tmp_path / "site"
        nodes = {
            "good": {
                "va": 0x401000,
                "size": 1,
                "file": "function.c",
                "status": "EXACT",
                "symbol": "foo",
            },
            "forged": {
                "va": 0x401100,
                "size": 7,
                "file": "function.c",
                "status": "EXACT",
                "symbol": "forged",
            },
        }
        monkeypatch.setattr(
            "rebrew.coverage.report.build_graph",
            lambda *_args, **_kwargs: (nodes, [("good", "forged")], []),
        )
        assert (
            generate_report(cfg, site, trusted=empty)["summary"]["status_counts"].get("EXACT", 0)
            == 0
        )
        adjacency = site / "adjacency.txt"
        # The bound node stays UNKNOWN (no verdict); the forged node is
        # dropped. Existence + content keep this from passing vacuously.
        assert adjacency.exists()
        empty_text = adjacency.read_text()
        assert "foo [UNKNOWN] 0x00401000" in empty_text
        assert "[EXACT]" not in empty_text
        assert "forged" not in empty_text
        assert generate_report(cfg, site, trusted=verdict)["summary"]["status_counts"]["EXACT"] == 1
        adjacency_text = adjacency.read_text()
        assert "foo [EXACT] 0x00401000" in adjacency_text
        assert "forged" not in adjacency_text
        assert "forged" not in (site / "graph.html").read_text()
        mismatch = TrustedCoverage(
            (TrustedVerification("src/function.c", 0x401000, 1, "SIZE_MISMATCH"),)
        )
        assert trusted_project_coverage(cfg, mismatch).functions[0].status == "SIZE_MISMATCH"
        assert collect_status(cfg, trusted=mismatch).matched_functions == 0
        generate_decomp_dev_report(cfg, out, trusted=mismatch)
        assert json.loads(out.read_text())["measures"]["matched_functions"] == 0
        reloc = TrustedCoverage((TrustedVerification("src/function.c", 0x401000, 1, "RELOC", 1),))
        assert trusted_project_coverage(cfg, reloc).functions[0].status == "RELOC"
        assert collect_status(cfg, trusted=reloc).matched_functions == 1
        with pytest.raises(ValueError, match="source binding"):
            trusted_project_coverage(
                cfg, TrustedCoverage((TrustedVerification("src/other.c", 0x401000, 1, "EXACT", 1),))
            )

    @pytest.mark.parametrize(
        ("status", "match_count", "accepted"),
        [
            ("NEAR_MATCHING", 1, False),
            ("NEAR_MATCH", 0, True),
            ("near_matching", 0, True),
            ("PROVEN", 0, False),
            ("SKIP", 0, False),
        ],
    )
    def test_trusted_bind_canonicalizes_and_rejects_partial_full_matches(
        self, tmp_path: Path, status: str, match_count: int, accepted: bool
    ) -> None:
        from rebrew.config import load_config
        from rebrew.coverage.project import trusted_project_coverage
        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        _project(tmp_path)
        (tmp_path / "src" / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 1, "name": "foo"}])
        )
        cfg = load_config(tmp_path, target="good")
        verdict = TrustedCoverage(
            (TrustedVerification("src/function.c", 0x401000, 1, status, match_count),)
        )
        if accepted:
            result = trusted_project_coverage(cfg, verdict).functions[0].status
            assert result == "NEAR_MATCHING"
        else:
            with pytest.raises(ValueError, match="unsupported or unbound"):
                trusted_project_coverage(cfg, verdict)

    def test_trusted_bind_rejects_bool_counts(self, tmp_path: Path) -> None:
        from rebrew.config import load_config
        from rebrew.coverage.project import trusted_project_coverage
        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        _project(tmp_path)
        (tmp_path / "src" / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 1, "name": "foo"}])
        )
        cfg = load_config(tmp_path, target="good")
        verdict = TrustedCoverage(
            (TrustedVerification("src/function.c", 0x401000, 1, "EXACT", True),)
        )
        with pytest.raises(ValueError, match="unsupported or unbound"):
            trusted_project_coverage(cfg, verdict)

    def test_trusted_report_accounts_library_code_apart(self, tmp_path: Path) -> None:
        """Library rows leave the original code's totals; only a trusted verdict verifies one.

        LIBRARY classification says what is library, never that it matched:
        without a trusted verdict the row and its bytes stay library, not
        verified, whatever STATUS the project wrote.
        """
        from rebrew.config import load_config
        from rebrew.coverage.report import generate_decomp_dev_report
        from rebrew.workspace.status import TrustedCoverage, TrustedVerification

        _project(tmp_path)
        (tmp_path / "game.exe").write_bytes(make_pe(b"\xc3" + b"\x90\xc3" + b"\x90\x90\xc3"))
        write_source(
            tmp_path / "src" / "lib.c",
            "// ADDRESS: GOOD 0x401001\nint lib_a(void) { return 0; }\n"
            "// ADDRESS: GOOD 0x401003\nint lib_b(void) { return 0; }\n",
            metadata_dir=tmp_path,
            metadata_fields={
                "GOOD.0x401001": {"kind": "LIBRARY", "name": "lib_a", "size": 2, "status": "EXACT"},
                "GOOD.0x401003": {"kind": "LIBRARY", "name": "lib_b", "size": 3, "status": "EXACT"},
            },
        )
        (tmp_path / "src" / "function_structure.json").write_text(
            json.dumps(
                [
                    {"va": 0x401000, "size": 1, "name": "foo"},
                    {"va": 0x401001, "size": 2, "name": "lib_a"},
                    {"va": 0x401003, "size": 3, "name": "lib_b"},
                ]
            )
        )
        cfg = load_config(tmp_path, target="good")
        trusted = TrustedCoverage(
            (
                TrustedVerification("src/function.c", 0x401000, 1, "EXACT", 1),
                TrustedVerification("src/lib.c", 0x401001, 2, "RELOC", 2),
            )
        )
        summary = generate_decomp_dev_report(cfg, tmp_path / "report.json", trusted=trusted)
        measures = json.loads((tmp_path / "report.json").read_text())["measures"]
        expected = {
            "total_functions": 1,
            "matched_functions": 1,
            "original_code": 1,
            "matched_code": 1,
            "library_functions": 2,
            "library_code": 5,
            "library_verified_functions": 1,
            "library_verified_code": 2,
        }
        assert {key: summary.get(key) for key in expected} == expected
        assert {key: measures.get(key) for key in expected} == expected

    def test_existing_epoch_timestamp_config_is_read(self, tmp_path: Path) -> None:
        _project(tmp_path)
        config = tmp_path / "rebrew-project.toml"
        os.utime(config, ns=(0, 0))
        assert config.stat().st_mtime_ns == 0
        view = load_project_coverage(tmp_path, refresh=True)
        assert "good" in view.snapshots and not view.failures

    def test_missing_config_stays_an_error(self, tmp_path: Path) -> None:
        with pytest.raises(ProjectCoverageError, match="no rebrew-project.toml"):
            load_project_coverage(tmp_path, refresh=True)

    def test_reads_canonical_metadata_without_creating_exports(self, tmp_path: Path) -> None:
        _project(tmp_path)
        before = {p.relative_to(tmp_path) for p in project_files(tmp_path)}
        view = load_project_coverage(tmp_path)
        assert not view.failures
        assert view.snapshots["good"].functions[0].status == "EXACT"
        assert view.snapshots["good"].sections[".text"].size > 0
        assert {p.relative_to(tmp_path) for p in project_files(tmp_path)} == before

    def test_metadata_changes_replace_one_immutable_view(self, tmp_path: Path) -> None:
        _project(tmp_path)
        first = load_project_coverage(tmp_path)
        assert load_project_coverage(tmp_path) is first
        update_source_status(tmp_path, "NEAR_MATCHING", "GOOD", 0x401000, updated_by="test")
        second = load_project_coverage(tmp_path, refresh=True)
        assert second is not first
        assert second.versions != first.versions
        assert second.snapshots["good"].functions[0].status == "NEAR_MATCHING"
        assert first.snapshots["good"].functions[0].status == "EXACT"

    def test_one_broken_target_does_not_hide_healthy_targets(self, tmp_path: Path) -> None:
        _project(tmp_path, extra='[targets.bad]\nbinary = "bad.exe"\narch = "invalid-arch"\n')
        view = load_project_coverage(tmp_path)
        assert set(view.snapshots) == {"good"}
        assert "bad" in view.failures
        assert "invalid-arch" in view.failures["bad"]

    def test_config_change_during_refresh_invalidates_poll_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        first = load_project_coverage(tmp_path)
        original = coverage_project._inputs
        changed = False

        def change_config(cfg: Any, scans: Any = None) -> Any:
            nonlocal changed
            if not changed:
                changed = True
                config = tmp_path / "rebrew-project.toml"
                config.write_text(config.read_text() + "\n")
            return original(cfg, scans)

        with monkeypatch.context() as patch:
            patch.setattr(coverage_project, "_inputs", change_config)
            with pytest.raises(ProjectCoverageError, match="configuration changed"):
                load_project_coverage(tmp_path, refresh=True)
        # A failed refresh must not keep serving stale ``first``: expect a new
        # object, same snapshot/failures, versions one byte larger (newline).
        rebuilt = load_project_coverage(tmp_path)
        assert rebuilt is not first
        assert rebuilt.snapshots == first.snapshots
        assert rebuilt.failures == first.failures
        assert set(rebuilt.snapshots) == {"good"}
        assert not rebuilt.failures
        assert rebuilt.versions[0][2] == first.versions[0][2] + 1

    def test_poll_during_a_config_rebuild_waits_for_the_new_view(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A poll inside the window while a refresh rebuilds a changed config gets a view.

        The refresh clears the view under the project lock; the poll must
        wait for the rebuilt one rather than answer the cleared state.
        """
        import threading
        from pathlib import PosixPath
        from typing import Self, override

        root = tmp_path.resolve()
        _project(root)
        monkeypatch.setattr(coverage_project, "_POLL_INTERVAL", 3600.0)
        load_project_coverage(root)
        config = root / "rebrew-project.toml"
        config.write_text(config.read_text() + "\n")
        original = coverage_project._inputs
        rebuilding = threading.Event()
        release = threading.Event()
        polled = threading.Event()

        def parked_inputs(cfg: Any, scans: Any = None) -> Any:
            if threading.current_thread().name == "refresh" and not rebuilding.is_set():
                rebuilding.set()
                assert release.wait(30)
            return original(cfg, scans)

        class _Signalling(PosixPath):
            """A root spelling whose resolve() marks the poll past the fast path."""

            @override
            def resolve(self, strict: bool = False) -> Self:
                polled.set()
                return super().resolve(strict=strict)

        outcome: dict[str, Any] = {}

        def poll() -> None:
            try:
                outcome["view"] = load_project_coverage(_Signalling(root))
            except BaseException as exc:  # the thread's outcome, re-checked below
                outcome["error"] = exc
            finally:
                polled.set()

        monkeypatch.setattr(coverage_project, "_inputs", parked_inputs)
        refresh = threading.Thread(
            target=load_project_coverage, args=(root,), kwargs={"refresh": True}, name="refresh"
        )
        refresh.start()
        assert rebuilding.wait(30)
        poller = threading.Thread(target=poll)
        poller.start()
        assert polled.wait(30)
        release.set()
        refresh.join(30)
        poller.join(30)
        assert not refresh.is_alive() and not poller.is_alive()
        assert "error" not in outcome, outcome
        assert set(outcome["view"].snapshots) == {"good"}

    def test_poll_after_a_rebuild_raised_past_the_cleared_view_rebuilds(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A refresh that cleared the view for a changed config and then raised an
        error outside the read errors leaves no view; the next poll inside the
        window rebuilds instead of failing on the missing view."""
        _project(tmp_path)
        monkeypatch.setattr(coverage_project, "_POLL_INTERVAL", 3600.0)
        load_project_coverage(tmp_path)
        config = tmp_path / "rebrew-project.toml"
        config.write_text(config.read_text() + "\n")

        def broken_target_view(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("target view failed")

        with monkeypatch.context() as patch:
            patch.setattr(coverage_project, "_target_view", broken_target_view)
            with pytest.raises(RuntimeError, match="target view failed"):
                load_project_coverage(tmp_path, refresh=True)
        view = load_project_coverage(tmp_path)
        assert set(view.snapshots) == {"good"}
        assert not view.failures

    def test_target_view_first_attempt_reuses_caller_config_without_reload(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        from rebrew.config import load_config

        real_load = coverage_project.load_config
        calls: list[tuple[Any, Any]] = []

        def counted(root: Any, target: Any = None) -> Any:
            calls.append((root, target))
            return real_load(root, target=target)

        monkeypatch.setattr(coverage_project, "load_config", counted)
        cfg = load_config(tmp_path, target="good")
        calls.clear()
        view = coverage_project._target_view(cfg, None)
        assert calls == []
        assert view.snapshot is not None

    def test_trusted_coverage_reloads_a_stale_caller_config(self, tmp_path: Path) -> None:
        """An uncached trusted snapshot must not publish a frame built from a
        config the caller loaded before the project file was edited: the
        caller gates nothing here, unlike the poll path's stat key."""
        _project(tmp_path)
        (tmp_path / "src" / "function_structure.json").write_text(
            json.dumps([{"va": 0x401000, "size": 1, "name": "foo"}])
        )
        from rebrew.config import load_config
        from rebrew.coverage.project import trusted_project_coverage
        from rebrew.workspace.status import TrustedCoverage

        cfg = load_config(tmp_path, target="good")
        config = tmp_path / "rebrew-project.toml"
        config.write_text(
            config.read_text().replace('binary = "game.exe"', 'binary = "missing.exe"')
        )
        with pytest.raises(ProjectCoverageError, match="target binary missing"):
            trusted_project_coverage(cfg, TrustedCoverage(()))

    def test_target_view_retry_reloads_config_after_input_change(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        from rebrew.config import load_config

        real_load = coverage_project.load_config
        real_build = coverage_project.build_catalog_data
        state = {"edited": False}

        def edit_once(cfg: Any, **kwargs: Any) -> dict[str, Any]:
            result = real_build(cfg, **kwargs)
            if not state["edited"]:
                state["edited"] = True
                source = tmp_path / "src" / "function.c"
                source.write_text(source.read_text() + "\n/* concurrent edit */\n")
            return result

        calls: list[Any] = []

        def counted(root: Any, target: Any = None) -> Any:
            calls.append(target)
            return real_load(root, target=target)

        monkeypatch.setattr(coverage_project, "build_catalog_data", edit_once)
        monkeypatch.setattr(coverage_project, "load_config", counted)
        cfg = load_config(tmp_path, target="good")
        calls.clear()
        view = coverage_project._target_view(cfg, None)
        assert calls == ["good"]
        assert view.snapshot is not None

    def test_failed_refresh_does_not_serve_stale_view(self, tmp_path: Path) -> None:
        _project(tmp_path)
        load_project_coverage(tmp_path)
        (tmp_path / "rebrew-project.toml").write_text("[broken")
        with pytest.raises(ProjectCoverageError, match="cannot read project coverage"):
            load_project_coverage(tmp_path, refresh=True)
        with pytest.raises(ProjectCoverageError, match="cannot read project coverage"):
            load_project_coverage(tmp_path)

    def test_malformed_project_never_falls_back_to_old_exports(self, tmp_path: Path) -> None:
        (tmp_path / "rebrew-project.toml").write_text("[broken")
        (tmp_path / "db").mkdir()
        with pytest.raises(ProjectCoverageError, match="cannot read project coverage"):
            load_project_coverage(tmp_path)

    def test_continuously_changing_inputs_do_not_publish_a_mixed_frame(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(tmp_path)
        original = coverage_project.build_catalog_data

        def _change_after_scan(cfg: Any, **kwargs: Any) -> dict[str, Any]:
            result = original(cfg, **kwargs)
            source = tmp_path / "src" / "function.c"
            source.write_text(source.read_text() + "\n/* concurrent edit */\n")
            return result

        monkeypatch.setattr(coverage_project, "build_catalog_data", _change_after_scan)
        view = load_project_coverage(tmp_path)
        assert not view.snapshots
        assert "inputs changed" in view.failures["good"]

    def test_bootstrap_scrubs_a_failed_target_name_when_no_target_loads(
        self, tmp_path: Path
    ) -> None:
        """A target name is project-controlled: a failure's key reached `bootstrap()` raw (D-engines8-051).

        Every payload string, keys included, is walked, so an unscrubbed member
        fails here whatever branch built it.
        """
        from rebrew.coverage.dashboard import Dashboard
        from rebrew.utils import _BIDI_FORMAT_CHARS

        def strings(value: Any) -> list[str]:
            if isinstance(value, str):
                return [value]
            if isinstance(value, dict):
                return [s for k, v in value.items() for s in (*strings(k), *strings(v))]
            if isinstance(value, list):
                return [s for item in value for s in strings(item)]
            return []

        name = "bad\u202e\u200dexe"
        (tmp_path / "rebrew-project.toml").write_text(
            f'[project]\nname = "live"\ndefault_target = "{name}"\nshared_dir = ""\n'
            '[compiler]\nprofile = "msvc-6.0"\nincludes = ""\nlibs = ""\n'
            f'[targets."{name}"]\nbinary = "bad.exe"\narch = "invalid-arch"\n',
            encoding="utf-8",
        )
        for expose_paths in (True, False):
            dashboard = Dashboard(tmp_path, expose_paths=expose_paths)
            direct = dashboard.bootstrap()
            code, _, body = dashboard.handle("GET", "/api/bootstrap", {})
            assert code == 200
            served = json.loads(body)
            for payload in (direct, served):
                assert payload["targets"] == [] and list(payload["failures"]) == ["badexe"]
                assert not [s for s in strings(payload) if _BIDI_FORMAT_CHARS.intersection(s)]
            assert direct == served

    def test_live_dashboard_reports_failed_siblings(self, tmp_path: Path) -> None:
        import json

        from rebrew.coverage.dashboard import Dashboard

        _project(tmp_path, extra='[targets.bad]\nbinary = "bad.exe"\narch = "invalid-arch"\n')
        dashboard = Dashboard(tmp_path, expose_paths=True)
        for route in ("/api/targets", "/api/bootstrap", "/api/health"):
            code, _, body = dashboard.handle("GET", route, {})
            payload = json.loads(body)
            # Degraded health answers 503 by design (a probe reads the code).
            assert code == (503 if route == "/api/health" else 200)
            assert "invalid-arch" in payload["failures"]["bad"]
            if route == "/api/health":
                assert payload["status"] == "degraded"
        remote = Dashboard(tmp_path, expose_paths=False)
        payload = json.loads(remote.handle("GET", "/api/health", {})[2])
        assert "invalid-arch" not in payload["failures"]["bad"]
        assert "coverage_source" not in payload

    def test_inventory_rewrite_with_restored_mtime_rebuilds_names(self, tmp_path: Path) -> None:
        import json
        import os

        _project(tmp_path)
        inventory = tmp_path / "src" / "function_structure.json"
        inventory.write_text(json.dumps([{"va": 0x401000, "name": "alpha", "size": 1}]))
        before = inventory.stat()
        first = load_project_coverage(tmp_path)
        inventory.write_text(inventory.read_text().replace("alpha", "bravo"))
        os.utime(inventory, ns=(before.st_atime_ns, before.st_mtime_ns))
        second = load_project_coverage(tmp_path, refresh=True)
        assert first.snapshots["good"].functions[0].list_name == "alpha"
        assert second.snapshots["good"].functions[0].list_name == "bravo"

    def test_archive_and_compile_command_sources_are_inputs(self, tmp_path: Path) -> None:
        import json

        _project(tmp_path)
        from rebrew.config import load_config

        cfg = load_config(tmp_path)
        cfg.raw_link = tmp_path / "build" / "game.exe"
        cfg.external_libs = {"runtime": "refs/runtime.lib"}
        commands = cfg.raw_link.parent / "compile_commands.json"
        commands.parent.mkdir()
        commands.write_text(json.dumps([{"directory": str(tmp_path), "file": "outside.c"}]))
        paths = {row[0] for row in coverage_project._inputs(cfg)}
        assert str(commands) in paths
        assert str(tmp_path / "outside.c") in paths
        assert str(tmp_path / "refs" / "runtime.lib") in paths

    def test_shared_roots_are_walked_once_per_poll(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(
            tmp_path,
            extra='[targets.other]\nbinary = "game.exe"\nreversed_dir = "src"\nmodule = "OTHER"\n',
        )
        load_project_coverage(tmp_path)
        original = coverage_project.scan_files
        walked: list[Path] = []

        def scan(root: Path) -> list[Path]:
            walked.append(root)
            return original(root)

        monkeypatch.setattr(coverage_project, "scan_files", scan)
        load_project_coverage(tmp_path, refresh=True)
        assert walked.count(tmp_path / "src") == 1
        assert Path() not in walked

    def test_poll_scope_stats_each_path_once_and_stays_fresh_outside(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.config import load_config

        _project(tmp_path)
        cfg = load_config(tmp_path)
        original = coverage_project._stat_identity_str
        statted: list[str] = []

        def counting(path_str: str) -> tuple[int, int, int, int]:
            statted.append(path_str)
            return original(path_str)

        monkeypatch.setattr(coverage_project, "_stat_identity_str", counting)
        first = coverage_project.coverage_inputs(cfg)
        assert statted
        # Outside a poll scope every call stats afresh, so an edit is seen.
        statted.clear()
        source = tmp_path / "src" / "function.c"
        source.write_text(source.read_text() + "// edit\n")
        assert coverage_project.coverage_inputs(cfg) != first
        assert statted
        # Inside one scope, repeat calls (with or without a shared scans
        # walk) reuse the scope's stat memo verbatim: the final-validation
        # and retry paths must not re-stat the whole set.
        statted.clear()
        with coverage_project._meta_inputs_scope():
            scoped = coverage_project.coverage_inputs(cfg)
            assert coverage_project.coverage_inputs(cfg) == scoped
            assert coverage_project.coverage_inputs(cfg, {}) == scoped
        assert statted
        assert len(statted) == len(set(statted))

    def test_corrupt_binary_is_an_explicit_failure(self, tmp_path: Path) -> None:
        _project(tmp_path)
        (tmp_path / "game.exe").write_bytes(b"not an executable")
        view = load_project_coverage(tmp_path)
        assert not view.snapshots
        assert "good" in view.failures

    def test_unchanged_failure_reuses_the_same_view(self, tmp_path: Path) -> None:
        _project(tmp_path, extra='[targets.bad]\nbinary = "bad.exe"\narch = "invalid-arch"\n')
        first = load_project_coverage(tmp_path)
        second = load_project_coverage(tmp_path, refresh=True)
        assert second is first

    def test_failure_reason_with_surrogateescape_path_still_versions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # A failure reason is str(exc) over a path carrying a
        # surrogateescape byte (U+DCFF for a non-UTF-8 disk byte); the
        # version digest over it must encode with surrogateescape, not
        # raise UnicodeEncodeError inside load_project_coverage.
        _project(tmp_path)
        bad = tmp_path / "caf\udcff.exe"

        def _fail(*args: Any, **kwargs: Any) -> Any:
            raise ValueError(f"cannot open {bad}: permission denied")

        monkeypatch.setattr(coverage_project, "_target_view", _fail)
        view = load_project_coverage(tmp_path)
        assert not view.snapshots
        assert "caf\udcff.exe" in view.failures["good"]
        assert view.versions[0][1]


class TestPortableHistoryMigration:
    def test_selected_import_ignores_broken_sibling_and_preview_writes_nothing(
        self, tmp_path: Path
    ) -> None:

        from typer.testing import CliRunner

        from rebrew.coverage.history import app
        from rebrew.coverage.toml import render_coverage_toml
        from rebrew.metadata.functions import load_status_history

        _project(tmp_path)
        portable = tmp_path / "portable"
        portable.mkdir()
        event = {
            "va": 0x401000,
            "old_status": "STUB",
            "new_status": "EXACT",
            "changed_at": "2026-10-10T12:00:00+00:00",
            "updated_by": "verify",
        }
        (portable / "coverage-good.toml").write_text(
            render_coverage_toml("good", {}, history=[event])
        )
        (portable / "coverage-bad.toml").write_text("[broken")
        before = {str(p): p.read_bytes() for p in project_files(tmp_path)}
        runner = CliRunner()
        args = ["--root", str(tmp_path), "--snapshots", str(portable), "--json"]
        all_targets = runner.invoke(app, [*args, "--dry-run"])
        assert all_targets.exit_code == 0, all_targets.output
        assert [row["target"] for row in cli_payload(all_targets)["results"]] == ["good"]
        preview = runner.invoke(app, [*args, "--target", "good", "--dry-run"])
        assert preview.exit_code == 0, preview.output
        assert cli_payload(preview)["results"][0]["functions_changed"] == 1
        assert before == {str(p): p.read_bytes() for p in project_files(tmp_path)}
        applied = runner.invoke(app, [*args, "--target", "good"])
        assert applied.exit_code == 0, applied.output
        assert load_status_history(tmp_path, "GOOD") == [event]

    def test_export_refuses_to_overwrite_unimported_history(self, tmp_path: Path) -> None:
        from rebrew.coverage.toml import render_coverage_toml, write_coverage_toml

        _project(tmp_path)
        portable = tmp_path / "portable"
        portable.mkdir()
        path = portable / "coverage-good.toml"
        path.write_text(
            render_coverage_toml(
                "good",
                {},
                history=[
                    {
                        "va": 0x401000,
                        "old_status": "STUB",
                        "new_status": "EXACT",
                        "changed_at": "2026-10-10T12:00:00+00:00",
                        "updated_by": "verify",
                    }
                ],
            )
        )
        before = path.read_bytes()
        from rebrew.coverage.toml import CoverageTomlError

        with pytest.raises(CoverageTomlError, match="import-history"):
            write_coverage_toml(tmp_path, portable, target="good")
        assert path.read_bytes() == before


class TestProjectCoherence:
    def test_shared_edit_during_second_target_withdraws_first_target(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(
            tmp_path,
            extra='[targets.zother]\nbinary="game.exe"\nreversed_dir="src"\nmodule ="GOOD"\n',
        )
        original = coverage_project.build_catalog_data
        changed = False

        def _edit_on_second(cfg: Any, **kwargs: Any) -> dict[str, Any]:
            nonlocal changed
            if cfg.target_name == "zother" and not changed:
                changed = True
                update_source_status(tmp_path, "NEAR_MATCHING", "GOOD", 0x401000, updated_by="test")
            return original(cfg, **kwargs)

        monkeypatch.setattr(coverage_project, "build_catalog_data", _edit_on_second)
        view = load_project_coverage(tmp_path)
        assert "good" not in view.snapshots
        assert "inputs changed" in view.failures["good"]
        assert view.snapshots["zother"].functions[0].status == "NEAR_MATCHING"

    def test_store_created_during_a_build_is_retried_not_failed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A metadata store that appears mid-build retries the target in the same poll."""
        _project(tmp_path)
        original = coverage_project.build_catalog_data
        created = False

        def _create_store(cfg: Any, **kwargs: Any) -> dict[str, Any]:
            nonlocal created
            if not created:
                created = True
                (tmp_path / "rebrew-data.toml").write_text("format = 2\n")
            return original(cfg, **kwargs)

        monkeypatch.setattr(coverage_project, "build_catalog_data", _create_store)
        view = load_project_coverage(tmp_path)
        assert created
        assert dict(view.failures) == {}
        assert set(view.snapshots) == {"good"}

    def test_final_validation_error_is_target_scoped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _project(
            tmp_path,
            extra='[targets.zother]\nbinary="game.exe"\nreversed_dir="src"\nmodule ="OTHER"\n',
        )
        original = coverage_project._inputs
        calls: dict[str, int] = {}

        def _unreadable_at_publication(cfg: Any, scans: Any = None) -> Any:
            calls[cfg.target_name] = calls.get(cfg.target_name, 0) + 1
            if cfg.target_name == "good" and calls["good"] == 4:
                raise PermissionError("source became unreadable")
            return original(cfg, scans)

        monkeypatch.setattr(coverage_project, "_inputs", _unreadable_at_publication)
        view = load_project_coverage(tmp_path)
        assert set(view.snapshots) == {"zother"}
        assert "source became unreadable" in view.failures["good"]

"""Similarity is protected comparison evidence, independent of byte coverage."""

from typing import Any
lazy from pathlib import Path

import pytest
from bin_util import make_pe
from source_util import write_source

from rebrew.compiler.overrides import resolve_compile_overrides_cached
from rebrew.config import load_config
from rebrew.coverage.project import load_project_coverage
from rebrew.lint.metadata_rules import check_W031_metadata_store
from rebrew.metadata.functions import (
    get_entry,
    remove_field,
    set_fields,
    update_field,
    update_source_status,
    update_statuses_batch,
    validate_metadata_field,
)
from rebrew.status import collect_status
from rebrew.verify.hash import comparison_inputs


def _evidence(status: str = "SIZE_MISMATCH", **extra: Any) -> dict[str, Any]:
    return {"status": status, "writer": "test", "input_hash": "a" * 64, **extra}


def _record(root: Path, **extra: Any) -> None:
    update_source_status(
        root,
        "SIZE_MISMATCH",
        "GOOD",
        0x401000,
        updated_by="test",
        force=True,
        verification=_evidence(**extra),
    )


def test_records_and_replaces_similarity(tmp_path: Path) -> None:
    _record(
        tmp_path,
        similarity=87.5,
        aligned_pairs=7,
        target_instructions=8,
        candidate_instructions=8,
        hunks=2,
    )
    row = get_entry(tmp_path, 0x401000, "GOOD")
    assert row["similarity"] == 87.5
    assert row["verification"]["aligned_pairs"] == 7
    update_field(tmp_path, 0x401000, "note", "reviewed", "GOOD")
    assert get_entry(tmp_path, 0x401000, "GOOD")["similarity"] == 87.5
    _record(tmp_path)
    assert "similarity" not in get_entry(tmp_path, 0x401000, "GOOD")


@pytest.mark.parametrize("value", [True, "90", -1, 101, float("nan"), float("inf")])
def test_rejects_invalid_similarity(value: Any) -> None:  # type: ignore[misc]
    with pytest.raises(ValueError, match="similarity"):
        validate_metadata_field("similarity", value)


@pytest.mark.parametrize("value", [0, 100, 87.5])
def test_accepts_percentage(value: Any) -> None:  # type: ignore[misc]
    assert validate_metadata_field("similarity", value) == value


@pytest.mark.parametrize("operation", ["update", "set", "remove", "verdict_fields"])
def test_generic_writers_cannot_forge_similarity(tmp_path: Path, operation: str) -> None:
    with pytest.raises(ValueError, match="similarity"):
        if operation == "update":
            update_field(tmp_path, 0x401000, "similarity", 90, "GOOD")
        elif operation == "set":
            set_fields(tmp_path, 0x401000, {"similarity": 90}, "GOOD")
        elif operation == "remove":
            remove_field(tmp_path, 0x401000, "similarity", "GOOD")
        else:
            update_statuses_batch(
                tmp_path,
                [
                    {
                        "module": "GOOD",
                        "va": 0x401000,
                        "new_status": "EXACT",
                        "fields": {"similarity": 90},
                    }
                ],
            )


def test_new_verdict_without_measurement_clears_similarity(tmp_path: Path) -> None:
    _record(tmp_path, similarity=50)
    update_source_status(tmp_path, "COMPILE_ERROR", "GOOD", 0x401000, force=True)
    assert "similarity" not in get_entry(tmp_path, 0x401000, "GOOD")


def _project(root: Path, store: Path | None = None) -> Any:
    """The project at *root* with one recorded similarity; its metadata store at *store*."""
    store = store or root
    (root / "rebrew-project.toml").write_text(
        '[project]\nname="similarity"\ndefault_target="good"\nshared_dir=""\n'
        '[compiler]\nprofile="msvc-6.0"\nincludes=""\nlibs=""\n'
        '[targets.good]\nbinary="game.exe"\nreversed_dir="src"\nmodule="GOOD"\n'
    )
    (root / "game.exe").write_bytes(make_pe(b"\xc3"))
    source = root / "src" / "function.c"
    source.parent.mkdir()
    write_source(
        source,
        "/* ADDRESS: GOOD 0x401000 */\nint foo(void) { return 0; }\n",
        metadata_dir=store,
        metadata_fields={"GOOD.0x401000": {"kind": "FUNCTION", "name": "foo", "size": 1}},
    )
    cfg = load_config(root, target="good")
    assert cfg.metadata_dir.resolve() == store.resolve()
    toolchain, cflags = resolve_compile_overrides_cached(cfg, source.parent, "", "", "GOOD")
    inputs = comparison_inputs(
        cfg,
        source,
        b"\xc3",
        toolchain=toolchain,
        cflags=cflags,
        module="GOOD",
        va=0x401000,
    )
    assert inputs
    _record(store, **{k: v for k, v in inputs.items() if k != "input_hash"}, similarity=75)
    return cfg


def test_status_reads_similarity_from_a_store_in_the_source_tree(tmp_path: Path) -> None:
    """A row's ``file`` is relative to the metadata root, not the project root
    (D-engines10-1603)."""
    cfg = _project(tmp_path, tmp_path / "src")
    assert get_entry(tmp_path / "src", 0x401000, "GOOD")["file"] == "function.c"
    report = collect_status(cfg)
    assert report.to_dict()["similarity"]["SIZE_MISMATCH"] == {"count": 1, "mean": 75.0}


def test_stale_compiler_score_skips_file_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.compiler import overrides
    from rebrew.verify import hash as verify_hash

    cfg = _project(tmp_path)
    row = get_entry(tmp_path, 0x401000, "GOOD")
    assert verify_hash.current_similarity(cfg, row) == 75
    cfg.compiler_command += " -changed"
    monkeypatch.setattr(
        overrides,
        "resolve_compile_overrides_cached",
        lambda *args: pytest.fail("resolved flags for stale receipt"),
    )
    monkeypatch.setattr(
        verify_hash, "source_hash", lambda *args: pytest.fail("read source for stale receipt")
    )
    assert verify_hash.current_similarity(cfg, row) is None


def test_shared_similarity_checker_is_thread_safe(tmp_path: Path) -> None:
    """Pool workers sharing one checker must not race its lazy memos.

    Fill work (source body, overrides, header fingerprint) runs outside the
    checker lock and re-checks before store; concurrent status/coverage
    scans must still agree on the same score.
    """
    import threading

    from thread_util import join_all

    from rebrew.verify import hash as verify_hash

    cfg = _project(tmp_path)
    row = get_entry(tmp_path, 0x401000, "GOOD")
    errors: list[BaseException] = []
    scores: list[float | None] = []
    scores_lock = threading.Lock()

    # One shared checker across threads (status/coverage pool shape).
    with verify_hash.similarity_checker(cfg) as shared:

        def shared_worker() -> None:
            try:
                for _ in range(32):
                    score = shared(row)
                    with scores_lock:
                        scores.append(score)
            except BaseException as exc:
                with scores_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=shared_worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        join_all(threads)
    assert errors == []
    assert scores and all(score == 75 for score in scores)


def test_unresolvable_headers_hide_similarity_without_aborting_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An include-resolution error leaves the row without a similarity; the status scan
    still finishes (D-engines15-331)."""
    from rebrew.verify import hash as verify_hash

    cfg = _project(tmp_path)

    def unreadable(*args: Any, **kwargs: Any) -> str:
        raise OSError("include closure unreadable")

    monkeypatch.setattr(verify_hash, "entry_headers_fp", unreadable)
    report = collect_status(cfg)
    assert report.load_error == ""
    assert report.to_dict()["similarity"] == {}


def test_status_and_coverage_use_current_similarity(tmp_path: Path) -> None:
    cfg = _project(tmp_path)
    report = collect_status(cfg)
    assert report.to_dict()["similarity"]["SIZE_MISMATCH"] == {"count": 1, "mean": 75.0}
    assert report.matched_bytes == 0
    view = load_project_coverage(tmp_path)
    assert view.snapshots["good"].verify_results[0]["similarity"] == 0.75
    assert view.snapshots["good"].functions[0].similarity == 0.75
    source = tmp_path / "src" / "function.c"
    source.write_text(source.read_text().replace("return 0", "return 1"))
    assert collect_status(cfg).to_dict()["similarity"] == {}
    assert load_project_coverage(tmp_path, refresh=True).snapshots["good"].verify_results == ()


def test_status_ignores_nonfinite_similarity(tmp_path: Path) -> None:
    """A hand-edited NaN similarity must not poison the mean or break JSON."""
    import json

    cfg = _project(tmp_path)
    path = tmp_path / "rebrew-functions.toml"
    path.chmod(0o644)
    text = path.read_text()
    assert "similarity" in text
    path.write_text(text.replace("similarity = 75", "similarity = nan"))
    report = collect_status(cfg)
    assert report.to_dict()["similarity"] == {}
    json.dumps(report.to_dict(), allow_nan=False)


def test_status_similarity_mean_survives_float_max_entries() -> None:
    """Two finite similarities near float max must not overflow the mean to inf."""
    from rebrew.status.collect import _similarity_mean

    assert _similarity_mean([1e308, 1e308]) == 1e308
    assert _similarity_mean([57.3, 99.9, 0.0]) == 52.4
    assert _similarity_mean([]) == 0.0
    assert _similarity_mean([float("inf"), 1.0]) == 1.0
    assert _similarity_mean([float("nan")]) == 0.0
    # A huge int past float range must not raise out of math.isfinite:
    # it reads as unmeasured, the finite entries still mean normally.
    assert _similarity_mean([10**400, 1.0]) == 1.0
    assert _similarity_mean([10**400]) == 0.0
    # bool is an int subclass: float(True) is 1.0 and would invent a 1% mean
    # from ``similarity = true``; False would invent 0% beside a real score.
    assert _similarity_mean([True]) == 0.0
    assert _similarity_mean([False]) == 0.0
    assert _similarity_mean([True, 50.0]) == 50.0
    assert _similarity_mean([False, 50.0]) == 50.0


def test_status_ignores_bool_similarity(tmp_path: Path) -> None:
    """Hand-edited ``similarity = true`` must not invent a 1% mean."""
    import json

    cfg = _project(tmp_path)
    path = tmp_path / "rebrew-functions.toml"
    path.chmod(0o644)
    text = path.read_text()
    assert "similarity" in text
    path.write_text(text.replace("similarity = 75", "similarity = true"))
    report = collect_status(cfg)
    assert report.to_dict()["similarity"] == {}
    json.dumps(report.to_dict(), allow_nan=False)


def test_lint_requires_a_verdict_for_similarity(tmp_path: Path) -> None:
    cfg = _project(tmp_path)
    path = tmp_path / "rebrew-functions.toml"
    path.chmod(0o644)
    path.write_text('format=3\n["GOOD.0x401000"]\nsimilarity=50\n')
    findings = check_W031_metadata_store(cfg)
    assert any(
        "similarity" in message and "verdict" in message
        for result in findings
        for _, code, message in result.warnings
        if code == "W031"
    )


@pytest.mark.parametrize(
    "field,value", [("cflags", "/Od"), ("size", 2), ("toolchain", "msvc-6.0-sp5")]
)
def test_compile_override_changes_hide_similarity(tmp_path: Path, field: str, value: Any) -> None:  # type: ignore[misc]
    cfg = _project(tmp_path)
    update_field(tmp_path, 0x401000, field, value, "GOOD")
    assert collect_status(cfg).to_dict()["similarity"] == {}


@pytest.mark.parametrize(
    "count", ["aligned_pairs", "target_instructions", "candidate_instructions", "hunks"]
)
@pytest.mark.parametrize("value", [-1, True, 1.5, "7"])
def test_rejects_invalid_alignment_counts(tmp_path: Path, count: str, value: Any) -> None:  # type: ignore[misc]
    with pytest.raises(ValueError, match=count):
        _record(tmp_path, similarity=50, **{count: value})
    assert get_entry(tmp_path, 0x401000, "GOOD") == {}

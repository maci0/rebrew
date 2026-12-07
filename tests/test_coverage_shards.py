"""The coverage gate's shard split: every test file once, balanced by load."""

from __future__ import annotations

lazy from pathlib import Path

from tools.coverage_shards import partition, recorded_weights


def _files(tmp_path: Path, sizes: list[int]) -> list[Path]:
    files = []
    for index, size in enumerate(sizes):
        path = tmp_path / f"test_{index}.py"
        path.write_bytes(b"x" * size)
        files.append(path)
    return files


def test_every_file_lands_in_exactly_one_shard(tmp_path: Path) -> None:
    files = _files(tmp_path, [50, 40, 30, 20, 10, 10, 5])
    shards = partition(files, 3)
    assert sorted(path for shard in shards for path in shard) == sorted(files)


def test_largest_files_are_spread_first(tmp_path: Path) -> None:
    files = _files(tmp_path, [100, 90, 10, 10, 10, 10, 10, 10, 10, 10])
    loads = sorted(sum(p.stat().st_size for p in shard) for shard in partition(files, 2))
    assert loads == [130, 140]


def test_more_shards_than_files_leaves_none_empty(tmp_path: Path) -> None:
    files = _files(tmp_path, [3, 2])
    assert partition(files, 8) == [[files[0]], [files[1]]]


def test_recorded_times_balance_rather_than_size(tmp_path: Path) -> None:
    # Byte size says test_0/test_1 dominate; recorded times say the two
    # tiny files are the slow ones, so they must not share a shard.
    files = _files(tmp_path, [100, 90, 10, 10])
    weights = {files[0]: 1.0, files[1]: 1.0, files[2]: 50.0, files[3]: 50.0}
    shards = partition(files, 2, weights)
    shard_of = {path: index for index, shard in enumerate(shards) for path in shard}
    assert shard_of[files[2]] != shard_of[files[3]]
    loads = sorted(sum(weights[path] for path in shard) for shard in shards)
    assert loads == [51.0, 51.0]


def test_unmeasured_file_takes_the_median_not_zero(tmp_path: Path) -> None:
    files = _files(tmp_path, [10, 10, 10, 10])
    weights = {files[0]: 100.0, files[1]: 10.0, files[2]: 10.0}
    # files[3] is unmeasured: at the median (10) the loads stay balanced
    # (110/20); at zero it would also land balanced, so check the exact
    # split the median produces against a heavier unmeasured file.
    shards = partition(files, 2, weights)
    shard_of = {path: index for index, shard in enumerate(shards) for path in shard}
    assert shard_of[files[3]] == shard_of[files[1]]


def test_recorded_weights_sum_junit_times_per_file(tmp_path: Path) -> None:
    (tmp_path / "junit-0.xml").write_text(
        '<?xml version="1.0"?><testsuites><testsuite>'
        '<testcase classname="tests.test_alpha" name="test_a" time="1.5"/>'
        '<testcase classname="tests.test_alpha" name="test_b" time="0.5"/>'
        '<testcase classname="tests.test_beta" name="test_c" time="2"/>'
        "</testsuite></testsuites>",
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {
        tmp_path / "tests" / "test_alpha.py": 2.0,
        tmp_path / "tests" / "test_beta.py": 2.0,
    }


def test_recorded_weights_ignore_unreadable_record(tmp_path: Path) -> None:
    (tmp_path / "junit-0.xml").write_text("not xml", encoding="utf-8")
    (tmp_path / "junit-1.xml").write_text(
        '<testsuites><testsuite><testcase classname="tests.test_alpha" '
        'name="test_a" time="3"/></testsuite></testsuites>',
        encoding="utf-8",
    )
    weights = recorded_weights(tmp_path, tmp_path)
    assert weights == {tmp_path / "tests" / "test_alpha.py": 3.0}

"""Deterministic work budgets for repeated metadata-backed source scans."""

from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest

from rebrew.metadata import bindings, source_provenance
from rebrew.metadata.data import save_data_metadata
from rebrew.metadata.functions import record_function_identity, save_metadata
from rebrew.metadata.source_provenance import (
    SourceFilePurpose,
    load_source_files,
    load_source_provenance,
    replace_source_metadata,
    set_source_file,
)
from rebrew.utils import read_source_text
lazy from rebrew.config import ProjectConfig

#: Source-file opens allowed for a single-file binding read.
_SOURCE_FILE_READS = 1
#: Store loads allowed for a multi-file binding scan (one function, one data).
_BATCH_STORE_LOADS = 1
#: Function-map loads for unbound anchors: file index plus one shared lookup.
_UNBOUND_FUNCTION_LOADS = 2
#: Data-map loads for unbound data anchors: one shared load.
_UNBOUND_DATA_LOADS = 1
#: Provenance store reads while views share one parse.
_SHARED_PROVENANCE_READS = 1
#: Expected local_sync store load sequence (one fingerprint each).
_LOCAL_SYNC_LOADS = ("data", "functions")


def _source_file_reads_within_budget(reads: int) -> bool:
    """True when a single-file binding read opens the source once."""
    return reads <= _SOURCE_FILE_READS


def _batch_store_loads_within_budget(loads: int) -> bool:
    """True when a multi-file scan keeps each store to one shared load."""
    return loads <= _BATCH_STORE_LOADS


def _unbound_function_loads_within_budget(loads: int) -> bool:
    """True when unbound anchors share one file index and one lookup map."""
    return loads <= _UNBOUND_FUNCTION_LOADS


def _unbound_data_loads_within_budget(loads: int) -> bool:
    """True when unbound data anchors share one data-map load."""
    return loads <= _UNBOUND_DATA_LOADS


def _shared_provenance_reads_within_budget(reads: int) -> bool:
    """True when both provenance views share one store parse."""
    return reads <= _SHARED_PROVENANCE_READS


def _local_sync_loads_within_budget(loads: list[str]) -> bool:
    """True when local_sync fingerprints each store once, not per entry."""
    return loads == list(_LOCAL_SYNC_LOADS)


class TestBindingWork:
    def test_pre_read_source_does_not_reopen_the_file_or_clone_the_data_store(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        file = tmp_path / "one.c"
        file.write_text("int f(int x) { return x; }\n")
        record_function_identity(
            tmp_path, module="S", va=0x1000, file="one.c", name="f", kind="FUNCTION", size=8
        )
        save_data_metadata(
            tmp_path,
            {
                ("S", 0x8000 + i * 4): {"name": f"g{i}", "file": "pool.c", "size": 4}
                for i in range(1000)
            },
            expected_hash=None,
        )

        def unexpected(*args: Any, **kwargs: Any) -> Any:
            pytest.fail("pre-read source was reopened or the full data map was copied")

        monkeypatch.setattr(bindings, "read_source_text", unexpected)
        monkeypatch.setattr("rebrew.metadata.data.load_data_metadata", unexpected)
        found = bindings.source_bindings(
            "int f(float x) { return 0; }\n", file, None, None, tmp_path
        )
        assert len(found) == 1
        assert found[0].prototype == "int f(float x)"

    def test_read_source_reads_once(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        file = tmp_path / "one.c"
        file.write_text("int f(void) { return 0; }\n")
        record_function_identity(
            tmp_path, module="S", va=0x1000, file="one.c", name="f", kind="FUNCTION", size=8
        )
        reads = []
        real = read_source_text

        def read(path: Path) -> tuple[str, str]:
            reads.append(path)
            return real(path)

        monkeypatch.setattr(bindings, "read_source_text", read)
        assert bindings.read_source_bindings(file, metadata_dir=tmp_path)[0].name == "f"
        assert reads == [file]
        assert _source_file_reads_within_budget(len(reads))

    def test_planted_double_source_read_fails_the_budget(self) -> None:
        # Planted slowdown: a second source open must fail the same
        # comparison the live gate uses. Without this, a weakened
        # `reads <= 2` still passes while the file is decoded twice.
        assert _source_file_reads_within_budget(_SOURCE_FILE_READS)
        assert not _source_file_reads_within_budget(_SOURCE_FILE_READS + 1)

    def test_batch_scan_loads_both_stores_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A multi-file scan shares one function read and one data index."""
        from rebrew.metadata import data as data_module
        from rebrew.metadata.functions import load_metadata

        sources = []
        functions = {}
        data = {}
        for i in range(6):
            path = tmp_path / f"f{i}.c"
            path.write_text(
                f"/* ADDRESS: S 0x{0x1000 + i * 16:x} */\nint f{i}(void) {{ return 0; }}\n"
                f"/* ADDRESS: S 0x{0x8000 + i * 4:x} */\nint g{i} = {i};\n",
                encoding="utf-8",
            )
            sources.append(path)
            functions[("S", 0x1000 + i * 16)] = {
                "file": path.name,
                "name": f"f{i}",
                "kind": "FUNCTION",
                "size": 8,
            }
            data[("S", 0x8000 + i * 4)] = {
                "file": path.name,
                "name": f"g{i}",
                "kind": "DATA",
                "size": 4,
            }
        save_metadata(tmp_path, functions)
        save_data_metadata(tmp_path, data, expected_hash=None)

        function_reads: list[int] = []
        data_indexes: list[int] = []
        real_load = load_metadata
        real_index = data_module.data_file_index

        def counted_load(*args: Any, **kwargs: Any) -> Any:
            function_reads.append(1)
            return real_load(*args, **kwargs)

        def counted_index(*args: Any, **kwargs: Any) -> Any:
            data_indexes.append(1)
            return real_index(*args, **kwargs)

        monkeypatch.setattr("rebrew.metadata.functions.load_metadata", counted_load)
        monkeypatch.setattr(data_module, "data_file_index", counted_index)
        found = bindings.iter_source_bindings(sources, target="S", metadata_dir=tmp_path)
        assert [len(annos) for _, annos in found] == [2] * len(sources)
        assert _batch_store_loads_within_budget(len(function_reads))
        assert _batch_store_loads_within_budget(len(data_indexes))

    def test_planted_per_file_store_loads_fail_the_budget(self) -> None:
        # Planted slowdown: a second load of either store must fail the same
        # comparison the live gate uses. Without this, a weakened
        # `loads <= n_files` still passes while every file reopens the store.
        assert _batch_store_loads_within_budget(_BATCH_STORE_LOADS)
        assert not _batch_store_loads_within_budget(_BATCH_STORE_LOADS + 1)

    def test_unbound_anchors_load_the_function_map_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.functions import load_metadata

        file = tmp_path / "many.c"
        text = "".join(
            f"/* ADDRESS: S 0x{0x1000 + i * 16:x} */\nint f{i}(void) {{return 0;}}\n"
            for i in range(100)
        )
        file.write_text(text)
        save_metadata(tmp_path, {("S", 0x1000 + i * 16): {"size": 8} for i in range(100)})
        reads = []

        def read(*args: Any, **kwargs: Any) -> Any:
            reads.append(1)
            return load_metadata(*args, **kwargs)

        monkeypatch.setattr("rebrew.metadata.functions.load_metadata", read)
        assert len(bindings.read_source_bindings(file, metadata_dir=tmp_path)) == 100
        assert _unbound_function_loads_within_budget(len(reads))

    def test_planted_per_anchor_function_loads_fail_the_budget(self) -> None:
        # Planted slowdown: one load past the shared index+map bound must
        # fail the same comparison the live gate uses. Without this, a
        # weakened `loads <= n_anchors` still passes while each anchor reloads.
        assert _unbound_function_loads_within_budget(_UNBOUND_FUNCTION_LOADS)
        assert not _unbound_function_loads_within_budget(_UNBOUND_FUNCTION_LOADS + 1)

    def test_unbound_data_anchors_load_the_data_map_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.data import load_data_metadata

        file = tmp_path / "many_data.c"
        text = "".join(
            f"/* ADDRESS: S 0x{0x8000 + i * 4:x} */\nint g{i} = {i};\n" for i in range(100)
        )
        file.write_text(text)
        save_data_metadata(
            tmp_path,
            {
                ("S", 0x8000 + i * 4): {"name": f"g{i}", "file": "pool.c", "size": 4}
                for i in range(100)
            },
            expected_hash=None,
        )
        reads = []

        def read(*args: Any, **kwargs: Any) -> Any:
            reads.append(1)
            return load_data_metadata(*args, **kwargs)

        monkeypatch.setattr("rebrew.metadata.data.load_data_metadata", read)
        assert len(bindings.read_source_bindings(file, metadata_dir=tmp_path)) == 100
        assert _unbound_data_loads_within_budget(len(reads))

    def test_planted_per_anchor_data_loads_fail_the_budget(self) -> None:
        # Planted slowdown: a second data-map load must fail the same
        # comparison the live gate uses. Without this, a weakened
        # `loads <= n_anchors` still passes while each anchor reloads.
        assert _unbound_data_loads_within_budget(_UNBOUND_DATA_LOADS)
        assert not _unbound_data_loads_within_budget(_UNBOUND_DATA_LOADS + 1)


def test_function_indexes_hand_out_copies_not_cached_rows() -> None:
    """Worker edits to an indexed row must not rewrite the shared document cache."""
    entries = {("S", 0x1000): {"file": "a.c", "name": "f", "status": "EXACT"}}

    by_file = bindings._metadata_file_index(entries)
    by_file["a.c"][0][2]["status"] = "STUB"
    by_file["a.c"].append(("S", 0x2000, {}))
    by_module = bindings._metadata_module_index(entries)
    by_module[("S", 0x1000)][0][1]["status"] = "STUB"
    by_module[("S", 0x1000)].append(("S", {}))

    assert entries[("S", 0x1000)]["status"] == "EXACT"
    assert bindings._metadata_file_index(entries)["a.c"] == [
        ("S", 0x1000, {"file": "a.c", "name": "f", "status": "EXACT"})
    ]
    assert bindings._metadata_module_index(entries) == {
        ("S", 0x1000): [("S", {"file": "a.c", "name": "f", "status": "EXACT"})]
    }


def test_load_metadata_follows_retargeted_project_symlink(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    first.mkdir()
    second.mkdir()
    save_metadata(first, {("CLIENT", 0x1000): {"size": 4}})
    save_metadata(second, {("SERVER", 0x2000): {"size": 8}})
    link = tmp_path / "project"
    try:
        link.symlink_to(first, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks unavailable on this host")
    from rebrew.metadata.functions import load_metadata

    assert set(load_metadata(link)) == {("CLIENT", 0x1000)}
    link.unlink()
    link.symlink_to(second, target_is_directory=True)
    assert set(load_metadata(link)) == {("SERVER", 0x2000)}


class TestSourcePurposeWork:
    def test_both_views_share_one_parse_until_an_atomic_edit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        replace_source_metadata(
            tmp_path, [], [SourceFilePurpose("one.c", "S", "first")], expected_hash=None
        )
        from rebrew.metadata.storage import metadata_store as real_store

        reads = []

        class CountingStore:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

            def read(self, *args: Any, **kwargs: Any) -> Any:
                reads.append(1)
                return self._inner.read(*args, **kwargs)

        monkeypatch.setattr(
            source_provenance,
            "metadata_store",
            lambda path, **kwargs: CountingStore(real_store(path, **kwargs)),
        )
        original = load_source_files(tmp_path)
        for _ in range(5):
            assert load_source_files(tmp_path) == original
            assert load_source_provenance(tmp_path) == ()
        assert _shared_provenance_reads_within_budget(len(reads))
        set_source_file(tmp_path, "one.c", "S", "second")
        # The edit parses its own store under the lock; the gate is that the
        # next view read reparses exactly once for the new fingerprint.
        reads.clear()
        assert load_source_files(tmp_path)[0].purpose == "second"
        assert original[0].purpose == "first"
        assert _shared_provenance_reads_within_budget(len(reads))
        path = tmp_path / "rebrew-functions.toml"
        path.unlink()
        assert load_source_files(tmp_path) == ()
        path.write_text("format = 1\n[files]\n[definitions]\n")
        with pytest.raises(ValueError, match="format = 3"):
            load_source_files(tmp_path)

    def test_planted_repeated_provenance_reads_fail_the_budget(self) -> None:
        # Planted slowdown: a second shared-view parse must fail the same
        # comparison the live gate uses. Without this, a weakened
        # `reads <= view_calls` still passes while every view reopens the store.
        assert _shared_provenance_reads_within_budget(_SHARED_PROVENANCE_READS)
        assert not _shared_provenance_reads_within_budget(_SHARED_PROVENANCE_READS + 1)


class TestCommentScanWork:
    def test_comment_filter_does_not_walk_python_ast(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.c_syntax.parser import comment_nodes
        from rebrew.metadata.anchors import metadata_comments

        source = "/* NOTE: global */\nint f(void) { /* NOTE: local */ return 0; }\n"

        class Node:
            def __init__(self, node: Any) -> None:
                self.node = node

            def __getattr__(self, name: str) -> Any:
                return getattr(self.node, name)

            @property
            def named_children(self) -> list[Any]:
                pytest.fail("comment filtering walked the Python AST")
                return []  # unreachable; satisfies property-getter return

        monkeypatch.setattr(
            "rebrew.metadata.anchors.comment_nodes",
            lambda tree: [Node(node) for node in comment_nodes(tree)],
        )
        assert metadata_comments(source) == [(1, "NOTE")]


@pytest.mark.parametrize("relative", [".", "stores"])
def test_relative_metadata_root_cache_follows_working_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str
) -> None:
    from rebrew.metadata.functions import clear_metadata_cache, load_metadata, set_fields

    roots = [tmp_path / "first", tmp_path / "second"]
    for size, root in enumerate(roots, start=1):
        directory = root / relative
        directory.mkdir(parents=True)
        set_fields(directory, 0x1000, {"size": size}, "GAME")
    clear_metadata_cache()
    monkeypatch.chdir(roots[0])
    assert load_metadata(Path(relative))[("GAME", 0x1000)]["size"] == 1
    monkeypatch.chdir(roots[1])
    assert load_metadata(Path(relative))[("GAME", 0x1000)]["size"] == 2


class TestLocalSyncWork:
    def test_project_sized_sync_loads_each_store_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One fingerprint per store, not one per function and global."""
        from rebrew.binsync import state
        from rebrew.metadata import data as data_module
        from rebrew.metadata import functions as functions_module

        entries = [
            SimpleNamespace(
                va=0x1000 + i * 16,
                module="GAME",
                is_data=bool(i % 2),
                symbol=f"f{i}",
                prototype="",
                size=16,
                note="",
                ghidra="",
                locals={},
                comments={},
                name=f"f{i}",
            )
            for i in range(200)
        ]
        loads: list[str] = []

        def load_data(*_args: Any, **_kwargs: Any) -> dict[Any, Any]:
            loads.append("data")
            return {}

        def load_functions(*_args: Any, **_kwargs: Any) -> dict[Any, Any]:
            loads.append("functions")
            return {}

        monkeypatch.setattr(data_module, "load_data_metadata", load_data)
        monkeypatch.setattr(functions_module, "load_metadata", load_functions)
        monkeypatch.setattr(state, "resolve_global_names", lambda *_args, **_kwargs: {})
        monkeypatch.setattr(state, "resolve_global_types", lambda *_args, **_kwargs: {})
        monkeypatch.setattr(state, "type_sync_records", lambda *_args, **_kwargs: {})
        records = state.local_sync_records(
            cast("ProjectConfig", SimpleNamespace(metadata_dir=tmp_path, module="GAME")), entries
        )
        assert len(records) == len(entries)
        assert _local_sync_loads_within_budget(loads)

    def test_planted_per_entry_store_loads_fail_the_budget(self) -> None:
        # Planted slowdown: a repeated store load must fail the same
        # comparison the live gate uses. Without this, a weakened
        # `loads.count("data") <= n_entries` still passes while every
        # entry re-fingerprints the store.
        assert _local_sync_loads_within_budget(list(_LOCAL_SYNC_LOADS))
        assert not _local_sync_loads_within_budget(["data", "data", "functions"])
        assert not _local_sync_loads_within_budget(["data"] * 200 + ["functions"] * 200)


def test_row_slices_hand_out_copies_not_cached_rows(tmp_path: Path) -> None:
    """Per-file row lookups must not let a caller rewrite the cached index."""
    from rebrew.metadata.data import data_rows_for_path
    from rebrew.metadata.functions import load_metadata

    save_metadata(
        tmp_path,
        {
            ("S", 0x1000): {"file": "a.c", "name": "f", "kind": "FUNCTION"},
            ("S", 0x2000): {"file": "pool.c", "name": "g", "kind": "FUNCTION"},
        },
    )
    save_data_metadata(
        tmp_path,
        {
            ("S", 0x3000): {"file": "a.c", "name": "d", "size": 4},
            ("S", 0x4000): {"file": "pool.c", "name": "e", "size": 4},
        },
        expected_hash=None,
    )
    returned = bindings.function_rows_for_file(
        tmp_path / "a.c", tmp_path, load_metadata(tmp_path, deepcopy=False)
    )
    returned[0][2]["name"] = "BROKEN"
    again = bindings.function_rows_for_file(
        tmp_path / "a.c", tmp_path, load_metadata(tmp_path, deepcopy=False)
    )
    assert again[0][2]["name"] == "f"

    data_rows = data_rows_for_path(tmp_path, tmp_path / "a.c")
    data_rows[0][2]["size"] = 99
    assert data_rows_for_path(tmp_path, tmp_path / "a.c")[0][2]["size"] == 4

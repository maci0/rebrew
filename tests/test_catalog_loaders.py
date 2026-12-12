"""Tests for catalog/loaders.py — Ghidra JSON, function lists, data labels, bytes."""

import itertools
import json
import warnings
from pathlib import Path
from typing import Any

import pytest
from source_util import write_source

from rebrew.catalog.loaders import (
    _classify_ghidra_label,
    load_function_structure,
    load_ghidra_data_labels,
)


class TestInventoryRowListType:
    def test_concurrent_first_use_publishes_one_type(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import threading

        from rebrew.catalog import loaders

        published: list[Any] = []
        errors: list[str] = []

        def run() -> None:
            try:
                published.append(loaders._inventory_row_list_type())
            except Exception as exc:
                errors.append(f"{type(exc).__name__}: {exc}")

        # Reset the memo so every thread races the cold publish; restore after.
        with loaders._structure_json_cache_lock:
            saved = loaders._INVENTORY_ROW_LIST_TYPE
            loaders._INVENTORY_ROW_LIST_TYPE = None
        try:
            threads = [threading.Thread(target=run) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        finally:
            with loaders._structure_json_cache_lock:
                loaders._INVENTORY_ROW_LIST_TYPE = saved
        assert errors == []
        assert published
        assert all(item is published[0] for item in published)


class TestLoadFunctionStructure:
    def test_missing_returns_empty(self, tmp_path: Path) -> None:
        assert load_function_structure(tmp_path / "nope.json") == []

    def test_valid(self, tmp_path: Path) -> None:
        p = tmp_path / "function_structure.json"
        p.write_text(json.dumps([{"va": "0x10001000", "size": 64, "name": "a"}]), encoding="utf-8")
        entries = load_function_structure(p)
        assert len(entries) == 1
        assert entries[0].va == 0x10001000
        assert entries[0].size == 64

    def test_utf8_bom_is_stripped(self, tmp_path: Path) -> None:
        """A BOM-prefixed export parses: json.loads rejects a leading U+FEFF."""
        p = tmp_path / "function_structure.json"
        p.write_text(
            json.dumps([{"va": "0x10001000", "size": 64, "name": "a"}]), encoding="utf-8-sig"
        )
        entries = load_function_structure(p)
        assert len(entries) == 1
        assert entries[0].va == 0x10001000

    def test_non_list_raises(self, tmp_path: Path) -> None:
        p = tmp_path / "function_structure.json"
        p.write_text(json.dumps({"va": 1}), encoding="utf-8")
        with pytest.raises(ValueError, match="Expected a JSON array") as info:
            load_function_structure(p)
        assert str(p) in str(info.value)

    def test_corrupt_json_raises(self, tmp_path: Path) -> None:
        p = tmp_path / "function_structure.json"
        p.write_text("{not json", encoding="utf-8")
        with pytest.raises(ValueError, match="Corrupt structure JSON") as info:
            load_function_structure(p)
        # The file name is fixed per target: only the full path says which
        # target's copy is corrupt.
        assert str(p) in str(info.value)

    def test_repeat_load_does_not_reread(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The decoded payload is memoized: a second load reads the file once total."""
        p = tmp_path / "function_structure.json"
        p.write_text(json.dumps([{"va": "0x10001000", "size": 64, "name": "a"}]), encoding="utf-8")
        real_read = Path.read_bytes
        reads: list[Path] = []

        def counting_read(self: Path, *a: Any, **kw: Any) -> bytes:
            reads.append(self)
            return real_read(self, *a, **kw)

        monkeypatch.setattr(Path, "read_bytes", counting_read)
        assert len(load_function_structure(p)) == 1
        assert len(load_function_structure(p)) == 1
        assert reads == [p]

    def test_rewrite_invalidates(self, tmp_path: Path) -> None:
        """A rewritten file is re-read, never served from the stale memo."""
        p = tmp_path / "function_structure.json"
        p.write_text(json.dumps([{"va": "0x10001000", "size": 64, "name": "a"}]), encoding="utf-8")
        assert len(load_function_structure(p)) == 1
        p.write_text(
            json.dumps(
                [
                    {"va": "0x10001000", "size": 64, "name": "a"},
                    {"va": "0x10001100", "size": 32, "name": "b"},
                ]
            ),
            encoding="utf-8",
        )
        entries = load_function_structure(p)
        assert [e.name for e in entries] == ["a", "b"]

    def test_entries_are_not_shared_between_calls(self, tmp_path: Path) -> None:
        """Callers get fresh FunctionEntry objects, not the memoized ones."""
        p = tmp_path / "function_structure.json"
        p.write_text(json.dumps([{"va": "0x10001000", "size": 64, "name": "a"}]), encoding="utf-8")
        first = load_function_structure(p)[0]
        first.name = "mutated"
        assert load_function_structure(p)[0].name == "a"


class TestClassifyGhidraLabel:
    def test_thunk(self) -> None:
        assert _classify_ghidra_label("thunk_FUN_1000") == "thunk"

    def test_data(self) -> None:
        assert _classify_ghidra_label("switchdataD_1000") == "data"
        assert _classify_ghidra_label("") == "data"


class TestLoadGhidraDataLabels:
    def test_missing_returns_empty(self, tmp_path: Path) -> None:
        assert load_ghidra_data_labels(tmp_path) == {}

    def test_none_src_dir(self) -> None:
        assert load_ghidra_data_labels(None) == {}

    def test_new_format_with_thunk_classification(self, tmp_path: Path) -> None:
        (tmp_path / "ghidra_data_labels.json").write_text(
            json.dumps(
                [
                    {"va": 0x10002000, "size": 4, "label": "g_thing"},
                    {"va": 0x10003000, "size": 6, "label": "thunk_FUN_3000"},
                ]
            ),
            encoding="utf-8",
        )
        labels = load_ghidra_data_labels(tmp_path)
        assert labels[0x10002000].state == "data"
        assert labels[0x10003000].state == "thunk"

    def test_utf8_bom_is_stripped(self, tmp_path: Path) -> None:
        """A BOM-prefixed export yields labels instead of a "corrupt" warning."""
        (tmp_path / "ghidra_data_labels.json").write_text(
            json.dumps([{"va": 0x10002000, "size": 4, "label": "g_thing"}]),
            encoding="utf-8-sig",
        )
        assert load_ghidra_data_labels(tmp_path)[0x10002000].label == "g_thing"

    def test_legacy_fallback(self, tmp_path: Path) -> None:
        (tmp_path / "ghidra_switchdata.json").write_text(
            json.dumps([{"va": 0x10001000, "size": 8}]),
            encoding="utf-8",
        )
        labels = load_ghidra_data_labels(tmp_path)
        assert 0x10001000 in labels
        assert labels[0x10001000].size == 8

    def test_corrupt_warns_and_empty(self, tmp_path: Path) -> None:
        # Only the legacy file exists and it is corrupt → warn + empty.
        (tmp_path / "ghidra_switchdata.json").write_text("{oops", encoding="utf-8")
        with warnings.catch_warnings(record=True) as w:
            warnings.simplefilter("always")
            out = load_ghidra_data_labels(tmp_path)
        assert out == {}
        assert any("corrupt" in str(x.message).lower() for x in w)

    def test_non_dict_entries_skipped(self, tmp_path: Path) -> None:
        (tmp_path / "ghidra_data_labels.json").write_text(
            json.dumps([42, {"va": 0x10001000, "size": 4, "label": "x"}]),
            encoding="utf-8",
        )
        labels = load_ghidra_data_labels(tmp_path)
        assert list(labels) == [0x10001000]

    def test_non_string_label_does_not_crash(self, tmp_path: Path) -> None:
        (tmp_path / "ghidra_data_labels.json").write_text(
            json.dumps([{"va": 0x10001000, "size": 4, "label": {"name": "x"}}]),
            encoding="utf-8",
        )
        labels = load_ghidra_data_labels(tmp_path)
        assert labels[0x10001000].label == ""

    def test_non_positive_size_or_va_dropped(self, tmp_path: Path) -> None:
        # grid.py ends a gap at label_va + size, so a negative size would
        # shrink the gap backwards.
        (tmp_path / "ghidra_data_labels.json").write_text(
            json.dumps(
                [
                    {"va": 0x10001000, "size": -1, "label": "a"},
                    {"va": -4, "size": 4, "label": "b"},
                    {"va": 0x10002000, "size": 0, "label": "c"},
                ]
            ),
            encoding="utf-8",
        )
        assert load_ghidra_data_labels(tmp_path) == {}


class TestLoadGhidraDataLabelsMore:
    def test_non_list_entries_warns(self, tmp_path: Path) -> None:
        import json

        from rebrew.catalog.loaders import load_ghidra_data_labels

        (tmp_path / "ghidra_data_labels.json").write_text(json.dumps({"va": 1}), encoding="utf-8")
        with pytest.warns(UserWarning, match="expected JSON array"):
            assert load_ghidra_data_labels(tmp_path) == {}

    def test_legacy_format_fallback(self, tmp_path: Path) -> None:
        import json

        from rebrew.catalog.loaders import load_ghidra_data_labels

        (tmp_path / "ghidra_switchdata.json").write_text(
            json.dumps([{"va": 0x1000, "size": 8}]), encoding="utf-8"
        )
        labels = load_ghidra_data_labels(tmp_path)
        assert 0x1000 in labels

    def test_corrupt_json_warns(self, tmp_path: Path) -> None:
        from rebrew.catalog.loaders import load_ghidra_data_labels

        (tmp_path / "ghidra_data_labels.json").write_text("{broken", encoding="utf-8")
        with pytest.warns(UserWarning, match="corrupt"):
            assert load_ghidra_data_labels(tmp_path) == {}


class TestScanReversedDirLibraryHeaders:
    def test_library_header_markers_included(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from rebrew.catalog.loaders import scan_reversed_dir

        src = tmp_path / "src"
        src.mkdir()
        write_source(
            src / "library_msvc.h",
            "\n// _fflush\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x1000": {"kind": "LIBRARY", "name": "fflush", "symbol": "_fflush"}
            },
            metadata_dir=tmp_path,
        )
        cfg = SimpleNamespace(
            metadata_dir=tmp_path, module="SERVER", source_ext=".c", reversed_dir=src
        )
        entries = scan_reversed_dir(src, cfg=cfg)
        got = [e for e in entries if e.va == 0x1000]
        # Exactly one LIBRARY row with the store's identity; `any(...)` would
        # also pass a duplicate or a FUNCTION-kind row at this VA.
        assert len(got) == 1
        assert got[0].kind == "LIBRARY"
        assert got[0].symbol == "_fflush"

    def test_library_rows_load_without_header(self, tmp_path: Path) -> None:
        """A migrated library row names a header that no longer exists."""
        from types import SimpleNamespace

        from rebrew.catalog.loaders import scan_reversed_dir
        from rebrew.metadata.functions import save_metadata

        src = tmp_path / "src"
        src.mkdir()
        save_metadata(
            tmp_path,
            {
                ("SERVER", 0x1000): {
                    "file": "library_msvc.h",
                    "symbol": "_fflush",
                    "kind": "LIBRARY",
                    "name": "fflush",
                }
            },
        )
        cfg = SimpleNamespace(
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            root=tmp_path,
            reversed_dir=src,
        )
        entries = scan_reversed_dir(src, cfg=cfg)
        got = [e for e in entries if e.va == 0x1000]
        assert len(got) == 1
        assert got[0].kind == "LIBRARY"
        assert got[0].symbol == "_fflush"

    def test_library_header_merges_metadata_status(self, tmp_path: Path) -> None:
        """verify/test STATUS in TOML must win over the EXACT library default."""
        from types import SimpleNamespace

        from rebrew.catalog.loaders import scan_reversed_dir

        src = tmp_path / "src"
        src.mkdir()
        write_source(
            src / "library_msvc.h",
            "\n// _fflush\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x1000": {"kind": "LIBRARY", "name": "fflush", "symbol": "_fflush"}
            },
            metadata_dir=tmp_path,
        )
        from rebrew.metadata.functions import set_fields, update_source_status

        update_source_status(tmp_path, "NEAR_MATCHING", "SERVER", 0x1000, force=True)
        set_fields(tmp_path, 0x1000, {"blocker": "1B diff"}, module="SERVER")
        cfg = SimpleNamespace(
            metadata_dir=tmp_path, module="SERVER", source_ext=".c", reversed_dir=src
        )
        entries = scan_reversed_dir(src, cfg=cfg)
        lib = next(e for e in entries if e.va == 0x1000)
        assert lib.status == "NEAR_MATCHING"
        assert lib.blocker == "1B diff"


class TestScanReversedDirStoreReads:
    def test_store_is_loaded_once_for_the_whole_scan(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Every source used to re-read the store; the scan loads it as a batch."""
        from types import SimpleNamespace

        from rebrew.catalog.loaders import scan_reversed_dir
        from rebrew.metadata import functions

        src = tmp_path / "src"
        src.mkdir()
        for i in range(3):
            va = 0x10001000 + i * 0x100
            write_source(
                src / f"f{i}.c",
                f"/* ADDRESS: SERVER 0x{va:x} */\nvoid f{i}(void) {{}}\n",
                encoding="utf-8",
                metadata_fields={
                    f"SERVER.0x{va:x}": {"kind": "FUNCTION", "size": 16, "symbol": f"_f{i}"}
                },
                metadata_dir=tmp_path,
            )
        cfg = SimpleNamespace(
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            reversed_dir=src,
            root=tmp_path,
        )
        calls: list[Path] = []
        original = functions.load_metadata

        def counting(directory: Any, **kwargs: Any) -> dict[Any, Any]:
            calls.append(Path(str(directory)))
            return original(directory, **kwargs)

        monkeypatch.setattr(functions, "load_metadata", counting)
        entries = scan_reversed_dir(src, cfg=cfg)
        assert len(entries) == 3
        assert len(calls) == 1

    def test_data_store_reads_do_not_grow_with_the_sources(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Each source used to re-read the data store for its rows and its data anchors."""
        from types import SimpleNamespace

        from rebrew.catalog.loaders import scan_reversed_dir
        from rebrew.metadata import data

        reads: list[Path] = []
        original = data.load_metadata_doc

        def counting(path: Path, *args: Any, **kwargs: Any) -> dict[Any, Any]:
            reads.append(path)
            return original(path, *args, **kwargs)

        monkeypatch.setattr(data, "load_metadata_doc", counting)
        per_scan: list[int] = []
        for count in (1, 4):
            root = tmp_path / f"sources-{count}"
            src = root / "src"
            src.mkdir(parents=True)
            for i in range(count):
                function, table = 0x10001000 + i * 0x100, 0x10030000 + i * 0x10
                write_source(
                    src / f"f{i}.c",
                    f"int g_table_{i}[4];\n/* ADDRESS: SERVER 0x10040000 */\nextern int g_shared;\n"
                    f"/* ADDRESS: SERVER 0x{function:x} */\nvoid f{i}(void) {{}}\n",
                    metadata_fields={
                        f"SERVER.0x{function:x}": {"kind": "FUNCTION", "size": 16},
                        f"SERVER.0x{table:x}": {"kind": "DATA", "name": f"g_table_{i}", "size": 16},
                    },
                    metadata_dir=root,
                )
            write_source(
                src / "globals.h",
                "/* ADDRESS: SERVER 0x10040000 */\nextern int g_shared;\n",
                metadata_fields={"SERVER.0x10040000": {"kind": "GLOBAL", "size": 4}},
                metadata_dir=root,
            )
            cfg = SimpleNamespace(
                metadata_dir=root, module="SERVER", source_ext=".c", reversed_dir=src, root=root
            )
            reads.clear()
            entries = scan_reversed_dir(src, cfg=cfg)
            assert sorted((e.name, e.kind) for e in entries if e.name != "g_shared") == sorted(
                [(f"f{i}", "FUNCTION") for i in range(count)]
                + [(f"g_table_{i}", "DATA") for i in range(count)]
            )
            assert [e.kind for e in entries if e.name == "g_shared"] == ["GLOBAL"] * count
            per_scan.append(sum(path.name == data.DATA_METADATA_FILENAME for path in reads))
        assert per_scan[0] == per_scan[1]

    def test_a_scan_without_similarity_checks_no_score(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Checking a stored score hashes each function's compile inputs; callers can skip it."""
        from types import SimpleNamespace

        from rebrew.catalog.loaders import scan_reversed_dir
        from rebrew.verify import hash as verify_hash

        src = tmp_path / "src"
        src.mkdir()
        write_source(
            src / "f.c",
            "/* ADDRESS: SERVER 0x10001000 */\nvoid f(void) {}\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x10001000": {"kind": "FUNCTION", "size": 16}},
            metadata_dir=tmp_path,
        )
        cfg = SimpleNamespace(
            metadata_dir=tmp_path, module="SERVER", source_ext=".c", reversed_dir=src, root=tmp_path
        )
        checked: list[Any] = []

        def current_similarity(_cfg: Any, entry: dict[str, Any]) -> float:
            checked.append(entry)
            return 97.5

        def similarity_checker(_cfg: Any) -> Any:
            # Match _SimilarityChecker: scan_reversed_dir uses it as a context
            # manager (`with similarity_checker(cfg) as check`).
            class _StubChecker:
                def __enter__(self) -> Any:
                    return self

                def __exit__(self, *exc: object) -> None:
                    return None

                def __call__(self, entry: dict[str, Any]) -> float:
                    return current_similarity(_cfg, entry)

            return _StubChecker()

        monkeypatch.setattr(verify_hash, "similarity_checker", similarity_checker)
        assert [e.similarity for e in scan_reversed_dir(src, cfg=cfg)] == [97.5]
        checked.clear()
        assert [e.similarity for e in scan_reversed_dir(src, cfg=cfg, similarity=False)] == [None]
        assert checked == []


class TestParseRizinAfl:
    """Shared rizin ``afl`` parser (discover + intake used to hand-roll
    two subtly different copies of this)."""

    def test_three_column(self) -> None:
        from rebrew.catalog.loaders import parse_rizin_afl

        out = parse_rizin_afl("0x1000 16 func_a\n0x2000 32 func_b\n")
        assert out == [(0x1000, 16, "func_a"), (0x2000, 32, "func_b")]

    def test_four_column(self) -> None:
        from rebrew.catalog.loaders import parse_rizin_afl

        out = parse_rizin_afl("0x1000 0x1000 16 func_a\n")
        assert out == [(0x1000, 16, "func_a")]

    def test_non_decimal_digit_column_does_not_crash(self) -> None:
        from rebrew.catalog.loaders import parse_rizin_afl

        # "\u00b2".isdigit() is True but int() rejects it.
        out = parse_rizin_afl("0x1000 16 \u00b2 func_a\n")
        assert out == [(0x1000, 16, "\u00b2")]

    def test_hex_sizes_tolerated(self) -> None:
        from rebrew.catalog.loaders import parse_rizin_afl

        # Some rizin versions print sizes as 0x-prefixed hex (int(x, 0)).
        out = parse_rizin_afl("0x1000 0x10 func_a\n")
        assert out == [(0x1000, 16, "func_a")]

    def test_name_normalization(self) -> None:
        from rebrew.catalog.loaders import parse_rizin_afl

        out = parse_rizin_afl("0x1000 16 ->\n0x2000 16 loc\n0x3000 16 sub.foo\n")
        assert out == [
            (0x1000, 16, "fcn.00001000"),
            (0x2000, 16, "fcn.00002000"),
            (0x3000, 16, "fcn.00003000"),
        ]

    def test_negative_sizes_are_skipped(self) -> None:
        from rebrew.catalog.loaders import parse_rizin_afl

        assert parse_rizin_afl("0x1000 -1 bad\n0x2000 0x2000 -4 bad\n0x3000 4 good\n") == [
            (0x3000, 4, "good")
        ]

    def test_garbage_lines_skipped(self) -> None:
        from rebrew.catalog.loaders import parse_rizin_afl

        out = parse_rizin_afl("nope 1 2\n0x1000 16 func_a\n\n")
        assert out == [(0x1000, 16, "func_a")]


class TestCachedFunctionList:
    """Path-keyed inventory cache: mtime in the value, bounded growth."""

    def test_rewrite_replaces_slot_not_orphan_keys(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import os
        from types import SimpleNamespace

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        inv = tmp_path / FUNCTION_STRUCTURE_JSON
        inv.write_text(
            json.dumps([{"va": "0x1000", "size": 8, "name": "a"}]),
            encoding="utf-8",
        )
        cfg = SimpleNamespace(reversed_dir=str(tmp_path))
        first = loaders_mod.cached_function_list(cfg)
        assert first == ({"va": 0x1000, "size": 8, "name": "a"},)
        assert len(loaders_mod._function_list_cache) == 1

        previous_stat = inv.stat()
        inv.write_text(
            json.dumps([{"va": "0x2000", "size": 16, "name": "b"}]),
            encoding="utf-8",
        )
        os.utime(inv, ns=(previous_stat.st_atime_ns, previous_stat.st_mtime_ns + 2_000_000_000))
        second = loaders_mod.cached_function_list(cfg)
        assert second == ({"va": 0x2000, "size": 16, "name": "b"},)
        # Same path key: no orphaned path:mtime entries.
        assert len(loaders_mod._function_list_cache) == 1

    def test_repeat_call_returns_the_cached_tuple(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A hit is the stored tuple, so a second lookup does not copy it.

        The entries are the cache's own rows, frozen read-only. An in-place
        write on a returned row raises rather than poisoning the shared slot
        for every later caller; a caller that needs to write copies one
        entry (``dict(entry)``) instead of the whole inventory.
        """
        import json
        from types import SimpleNamespace

        import pytest

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        inv = tmp_path / FUNCTION_STRUCTURE_JSON
        inv.write_text(
            json.dumps([{"va": "0x1000", "size": 8, "name": "orig"}]),
            encoding="utf-8",
        )
        cfg = SimpleNamespace(reversed_dir=str(tmp_path))
        first = loaders_mod.cached_function_list(cfg)
        second = loaders_mod.cached_function_list(cfg)
        assert first is second
        assert second[0]["name"] == "orig"
        with pytest.raises(TypeError):
            second[0]["name"] = "poisoned"  # ty: ignore[invalid-assignment] -- MappingProxyType/mapping item write is the TypeError under test
        assert loaders_mod.cached_function_list(cfg)[0]["name"] == "orig"
        own = dict(second[0])
        own["name"] = "local"
        assert loaders_mod.cached_function_list(cfg)[0]["name"] == "orig"

    def test_by_va_caller_mutation_does_not_poison_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The VA map is handed out read-only: one caller adding or dropping a
        VA must not corrupt the shared cache other threads read."""
        from types import SimpleNamespace

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        monkeypatch.setattr(loaders_mod, "_function_by_va_cache", {})
        inv = tmp_path / FUNCTION_STRUCTURE_JSON
        inv.write_text(
            json.dumps([{"va": "0x1000", "size": 8, "name": "a"}]),
            encoding="utf-8",
        )
        cfg = SimpleNamespace(reversed_dir=str(tmp_path))
        first = loaders_mod.cached_function_by_va(cfg)
        with pytest.raises(TypeError):
            first[0xDEAD] = {"va": 0xDEAD}  # ty: ignore[invalid-assignment] -- MappingProxyType/mapping item write is the TypeError under test
        with pytest.raises(AttributeError):
            first.pop(0x1000)  # type: ignore[attr-defined]
        second = loaders_mod.cached_function_by_va(cfg)
        assert 0x1000 in second
        assert 0xDEAD not in second
        # The rows inside the copy are frozen too: writing one in place
        # must not reach the shared list cache either.
        with pytest.raises(TypeError):
            second[0x1000]["name"] = "poisoned"  # ty: ignore[invalid-assignment] -- MappingProxyType/mapping item write is the TypeError under test
        assert loaders_mod.cached_function_list(cfg)[0]["name"] == "a"

    def test_same_mtime_size_change_invalidates(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rewrite that preserves mtime but changes size must not hit stale data."""
        import os
        from types import SimpleNamespace

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        inv = tmp_path / FUNCTION_STRUCTURE_JSON
        inv.write_text(
            json.dumps([{"va": "0x1000", "size": 8, "name": "a"}]),
            encoding="utf-8",
        )
        cfg = SimpleNamespace(reversed_dir=str(tmp_path))
        assert loaders_mod.cached_function_list(cfg) == ({"va": 0x1000, "size": 8, "name": "a"},)
        previous_stat = inv.stat()
        inv.write_text(
            json.dumps([{"va": "0x2000", "size": 16, "name": "b"}, {"va": "0x3000", "size": 4}]),
            encoding="utf-8",
        )
        # Preserve mtime (cp -p / coarse FS same-ns rewrite); size still changes.
        os.utime(inv, ns=(previous_stat.st_atime_ns, previous_stat.st_mtime_ns))
        assert inv.stat().st_mtime_ns == previous_stat.st_mtime_ns
        assert inv.stat().st_size != previous_stat.st_size
        assert loaders_mod.cached_function_list(cfg) == (
            {"va": 0x2000, "size": 16, "name": "b"},
            {"va": 0x3000, "size": 4, "name": ""},
        )

    def test_failed_load_is_not_memoized(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A transient read error must not pin [] under an unchanged mtime/size."""
        from types import SimpleNamespace

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        (tmp_path / FUNCTION_STRUCTURE_JSON).write_text(
            json.dumps([{"va": "0x1000", "size": 8, "name": "a"}]),
            encoding="utf-8",
        )
        cfg = SimpleNamespace(reversed_dir=str(tmp_path))
        real_parse = loaders_mod._parse_structure_rows

        def _failing_parse(_path: Path) -> Any:
            raise OSError("transient")

        monkeypatch.setattr(loaders_mod, "_parse_structure_rows", _failing_parse)
        assert loaders_mod.cached_function_list(cfg) == ()
        assert loaders_mod._function_list_cache == {}
        monkeypatch.setattr(loaders_mod, "_parse_structure_rows", real_parse)
        assert loaders_mod.cached_function_list(cfg) == ({"va": 0x1000, "size": 8, "name": "a"},)

    def test_reads_through_the_row_parser_whatever_load_function_structure_is(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """One read path: a patched ``load_function_structure`` selects no other loader."""
        from types import SimpleNamespace

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        (tmp_path / FUNCTION_STRUCTURE_JSON).write_text(
            json.dumps([{"va": "0x1000", "size": 8, "name": "a"}]),
            encoding="utf-8",
        )

        def _unused_load(_path: Path) -> list[Any]:
            raise AssertionError("cached_function_list read through load_function_structure")

        monkeypatch.setattr(loaders_mod, "load_function_structure", _unused_load)
        cfg = SimpleNamespace(reversed_dir=str(tmp_path))
        assert loaders_mod.cached_function_list(cfg) == ({"va": 0x1000, "size": 8, "name": "a"},)

    def test_unhashable_fresh_inventory_gets_unreadable_marker(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A failed racy-window hash must not collapse to the aged form.

        The bare stat identity is exactly what an aged fingerprint looks
        like, so swallowing the hash error would serve a same-tick rewrite
        the inventory cached for other bytes.
        """
        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        inv = tmp_path / FUNCTION_STRUCTURE_JSON
        inv.write_text(json.dumps([{"va": "0x1000", "size": 8, "name": "a"}]), encoding="utf-8")
        # Fresh mtime: racy window, so the content hash joins the key.
        assert loaders_mod._inventory_fingerprint(str(inv)).count(":") == 4

        def _unreadable(_path: Path) -> str:
            raise OSError("permission denied")

        monkeypatch.setattr(loaders_mod, "sha256_file", _unreadable)
        fp = loaders_mod._inventory_fingerprint(str(inv))
        assert fp.endswith(":unreadable")
        assert fp.count(":") == 4

    def test_evicts_when_full(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from types import SimpleNamespace

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_FUNCTION_LIST_CACHE_MAX", 2)
        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        for i in range(3):
            d = tmp_path / f"p{i}"
            d.mkdir()
            (d / FUNCTION_STRUCTURE_JSON).write_text(
                json.dumps([{"va": hex(0x1000 + i), "size": 4, "name": f"f{i}"}]),
                encoding="utf-8",
            )
            assert loaders_mod.cached_function_list(SimpleNamespace(reversed_dir=str(d))) == (
                {"va": 0x1000 + i, "size": 4, "name": f"f{i}"},
            )
            assert len(loaders_mod._function_list_cache) == min(i + 1, 2)
        assert set(loaders_mod._function_list_cache) == {
            str(tmp_path / "p1" / FUNCTION_STRUCTURE_JSON),
            str(tmp_path / "p2" / FUNCTION_STRUCTURE_JSON),
        }

    def test_derived_caches_stay_bounded_with_the_list_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Evicting a list slot drops its VA derivations instead of stranding them.

        The VA/by-VA/sorted memos publish for paths the list cache may not
        hold; once the list slot is evicted each derivation would retain
        a full inventory per distinct path forever in a long-lived worker.
        """
        from types import SimpleNamespace

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_FUNCTION_LIST_CACHE_MAX", 2)
        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        monkeypatch.setattr(loaders_mod, "_function_vas_cache", {})
        monkeypatch.setattr(loaders_mod, "_sorted_vas_cache", {})
        monkeypatch.setattr(loaders_mod, "_function_by_va_cache", {})
        for i in range(4):
            d = tmp_path / f"p{i}"
            d.mkdir()
            (d / FUNCTION_STRUCTURE_JSON).write_text(
                json.dumps([{"va": hex(0x1000 + i), "size": 4, "name": f"f{i}"}]),
                encoding="utf-8",
            )
            cfg = SimpleNamespace(reversed_dir=str(d))
            assert loaders_mod.cached_function_vas(cfg) == frozenset({0x1000 + i})
            assert loaders_mod.cached_sorted_function_vas(cfg) == (0x1000 + i,)
            assert loaders_mod.cached_function_by_va(cfg)[0x1000 + i]["name"] == f"f{i}"
            assert len(loaders_mod._function_list_cache) <= 2
            assert len(loaders_mod._function_vas_cache) <= 2
            assert len(loaders_mod._sorted_vas_cache) <= 2
            assert len(loaders_mod._function_by_va_cache) <= 2

    def test_structure_json_cache_evicts_by_retained_size(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The decoded-JSON cache is bounded by payload size, not entry count."""
        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        payload = json.dumps([{"va": "0x1000", "size": 4, "name": "f"}] * 40)
        monkeypatch.setattr(loaders_mod, "_structure_json_cache", {})
        monkeypatch.setattr(loaders_mod, "_structure_json_chars", 0)
        monkeypatch.setattr(loaders_mod, "_STRUCTURE_JSON_CACHE_MAX_CHARS", 2 * len(payload))
        paths = []
        for i in range(3):
            p = tmp_path / f"p{i}" / FUNCTION_STRUCTURE_JSON
            p.parent.mkdir()
            p.write_text(payload, encoding="utf-8")
            paths.append(p)
            assert loaders_mod.load_function_structure(p)
        # One budget's worth fits; the third store pushes the first out.
        assert list(loaders_mod._structure_json_cache) == [str(paths[1]), str(paths[2])]
        assert loaders_mod._structure_json_chars == 2 * len(payload)
        # The evicted path still reads correctly, just without a cached parse.
        assert loaders_mod.load_function_structure(paths[0])

    def test_vas_survive_rewrite_during_load(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rewrite between the VA lookup's stat and the reload must not yield an empty set."""
        from types import SimpleNamespace

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        monkeypatch.setattr(loaders_mod, "_function_vas_cache", {})
        (tmp_path / FUNCTION_STRUCTURE_JSON).write_text(
            json.dumps([{"va": "0x1000", "size": 8, "name": "a"}]),
            encoding="utf-8",
        )
        # Every stat sees a newer fingerprint, as if another process rewrote the
        # file. Counted, not a fixed pair: the structure-JSON memo stats too, so
        # fingerprints per call are an implementation detail.
        counter = itertools.count(1)
        monkeypatch.setattr(loaders_mod, "_inventory_fingerprint", lambda _p: f"{next(counter)}:1")
        cfg = SimpleNamespace(reversed_dir=str(tmp_path))
        assert loaders_mod.cached_function_vas(cfg) == frozenset({0x1000})

    def test_concurrent_inventory_readers_agree_and_stay_frozen(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Pool workers sharing one inventory cache each get the one-thread answer.

        ``cached_function_list`` and its VA derivations are read from
        worker threads (coverage/verify pools copy context into threads);
        every derivation must equal the sequential result, and no worker
        may poison the shared rows another worker reads. Dropping the
        read lock or handing out mutable rows breaks the compare.
        """
        import threading
        from types import SimpleNamespace

        from thread_util import join_all

        from rebrew.catalog import loaders as loaders_mod
        from rebrew.config import FUNCTION_STRUCTURE_JSON

        monkeypatch.setattr(loaders_mod, "_function_list_cache", {})
        monkeypatch.setattr(loaders_mod, "_function_vas_cache", {})
        monkeypatch.setattr(loaders_mod, "_sorted_vas_cache", {})
        monkeypatch.setattr(loaders_mod, "_function_by_va_cache", {})
        monkeypatch.setattr(loaders_mod, "_structure_json_cache", {})
        monkeypatch.setattr(loaders_mod, "_structure_json_chars", 0)
        rows = [{"va": 0x1000 + i, "size": 8, "name": f"f{i}"} for i in range(200)]
        (tmp_path / FUNCTION_STRUCTURE_JSON).write_text(json.dumps(rows), encoding="utf-8")
        cfg = SimpleNamespace(reversed_dir=str(tmp_path))
        want_list = tuple({"va": 0x1000 + i, "size": 8, "name": f"f{i}"} for i in range(200))
        want_vas = frozenset(range(0x1000, 0x1000 + 200))
        errors: list[BaseException] = []
        errors_lock = threading.Lock()

        def worker() -> None:
            try:
                for _ in range(25):
                    got = loaders_mod.cached_function_list(cfg)
                    assert tuple(dict(row) for row in got) == want_list
                    assert loaders_mod.cached_function_vas(cfg) == want_vas
                    assert loaders_mod.cached_sorted_function_vas(cfg) == tuple(
                        range(0x1000, 0x1000 + 200)
                    )
                    by_va = loaders_mod.cached_function_by_va(cfg)
                    assert len(by_va) == 200
                    assert by_va[0x1000]["name"] == "f0"
                    assert by_va[0x1000 + 199]["name"] == "f199"
            except BaseException as exc:  # surfaced via errors below
                with errors_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        join_all(threads)
        assert errors == []
        # One worker's write attempt must not poison the shared slot.
        with pytest.raises(TypeError):
            loaders_mod.cached_function_list(cfg)[0]["name"] = "poisoned"  # ty: ignore[invalid-assignment] -- MappingProxyType row write is the TypeError under test
        assert loaders_mod.cached_function_list(cfg)[0]["name"] == "f0"
        assert loaders_mod.cached_function_by_va(cfg)[0x1000]["name"] == "f0"


class TestGhidraLabelNumericLimits:
    @pytest.mark.parametrize("filename", ["ghidra_data_labels.json", "ghidra_switchdata.json"])
    def test_oversized_integer_warns_and_leaves_export_unchanged(
        self, tmp_path: Path, filename: str
    ) -> None:
        path = tmp_path / filename
        raw = b'[{"va":4096,"size":' + b"9" * 5000 + b"}]"
        path.write_bytes(raw)
        with pytest.warns(UserWarning, match="Ignoring corrupt Ghidra data labels") as caught:
            assert load_ghidra_data_labels(tmp_path) == {}
        assert str(path) in str(caught[0].message)
        assert path.read_bytes() == raw

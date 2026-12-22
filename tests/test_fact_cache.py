"""Persistent per-source fact cache: reuse, invalidation, and command scope."""

import json
import struct
from pathlib import Path
from types import SimpleNamespace
from typing import Any
lazy from collections.abc import Iterator

import pytest
from source_util import write_source

from rebrew import cu_map, depgraph, fact_cache
from rebrew.binary import analyze, discover, similarity
from rebrew.c_syntax import parser as c_parser
from rebrew.cache_scope import AT_COMMAND_END, PERSISTENT_CACHES
from rebrew.fact_cache import FactCache
from rebrew.formats.binary_loader import load_binary
from rebrew.formats.binary_model import BinaryInfo, SectionInfo
from rebrew.metadata import anchors

_IMAGE = Path(__file__).parent / "fixtures/coverage/reloc-worker-reference.exe"


@pytest.fixture
def cache_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    _run_commands_end()  # caches another test of this process left open
    anchors.clear_anchor_cache()
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    token = PERSISTENT_CACHES.set(True)
    yield tmp_path / "xdg" / "rebrew" / "source-facts"
    _run_commands_end()
    PERSISTENT_CACHES.reset(token)


def _run(root: Path, sources: list[bytes], *modules: str) -> tuple[list[Any], list[bytes]]:
    """Facts for *sources* and the sources that were computed."""
    computed: list[bytes] = []

    def _fact(source: bytes) -> dict[str, Any]:
        computed.append(source)
        return {"text": source.decode("latin-1"), "sizes": [len(source), None, True]}

    with FactCache(root, "kind", *modules) as facts:
        found = [facts.get(source, lambda source=source: _fact(source)) for source in sources]
    return found, computed


class TestFactCache:
    def test_only_changed_sources_are_computed_again(
        self, tmp_path: Path, cache_files: Path
    ) -> None:
        first, computed = _run(tmp_path, [b"a", b"b", b"a"])
        assert computed == [b"a", b"b"]
        second, computed = _run(tmp_path, [b"a", b"c\xff"])
        assert computed == [b"c\xff"]
        assert second[0] == first[0]
        # The source a narrower run skipped is still stored.
        assert _run(tmp_path, [b"b", b"c\xff"]) == ([first[1], second[1]], [])
        [path] = cache_files.iterdir()
        assert path.stat().st_mode & 0o777 == 0o600

    def test_a_hit_is_owned_by_the_caller(self, tmp_path: Path, cache_files: Path) -> None:
        first, _ = _run(tmp_path, [b"a"])
        found, _ = _run(tmp_path, [b"a", b"a"])
        found[0]["sizes"].clear()
        assert found[1] == first[0]

    def test_another_project_or_changed_code_misses(
        self, tmp_path: Path, cache_files: Path
    ) -> None:
        module = tmp_path / "module.py"
        module.write_text("one")
        _run(tmp_path, [b"a"], str(module))
        assert _run(tmp_path, [b"a"], str(module))[1] == []
        module.write_text("two")
        assert _run(tmp_path, [b"a"], str(module))[1] == [b"a"]
        assert _run(tmp_path / "other", [b"a"], str(module))[1] == [b"a"]

    @pytest.mark.parametrize("damage", ["flip", "truncate", "empty"])
    def test_a_damaged_file_recomputes(
        self, tmp_path: Path, cache_files: Path, damage: str
    ) -> None:
        expected, _ = _run(tmp_path, [b"a"])
        [path] = cache_files.iterdir()
        blob = bytearray(path.read_bytes())
        if damage == "flip":
            blob[-1] ^= 1
        path.write_bytes(blob if damage == "flip" else blob[:40] if damage == "truncate" else b"")
        assert _run(tmp_path, [b"a"]) == (expected, [b"a"])
        assert _run(tmp_path, [b"a"]) == (expected, [])

    def test_nothing_is_stored_outside_a_command_scope(
        self, tmp_path: Path, cache_files: Path
    ) -> None:
        PERSISTENT_CACHES.set(False)
        assert _run(tmp_path, [b"a", b"a"])[1] == [b"a", b"a"]
        assert not cache_files.exists()

    def test_a_failed_run_stores_nothing(self, tmp_path: Path, cache_files: Path) -> None:
        def _failing_run() -> None:
            with FactCache(tmp_path, "kind") as facts:
                facts.get(b"a", dict)
                raise LookupError

        with pytest.raises(LookupError):
            _failing_run()
        assert not cache_files.exists()

    def test_the_directory_and_the_file_are_bounded(
        self, tmp_path: Path, cache_files: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(fact_cache, "_MAX_FILES", 2)
        for name in ("one", "two", "three"):
            _run(tmp_path / name, [b"a"])
        assert len(list(cache_files.iterdir())) == 2
        monkeypatch.setattr(fact_cache, "_SPARE_FACTS", 1)
        _run(tmp_path, [b"a", b"b", b"c"])
        _run(tmp_path, [b"d"])
        assert len(_run(tmp_path, [b"a", b"b", b"c", b"d"])[1]) == 2

    def test_command_facts_are_one_cache_saved_at_command_end(
        self, tmp_path: Path, cache_files: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        facts = fact_cache.command_facts("anchors")
        assert fact_cache.command_facts("anchors") is facts
        facts.get(b"a", list)
        assert not cache_files.exists()
        while AT_COMMAND_END:
            AT_COMMAND_END.pop()()
        assert len(list(cache_files.iterdir())) == 1
        assert fact_cache.command_facts("anchors") is not facts
        AT_COMMAND_END.pop()()

    def test_stored_anchors_equal_parsed_ones(
        self, tmp_path: Path, cache_files: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(anchors, "_ANCHOR_FACTS_MIN_PARSES", 0)
        sources = [
            "/* ADDRESS: GAME 0x1000 */\nint f(void) { return 0; }\n",
            "/* ADDRESS: GAME 0x2000 */\n/* ADDRESS: DEMO 0x3000 */\nint table[4] = {1};\n",
            "/* no ADDRESS: here */\nint none;\n",
        ]
        cold = [anchors.parse_address_anchors(source) for source in sources]
        _run_commands_end()
        anchors.clear_anchor_cache()

        def _unexpected(*_args: object) -> None:
            raise AssertionError("parsed again")

        monkeypatch.setattr(anchors, "_parse_address_anchors", _unexpected)
        assert [anchors.parse_address_anchors(source) for source in sources] == cold
        _run_commands_end()
        assert cold[0] and cold[1]

    def test_facts_without_a_stored_form_are_returned(
        self, tmp_path: Path, cache_files: Path
    ) -> None:
        for fact in (None, "\udcff"):
            with FactCache(tmp_path, "kind") as facts:
                assert facts.get(b"a", lambda fact=fact: fact) == fact
        assert not cache_files.exists()

    def test_starts_of_an_image_replaced_during_the_sweep_are_not_stored(
        self, tmp_path: Path, cache_files: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        binary = tmp_path / "game.exe"
        original = _IMAGE.read_bytes()
        binary.write_bytes(original)
        sweeps: list[bytes] = []

        def _sweep(path: Path) -> list[tuple[int, int, str]]:
            sweeps.append(path.read_bytes())
            if len(sweeps) == 1:
                replacement = tmp_path / "next.exe"
                replacement.write_bytes(original + b"overlay")
                replacement.replace(binary)
            return [(0x401000, 0, "")]

        monkeypatch.setattr(discover, "_capstone_sweep", _sweep)
        discover._discover_capstone_sweep(binary)
        binary.write_bytes(original)
        discover._discover_capstone_sweep(binary)
        discover._discover_capstone_sweep(binary)
        assert len(sweeps) == 2


def _run_commands_end() -> None:
    while AT_COMMAND_END:
        AT_COMMAND_END.pop()()


class TestCalleeFacts:
    def test_a_second_graph_parses_no_unchanged_source(
        self, tmp_path: Path, cache_files: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "src"
        root.mkdir()
        monkeypatch.chdir(root)
        bodies = {
            # The second source needs the full walk: it has a directive.
            "FuncA": "extern int __cdecl g(void);\nint FuncA(void) { return g(); }\n",
            "FuncB": "#define X 1\nextern int __cdecl g(void);\nextern int __cdecl h(void);\n"
            "int FuncB(void) { return h(); }\n",
        }
        for index, (name, text) in enumerate(bodies.items(), 1):
            va = 0x10001000 * index
            write_source(
                root / f"{name}.c",
                text.replace(f"int {name}", f"/* ADDRESS: SERVER 0x{va:08x} */\nint {name}"),
                metadata_fields={
                    f"SERVER.0x{va:08x}": {"size": 16, "symbol": f"_{name}", "status": "RELOC"}
                },
            )
        cfg = SimpleNamespace(metadata_dir=root, module=None, source_ext=".c", shared_dir=None)
        _run_commands_end()
        first = depgraph.build_graph(root, cfg=cfg)
        assert sorted(callee for _, callee in first[1]) == ["g", "h"]
        _run_commands_end()

        def _unexpected(*_args: Any, **_kwargs: Any) -> None:
            raise AssertionError("parsed again")

        monkeypatch.setattr(depgraph, "_fast_parse_externs_and_uses", _unexpected)
        monkeypatch.setattr(c_parser, "find_variable_roles", _unexpected)
        assert depgraph.build_graph(root, cfg=cfg) == first
        _run_commands_end()


class TestImageFacts:
    """Whole-image readers answer a second command from the stored facts."""

    @pytest.fixture
    def second_command(
        self, tmp_path: Path, cache_files: Path, monkeypatch: pytest.MonkeyPatch
    ) -> Iterator[Any]:
        monkeypatch.chdir(tmp_path)

        def _check(read: Any, module: Any, scanner: str) -> None:
            stored = PERSISTENT_CACHES.set(False)
            expected = read()
            PERSISTENT_CACHES.reset(stored)
            assert expected
            assert read() == expected
            _run_commands_end()

            def _unexpected(*_args: Any, **_kwargs: Any) -> None:
                raise AssertionError("scanned again")

            monkeypatch.setattr(module, scanner, _unexpected)
            assert read() == expected

        yield _check
        _run_commands_end()

    def test_function_starts(self, second_command: Any) -> None:
        second_command(
            lambda: discover._discover_capstone_sweep(_IMAGE), discover, "_capstone_sweep"
        )

    def test_refined_extents(self, second_command: Any) -> None:
        info = load_binary(_IMAGE)
        starts = discover._capstone_sweep(_IMAGE)
        second_command(
            lambda: discover._refined(info, starts, frozenset(), frozenset()),
            discover,
            "_validate_and_refine",
        )

    def test_float_constants(self, second_command: Any) -> None:
        code = b"\xd9\x05" + struct.pack("<I", 0x402000) + b"\xc3"
        data = code.ljust(16, b"\x90") + struct.pack("<f", 1.5) + bytes(12)
        sections = {
            ".text": SectionInfo(".text", 0x401000, 16, 0, 16, True),
            ".rdata": SectionInfo(".rdata", 0x402000, 16, 16, 16, False),
        }
        info = BinaryInfo(Path("image"), "pe", "x86_32", "little", sections=sections, _data=data)
        second_command(lambda: analyze._collect_float_consts(info), analyze, "_scan_float_consts")

    def test_call_targets(self, second_command: Any) -> None:
        code = b"\xe8\x05\x00\x00\x00\xc3".ljust(10, b"\x90") + b"\xc3"
        sections = {".text": SectionInfo(".text", 0x1000, len(code), 0, len(code), True)}
        info = BinaryInfo(Path("image"), "pe", "x86_32", "little", sections=sections, _data=code)
        registry: Any = {0x1000: {"canonical_size": 6}, 0x100A: {"canonical_size": 1}}
        second_command(
            lambda: cu_map.scan_call_targets(info, registry, None), cu_map, "_scan_call_targets"
        )

    def test_similarity_signatures(self, tmp_path: Path, second_command: Any) -> None:
        listing = tmp_path / "function_structure.json"
        listing.write_text(
            json.dumps([{"va": 0x401000 + 32 * i, "size": 32, "name": f"f{i}"} for i in range(4)])
        )
        second_command(
            lambda: similarity._load_side(_IMAGE, listing, "CS_ARCH_X86", "CS_MODE_32"),
            similarity,
            "disasm_signature",
        )

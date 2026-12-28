"""`coff_reloc.build_name_to_va`: what enters the reloc-validation catalog.

LIBRARY rows are identifications (FLIRT/Ghidra attributions) and were
seen with swapped names (`_fclose` vs `__fflush_lk`), so validating call
relocations against them false-fails the byte compare: `rebrew test`
(source-only catalog) said RELOC while `rebrew verify` (annotation
catalog) said NEAR on identical bytes.  They must stay out of the map;
everything else (data rows, exports, FUNCTION names) must stay in.
"""

from __future__ import annotations

import os
from typing import Any
lazy from pathlib import Path

import pytest
from bin_util import make_coff_obj
from source_util import write_source

from rebrew.compare.coff_reloc import build_name_to_va
from rebrew.config import load_config


def test_relocation_keeps_a_zero_address_exact_symbol() -> None:
    from rebrew.compare.coff_reloc import CoffRelocRecord, apply_coff_relocations

    symbols = {"_entry": 0, "entry": 0x401000}
    result = apply_coff_relocations(
        b"\x04\0\0\0", [CoffRelocRecord(0, 0x06, "_entry")], symbols.get, section_va=0
    )
    assert result == b"\x04\0\0\0"


PROJECT_TOML = """\
[project]
name = "t"
default_target = "game"

[targets.game]
binary = "bin/game.exe"
format = "pe"
arch = "x86_32"
reversed_dir = "src"
module = "GAME"

[compiler]
profile = "gcc-14.2.0"
command = "gcc"
includes = ""
libs = ""
"""


class _FakeAnn:
    def __init__(self, name: str, va: int, kind: str) -> None:
        self.name = name
        self.va = va
        self.kind = kind
        self.module = "GAME"


def test_library_rows_stay_out_of_the_catalog(tmp_path: Path) -> None:
    (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
    (tmp_path / "src").mkdir()
    cfg = load_config(root=tmp_path)

    anns = [
        _FakeAnn("game_fn", 0x1000, "FUNCTION"),
        _FakeAnn("fclose", 0x2000, "LIBRARY"),  # swapped attribution (guild case)
        _FakeAnn("global_thing", 0x3000, "GLOBAL"),
    ]
    m = build_name_to_va(cfg, annotations=anns)
    assert m.get("game_fn") == 0x1000
    assert m.get("global_thing") == 0x3000
    assert "fclose" not in m


@pytest.mark.parametrize("provided_annotations", [False, True])
def test_duplicate_function_catalog_uses_the_managed_provider(
    tmp_path: Path, provided_annotations: bool
) -> None:
    """Single-file and batch compares must reject the same stale callee name."""
    from rebrew.metadata.bindings import read_source_bindings
    from rebrew.metadata.functions import record_function_identity

    (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    paths = [src / "stale.c", src / "bound.c"]
    for path, name in zip(paths, ["stale", "bound"], strict=True):
        path.write_text(f"/* ADDRESS: GAME 0x1000 */\nvoid {name}(void) {{}}\n", encoding="utf-8")
    record_function_identity(
        tmp_path,
        module="GAME",
        va=0x1000,
        file="src/bound.c",
        kind="FUNCTION",
        name="bound",
        symbol="_bound",
        size=64,
    )
    with pytest.raises(ValueError, match="stored source binding"):
        read_source_bindings(paths[0], target_name="GAME", base_dir=src, metadata_dir=tmp_path)
    from rebrew.compare.coff_reloc import CatalogScanError

    with pytest.raises(CatalogScanError, match="stored source binding"):
        build_name_to_va(load_config(root=tmp_path))
    paths[0].unlink()
    from rebrew.metadata.bindings import SourceBinding

    annotations = read_source_bindings(
        paths[1], target_name="GAME", base_dir=src, metadata_dir=tmp_path
    )
    # A pre-collected inventory may still contain duplicate candidates. The
    # managed provider must win, even if the stale candidate arrives first.
    annotations.insert(
        0,
        SourceBinding(va=0x1000, name="stale", symbol="_stale", module="GAME", filepath="stale.c"),
    )
    names = build_name_to_va(
        load_config(root=tmp_path), annotations=annotations if provided_annotations else None
    )
    assert names["bound"] == 0x1000
    assert "stale" not in names


@pytest.mark.parametrize("provided_annotations", [False, True])
@pytest.mark.parametrize("native_symbol", ["_current_year", "??_C@format@"])
def test_verified_native_data_symbol_enters_marker_scoped_catalog(
    tmp_path: Path, provided_annotations: bool, native_symbol: str
) -> None:
    from rebrew.compare.coff_reloc import build_symbol_resolver, smart_reloc_compare
    from rebrew.metadata.data import set_data_fields_batch

    (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
    (tmp_path / "src").mkdir()
    set_data_fields_batch(
        tmp_path,
        [
            {
                "module": "GAME",
                "va": 0x401000,
                "fields": {"name": "analysis_label", "link_symbol": native_symbol},
            },
            {
                "module": "OTHER",
                "va": 0x501000,
                "fields": {"name": "other_label", "link_symbol": native_symbol},
            },
            {"module": "GAME", "va": 0x401004, "fields": {"name": "wrong_target"}},
        ],
    )
    names = build_name_to_va(
        load_config(root=tmp_path), annotations=[] if provided_annotations else None
    )
    assert names["analysis_label"] == names[native_symbol] == 0x401000
    assert "other_label" not in names
    assert build_symbol_resolver({}, names)(native_symbol) == 0x401000
    reference = (0x401000).to_bytes(4, "little")
    assert smart_reloc_compare(bytes(4), reference, {0: native_symbol}, name_to_va=names)[0]
    wrong = (0x401004).to_bytes(4, "little")
    assert not smart_reloc_compare(bytes(4), wrong, {0: native_symbol}, name_to_va=names)[0]


def test_name_map_does_not_walk_variable_roles(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reloc validation reads names and VAs, not use sets.

    ``find_variable_roles`` walks every statement of every source. The name
    map must not call it. The counter is the call, and the annotated global
    still lands in the map.
    """
    import rebrew.c_syntax.parser as c_parser

    (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    write_source(
        src / "g.c",
        "/* ADDRESS: GAME 0x401000 */\nint shared_value;\n/* ADDRESS: GAME 0x1000 */\nint f(void) { return shared_value; }\n",
        encoding="utf-8",
        metadata_fields={"GAME.0x401000": {"kind": "GLOBAL"}, "GAME.0x1000": {"kind": "FUNCTION"}},
    )
    cfg = load_config(root=tmp_path)
    calls = {"n": 0}
    real = c_parser.find_variable_roles

    def _counting(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(c_parser, "find_variable_roles", _counting)
    names = build_name_to_va(cfg, annotations=[])
    assert calls["n"] == 0
    assert names.get("shared_value") == 0x401000


def test_stored_address_is_not_parsed_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name the store already has is not a reason to parse the C file.

    The count is ``find_extern_variables`` calls. It stays zero for a stored
    address and moves when the address is only in the source.
    """
    import rebrew.c_syntax.parser as c_parser

    (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    write_source(
        src / "g.c",
        "/* ADDRESS: GAME 0x401000 */\nint shared_value;\n",
        encoding="utf-8",
        metadata_fields={"GAME.0x401000": {"kind": "GLOBAL"}},
    )
    calls = {"n": 0}
    real = c_parser.find_extern_variables

    def counting(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(c_parser, "find_extern_variables", counting)
    names = build_name_to_va(load_config(root=tmp_path), annotations=[])
    assert calls["n"] == 0
    assert names.get("shared_value") == 0x401000

    (src / "new.c").write_text(
        "/* ADDRESS: GAME 0x402000 */\nint only_in_source;\n", encoding="utf-8"
    )
    names = build_name_to_va(load_config(root=tmp_path), annotations=[])
    assert calls["n"] == 1
    assert names.get("only_in_source") == 0x402000


def test_stored_address_is_not_reread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A later process stats a stored address instead of reading the source.

    The memory cover is cleared so the second call is the disk hit a new
    ``rebrew`` process takes. Editing the store or the source reads again.
    The default declaration scan still reads.
    """
    import rebrew.data.scan as data_scan

    (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    write_source(
        src / "g.c",
        "/* ADDRESS: GAME 0x401000 */\nint shared_value;\n",
        encoding="utf-8",
        metadata_fields={"GAME.0x401000": {"kind": "GLOBAL"}},
    )
    # Age past the racy-stat window: a racily fresh source is never a cover hit.
    st = (src / "g.c").stat()
    os.utime(src / "g.c", ns=(st.st_atime_ns, st.st_mtime_ns - 10 * 10**9))
    cfg = load_config(root=tmp_path)
    data_scan._NAME_COVER_CACHE.clear()
    assert build_name_to_va(cfg, annotations=[]).get("shared_value") == 0x401000

    data_scan._NAME_COVER_CACHE.clear()
    reads = {"n": 0}
    from rebrew.utils import read_source_text

    real_read = read_source_text

    def counting_read(*args: Any, **kwargs: Any) -> Any:
        reads["n"] += 1
        return real_read(*args, **kwargs)

    monkeypatch.setattr(data_scan, "read_source_text", counting_read)
    assert build_name_to_va(cfg, annotations=[]).get("shared_value") == 0x401000
    assert reads["n"] == 0

    data_toml = tmp_path / "rebrew-data.toml"
    data_toml.chmod(0o644)
    data_toml.write_text(data_toml.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    data_scan._NAME_COVER_CACHE.clear()
    assert build_name_to_va(cfg, annotations=[]).get("shared_value") == 0x401000
    assert reads["n"] == 1

    reads["n"] = 0
    data_scan._NAME_COVER_CACHE.clear()
    assert build_name_to_va(cfg, annotations=[]).get("shared_value") == 0x401000
    assert reads["n"] == 0

    (src / "g.c").write_text(
        "/* ADDRESS: GAME 0x401000 */\nint shared_value;\n"
        "/* ADDRESS: GAME 0x402000 */\nint extra_value;\n",
        encoding="utf-8",
    )
    data_scan._NAME_COVER_CACHE.clear()
    names = build_name_to_va(cfg, annotations=[])
    assert names.get("shared_value") == 0x401000
    assert names.get("extra_value") == 0x402000
    assert reads["n"] == 1

    reads["n"] = 0
    data_scan.scan_globals(src, cfg)
    assert reads["n"] == 1


def test_function_catalog_scan_is_marker_scoped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the active target's markers may feed the name→VA map.

    A shared file carries one ``// FUNCTION:`` marker per target and the same
    symbol name sits at a different VA in each binary.  Unfiltered, the last
    marker parsed won the name, so a correct call in the other target's compare
    false-failed REL32 validation (guild-rebrew: `gm_RandomFloat01`
    resolved to the SERVER VA inside a GOLDTL compare → NEAR_MATCHING on bytes
    that only differed by a relocation).
    """
    from types import SimpleNamespace

    import rebrew.compare.coff_reloc as cr
    import rebrew.data.scan as data_mod
    import rebrew.metadata.bindings as annotation_mod
    import rebrew.metadata.data as dm_mod

    src = tmp_path / "src"
    src.mkdir()
    shared = src / "shared.c"
    write_source(
        shared,
        "/* ADDRESS: GAME 0x1000 */\nvoid shared_fn(void) {}\n/* ADDRESS: OTHER 0x5000 */\nvoid shared_fn(void) {}\n",
        encoding="utf-8",
        metadata_fields={"GAME.0x1000": {"kind": "FUNCTION"}, "OTHER.0x5000": {"kind": "FUNCTION"}},
        metadata_dir=tmp_path,
    )

    seen: list[str | None] = []
    real_read = annotation_mod.iter_source_bindings

    def spy(sources: Any, *args: Any, target: str | None = None, **kwargs: Any) -> Any:
        seen.append(target)
        return real_read(sources, *args, target=target, **kwargs)

    monkeypatch.setattr(cr, "iter_sources", lambda _dir, _cfg: [shared])
    monkeypatch.setattr(annotation_mod, "iter_source_bindings", spy)
    monkeypatch.setattr(
        data_mod,
        "scan_globals",
        lambda _dir, _cfg, *, record_roles, fact_cache, facts_out, declarations=True: (
            SimpleNamespace(data_annotations=[], globals={})
        ),
    )
    monkeypatch.setattr(dm_mod, "load_data_metadata", lambda _dir, **_kw: {})

    cfg = SimpleNamespace(
        reversed_dir=src,
        metadata_dir=tmp_path,
        dll_exports={},
        module="GAME",
        target_name="game",
    )
    m = cr.build_name_to_va(cfg)  # ty: ignore[invalid-argument-type]

    assert seen == ["GAME"], "scan must ask for the active target's marker only"
    assert m["shared_fn"] == 0x1000


def test_name_map_takes_store_only_data_rows_and_decorated_symbols(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The batched binding read keeps what the per-file read put in the map.

    6.142.0 passed the data store, this file's data rows and
    ``with_prototypes=False`` to each read; the batch read loads the same store
    itself and leaves prototypes on. A data row no anchor names and a
    ``__stdcall`` symbol must still map, on both the plain and the fact path.
    """
    from types import SimpleNamespace

    import rebrew.compare.coff_reloc as cr
    import rebrew.data.scan as data_mod

    src = tmp_path / "src"
    src.mkdir()
    step = src / "step.c"
    write_source(
        step,
        "/* ADDRESS: GAME 0x1000 */\nint __stdcall Step(int a)\n{\n    return a;\n}\n",
        encoding="utf-8",
        metadata_fields={
            "GAME.0x1000": {"kind": "FUNCTION"},
            "GAME.0x3000": {"kind": "DATA", "name": "g_table"},
        },
        metadata_dir=tmp_path,
    )
    monkeypatch.setattr(cr, "iter_sources", lambda _dir, _cfg: [step])
    monkeypatch.setattr(
        data_mod,
        "scan_globals",
        lambda _dir, _cfg, *, record_roles, fact_cache, facts_out, declarations=True: (
            SimpleNamespace(data_annotations=[], globals={})
        ),
    )
    cfg: Any = SimpleNamespace(
        reversed_dir=src,
        metadata_dir=tmp_path,
        dll_exports={},
        module="GAME",
        target_name="game",
    )

    m = cr.build_name_to_va(cfg)

    assert m["Step"] == 0x1000
    assert m["_Step@4"] == 0x1000
    assert m["g_table"] == 0x3000
    facts: dict[str, list[dict[str, Any]]] = {}
    assert cr.build_name_to_va(cfg, annotation_facts_out=facts) == m
    assert facts


def test_name_map_derives_a_missing_stored_symbol_from_the_anchor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stored function row without a ``symbol`` still maps its decorated name.

    The per-file read filled the symbol from the anchor's prototype; the batch
    inventory read served the row as stored, so ``_Step@4`` left the map.
    """
    from types import SimpleNamespace

    import rebrew.compare.coff_reloc as cr
    import rebrew.data.scan as data_mod
    from rebrew.metadata.functions import load_metadata

    src = tmp_path / "src"
    src.mkdir()
    step = src / "step.c"
    write_source(
        step,
        "/* ADDRESS: GAME 0x1000 */\nint __stdcall Step(int a)\n{\n    return a;\n}\n",
        encoding="utf-8",
        metadata_fields={"GAME.0x1000": {"kind": "FUNCTION", "symbol": ""}},
        metadata_dir=tmp_path,
    )
    assert not load_metadata(tmp_path)[("GAME", 0x1000)].get("symbol")
    monkeypatch.setattr(cr, "iter_sources", lambda _dir, _cfg: [step])
    monkeypatch.setattr(
        data_mod,
        "scan_globals",
        lambda _dir, _cfg, *, record_roles, fact_cache, facts_out, declarations=True: (
            SimpleNamespace(data_annotations=[], globals={})
        ),
    )
    cfg: Any = SimpleNamespace(
        reversed_dir=src,
        metadata_dir=tmp_path,
        dll_exports={},
        module="GAME",
        target_name="game",
    )

    m = cr.build_name_to_va(cfg)

    assert m["Step"] == 0x1000
    assert m["_Step@4"] == 0x1000
    facts: dict[str, list[dict[str, Any]]] = {}
    assert cr.build_name_to_va(cfg, annotation_facts_out=facts) == m
    assert cr.build_name_to_va(cfg, annotation_facts=facts) == m


class TestStrictOperandProof:
    def test_binding_evidence_distinguishes_unknown_masks_and_full_native_checks(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, relocation_binding_evidence

        obj = bytes(12)
        native = (0x1000).to_bytes(4, "little") + (0x2000).to_bytes(4, "little") + bytes(4)
        records = [
            CoffRelocRecord(0, 6, "_known"),
            CoffRelocRecord(4, 6, "_unknown"),
            CoffRelocRecord(8, 99, "_other"),
        ]
        evidence = relocation_binding_evidence(obj, native, records, {"_known": 0x1000})
        assert [row["status"] for row in evidence] == ["VALIDATED", "UNRESOLVED", "UNSUPPORTED"]

    def test_extended_binding_check_cannot_hide_a_conflict_beyond_the_old_size(self) -> None:
        from rebrew.compare.coff_reloc import (
            CoffRelocRecord,
            known_bindings_match,
            relocation_binding_evidence,
        )

        obj = b"abcd" + bytes(4)
        evidence = relocation_binding_evidence(
            obj, b"abcd", [CoffRelocRecord(4, 6, "_known")], {"_known": 0x1000}
        )
        assert evidence[0]["status"] == "OUT_OF_EXTENT"
        assert evidence[0]["expected_value"] == 0x1000
        assert not known_bindings_match(evidence, b"abcd" + (0x2000).to_bytes(4, "little"))
        assert known_bindings_match(evidence, b"abcd" + (0x1000).to_bytes(4, "little"))

    @pytest.mark.parametrize("typed", [False, True])
    def test_known_binding_policy_rejects_conflicts_but_keeps_unresolved(self, typed: bool) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        records = [CoffRelocRecord(0, 6, "_table")] if typed else {0: "_table"}
        obj, native = (4).to_bytes(4, "little"), (0x1204).to_bytes(4, "little")
        wrong = {"_table": 0x2200}
        assert smart_reloc_compare(obj, native, records, wrong)[0]
        result = smart_reloc_compare(obj, native, records, wrong, check_known_bindings=True)
        assert not result[0]
        assert result[4] == [0]
        assert smart_reloc_compare(
            obj, native, records, {"_table": 0x1200}, check_known_bindings=True
        )[0]
        assert smart_reloc_compare(
            obj, native, records, {"_other": 0x9000}, check_known_bindings=True
        )[0]

    def test_known_binding_policy_rejects_a_switch_table_with_other_cases(
        self, tmp_path: Path
    ) -> None:
        from rebrew.compare.coff_reloc import (
            binding_evidence_current,
            relocation_binding_evidence,
            relocation_referents,
            smart_reloc_compare,
        )
        from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

        # Two table entries at +8 and +12 that name the labels at +4 and +6.
        # The function starts at 16, so a section offset is not a label offset.
        path = tmp_path / "f.obj"
        path.write_bytes(
            make_coff_obj(
                bytes(16) + b"\x90" * 8 + bytes(8),
                func_symbol="_f",
                func_value=16,
                label_relocs=[(24, 6, 20), (28, 6, 22)],
            )
        )
        code, _, records = parse_obj_symbol_and_relocs(path, "_f")
        assert code is not None

        def native(*labels: int) -> bytes:
            return b"\x90" * 8 + b"".join((0x401000 + v).to_bytes(4, "little") for v in labels)

        def compare(
            target: bytes, *, strict: bool = False, known: bool = False
        ) -> tuple[bool, list[int]]:
            result = smart_reloc_compare(
                code,
                target,
                records,
                {"_x": 0x9000},
                section_va=0x401000,
                strict=strict,
                check_known_bindings=known,
            )
            return result[0], result[4]

        swapped = native(6, 4)
        assert compare(swapped) == (True, [])
        assert compare(swapped, known=True) == (False, [8, 12])
        assert compare(native(4, 6), known=True) == (True, [])
        assert compare(native(4, 6), strict=True) == (True, [])
        # Without the function VA the labels stay unresolved.
        assert smart_reloc_compare(
            code, swapped, records, {"_x": 0x9000}, check_known_bindings=True
        )[0]

        evidence = relocation_binding_evidence(
            code, swapped, records, {"_x": 0x9000}, section_va=0x401000
        )
        assert [(r["status"], r["bound_va"]) for r in evidence] == [
            ("CONFLICT", 0x401004),
            ("CONFLICT", 0x401006),
        ]
        assert binding_evidence_current(evidence, {})
        assert relocation_referents(evidence, 0x401000) == {}

    def test_known_binding_policy_preserves_explicit_iat_policy(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        result = smart_reloc_compare(
            bytes(4),
            (0x1200).to_bytes(4, "little"),
            [CoffRelocRecord(0, 6, "_table")],
            {"_table": 0x9000},
            check_known_bindings=True,
            iat_region=frozenset({0x1200}),
        )
        # IAT policy masks the slot as a valid reloc: matched, all 4 bytes.
        # Bare ``assert result[0]`` also passes a compare that matched by
        # bytes alone while dropping the reloc from valid_relocs.
        assert result == (True, 4, 4, [0], [])

    def test_known_binding_configuration_is_target_scoped(self, tmp_path: Path) -> None:
        text = PROJECT_TOML.replace(
            'binary = "bin/game.exe"', 'check_known_bindings = true\nbinary = "bin/game.exe"'
        )
        text += '\n[targets.other]\nbinary = "bin/other.exe"\n'
        (tmp_path / "rebrew-project.toml").write_text(text)
        checked = load_config(tmp_path, target="game")
        assert checked.check_known_bindings
        assert checked.as_dict()["check_known_bindings"] is True
        assert not load_config(tmp_path, target="other").check_known_bindings

    @pytest.mark.parametrize("typed", [False, True])
    @pytest.mark.parametrize(
        "bound,actual,expected", [(0x1200, 0x1204, True), (0x2200, 0x1204, False)]
    )
    def test_mapped_dir32_requires_the_actual_address(
        self, typed: bool, bound: int, actual: int, expected: bool
    ) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        obj = (4).to_bytes(4, "little")
        native = actual.to_bytes(4, "little")
        records = [CoffRelocRecord(0, 6, "_table")] if typed else {0: "_table"}
        catalog = {"_table": bound}
        assert smart_reloc_compare(obj, native, records, catalog)[0]
        result = smart_reloc_compare(obj, native, records, catalog, strict=True)
        assert result[0] is expected
        assert result[4] == ([] if expected else [0])

    @pytest.mark.parametrize("typed", [False, True])
    @pytest.mark.parametrize("catalog", [{}, {"_unrelated": 0x9000}])
    def test_unbound_dir32_cannot_claim_a_proof(self, typed: bool, catalog: dict[str, int]) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        records = [CoffRelocRecord(0, 6, "_table")] if typed else {0: "_table"}
        result = smart_reloc_compare(bytes(4), bytes(4), records, catalog, strict=True)
        assert not result[0]
        assert result[4] == [0]

    def test_wrong_array_end_addend_is_not_masked(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        obj = bytes(4) + (768 * 16).to_bytes(4, "little")
        native = (0x930600).to_bytes(4, "little") + (0x930600 + 32 * 16).to_bytes(4, "little")
        records = [CoffRelocRecord(0, 6, "_rows"), CoffRelocRecord(4, 6, "_rows")]
        catalog = {"_rows": 0x770B80}
        assert smart_reloc_compare(obj, native, records, catalog)[0]
        result = smart_reloc_compare(obj, native, records, catalog, strict=True)
        assert not result[0] and result[4] == [0, 4]

    def test_local_switch_targets_reject_each_wrong_binding(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        catalog = {"$L_map": 0x102C, "$L_table": 0x1024, "$L_zero": 0x1019, "$L_two": 0x101C}
        records = [CoffRelocRecord(i * 4, 6, name) for i, name in enumerate(catalog)]
        obj = bytes(16)
        native = b"".join(va.to_bytes(4, "little") for va in catalog.values())
        assert smart_reloc_compare(obj, native, records, catalog, strict=True)[0]
        for i, name in enumerate(catalog):
            wrong = dict(catalog)
            wrong[name] += 4
            result = smart_reloc_compare(obj, native, records, wrong, strict=True)
            assert not result[0] and result[4] == [i * 4]

    def test_explicit_iat_region_keeps_its_policy(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        records = [CoffRelocRecord(0, 6, "__imp_api")]
        native = (0x1200).to_bytes(4, "little")
        catalog = {"__imp_api": 0x2200}
        assert smart_reloc_compare(
            bytes(4), native, records, catalog, iat_region=frozenset({0x1200}), strict=True
        )[0]
        assert not smart_reloc_compare(bytes(4), native, records, catalog, strict=True)[0]

    @pytest.mark.parametrize(
        "kind,section_va,catalog",
        [
            (20, None, {"_callee": 0x1020}),
            (20, 0x1000, {"_unrelated": 0x1020}),
            (255, 0x1000, {"_callee": 0x1020}),
        ],
    )
    def test_unprovable_typed_slots_fail_even_when_raw_bytes_agree(
        self, kind: int, section_va: int | None, catalog: dict[str, int]
    ) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        records = [CoffRelocRecord(0, kind, "_callee")]
        assert smart_reloc_compare(bytes(4), bytes(4), records, catalog, section_va=section_va)[0]
        result = smart_reloc_compare(
            bytes(4), bytes(4), records, catalog, section_va=section_va, strict=True
        )
        assert not result[0] and result[4] == [0]

    def test_strict_rel32_uses_pc_and_addend(self) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        records = [CoffRelocRecord(0, 20, "_callee")]
        obj = (4).to_bytes(4, "little")
        native = (0x100).to_bytes(4, "little")
        assert smart_reloc_compare(
            obj, native, records, {"_callee": 0x1100}, section_va=0x1000, strict=True
        )[0]
        assert not smart_reloc_compare(
            obj, native, records, {"_callee": 0x1104}, section_va=0x1000, strict=True
        )[0]

    def test_plain_masks_and_implicit_zero_slots_are_not_a_proof(self) -> None:
        from rebrew.compare.coff_reloc import smart_reloc_compare

        assert smart_reloc_compare(bytes(4), bytes(4), [0])[0]
        result = smart_reloc_compare(bytes(4), bytes(4), [0], strict=True)
        assert not result[0] and result[4] == [0]
        native = (0x1234).to_bytes(4, "little")
        assert smart_reloc_compare(bytes(4), native)[0]
        assert not smart_reloc_compare(bytes(4), native, strict=True)[0]
        assert smart_reloc_compare(bytes(4), bytes(4), strict=True)[0]

    @pytest.mark.parametrize("shape", ["typed", "dict", "offsets"])
    @pytest.mark.parametrize("offset", [-1, 1, 4])
    def test_out_of_extent_claims_fail_strict_proof(self, shape: str, offset: int) -> None:
        from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

        records_by_shape: dict[str, list[CoffRelocRecord] | dict[int, str] | list[int]] = {
            "typed": [CoffRelocRecord(offset, 6, "_table")],
            "dict": {offset: "_table"},
            "offsets": [offset],
        }
        records = records_by_shape[shape]
        assert smart_reloc_compare(bytes(4), bytes(4), records, {"_table": 0})[0]
        result = smart_reloc_compare(bytes(4), bytes(4), records, {"_table": 0}, strict=True)
        assert not result[0] and result[4] == [offset]

    @pytest.mark.parametrize("offset", [-2, -4])
    def test_negative_ppc_offset_is_not_an_aligned_field(self, offset: int) -> None:
        # Python's ``%`` reads -2/-4 as aligned, so without the guard
        # ``_ppc_field`` returned a negative slot (-4) instead of None.
        from rebrew.compare.coff_reloc import (
            CoffRelocRecord,
            _ppc_field,
            smart_reloc_compare,
        )

        rec = CoffRelocRecord(offset, 3, "_table", format="elf-ppc")
        assert _ppc_field(rec) is None
        result = smart_reloc_compare(bytes(16), bytes(16), [rec], strict=True)
        assert not result[0] and result[4] == [offset]


def test_vectorized_tail_matches_scalar_count_and_verdict() -> None:
    """The NumPy tail equals a lane-for-lane scalar count, widths included.

    ``smart_reloc_compare`` masks valid relocs into a NumPy boolean array
    and counts with ``count_nonzero``; a drift there (wrong default width,
    a width leaking past the common prefix, an off-by-one ``np.all``)
    flips EXACT/RELOC verdicts. The scalar oracle recomputes the mask
    from the returned ``valid_relocs`` per record width (default 4),
    clipped to the common prefix, on random bytes, short tails, unequal
    lengths and the zero-span mode, so changing one width constant or
    the clip fails here.
    """
    import random

    from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

    def _scalar(
        obj: bytes, tgt: bytes, valid: list[int], widths: dict[int, int]
    ) -> tuple[bool, int]:
        n = min(len(obj), len(tgt))
        masked: set[int] = set()
        for r in valid:
            masked.update(range(r, min(r + widths.get(r, 4), n)))
        count = sum(1 for i in range(n) if i in masked or obj[i] == tgt[i])
        return n > 0 and count == n and len(obj) == len(tgt), count

    rng = random.Random(3)
    for _ in range(300):
        n = rng.randint(0, 40)
        obj0 = rng.randbytes(n)
        tgt0 = bytearray(obj0)
        for _ in range(rng.randint(0, 6)):
            if n:
                tgt0[rng.randrange(n)] ^= 0xFF
        offsets = [rng.randint(-2, n + 2) for _ in range(rng.randint(0, 4))]
        matched, count, total, valid, _inv = smart_reloc_compare(obj0, bytes(tgt0), offsets)
        assert (matched, count) == _scalar(obj0, bytes(tgt0), valid, {})
        assert total == max(len(obj0), len(bytes(tgt0)))

    for _ in range(300):
        n = 32
        obj = rng.randbytes(n)
        tgt = rng.randbytes(n)
        records = [
            CoffRelocRecord(r, 0x06, "x", width=w)
            for r, w in ((r, rng.choice([0, 1, 2, 4, 8])) for r in rng.sample(range(28), 4))
        ]
        matched, count, _total, valid, _inv = smart_reloc_compare(
            obj, tgt, records, name_to_va={"x": 0x401000}
        )
        widths = {r.offset: r.width for r in records if r.width}
        assert (matched, count) == _scalar(obj, tgt, valid, widths)

    for _ in range(200):
        n = rng.randint(0, 48)
        obj2 = bytearray(rng.randbytes(n))
        tgt2 = bytearray(obj2)
        for _ in range(rng.randint(0, 5)):
            if n:
                i = rng.randrange(n)
                obj2[i] = 0
                tgt2[i] = rng.randrange(1, 256)
        matched, count, _total, valid, _inv = smart_reloc_compare(bytes(obj2), bytes(tgt2), None)
        assert (matched, count) == _scalar(bytes(obj2), bytes(tgt2), valid, {})


def test_zero_dword_inference_lanes_match_scalar_on_every_lane() -> None:
    """The aligned zero-dword inference lane equals the scalar scan.

    With no reloc claims, ``smart_reloc_compare`` infers masked slots at
    aligned zero dwords in the object whose target dword is nonzero --
    through ``<u4`` numpy lanes when ``_RELOC_ALIGNMENT == 4``, else a
    byte loop. The oracle loops above feed random bytes, so an aligned
    all-zero dword essentially never occurs and the lane never runs: a
    drift (alignment, ``ou4 == 0`` vs ``tu4 != 0`` lanes swapped, a tail
    partial dword) would invent or drop reloc slots, flipping the
    byte verdict, while every random case stays green. Plant zero
    dwords at aligned and unaligned offsets, zero-vs-zero, nonzero-vs-
    zero, and a partial tail dword; compare verdict, count and the
    inferred ``valid_relocs`` lane-for-lane against the scalar rule.
    """
    import random
    import struct

    from rebrew.compare.coff_reloc import smart_reloc_compare

    def _scalar(obj: bytes, tgt: bytes) -> tuple[bool, int, list[int]]:
        n = min(len(obj), len(tgt))
        # Matches the production guard: inference only when the object
        # holds a zero 4-byte slot somewhere in the common prefix.
        if n < 4 or b"\x00" * 4 not in obj[:n]:
            valid: list[int] = []
        else:
            valid = [
                i
                for i in range(0, n - 3, 4)
                if obj[i : i + 4] == b"\x00" * 4 and tgt[i : i + 4] != b"\x00" * 4
            ]
        masked = {j for r in valid for j in range(r, min(r + 4, n))}
        count = sum(1 for i in range(n) if i in masked or obj[i] == tgt[i])
        return (count == n and len(obj) == len(tgt)), count, valid

    rng = random.Random(11)
    for n in (4, 5, 8, 12, 33, 64, 100):
        for _ in range(25):
            obj = bytearray(rng.randbytes(n))
            tgt = bytearray(obj)
            # Plant aligned zero dwords (inferred when target nonzero),
            # an unaligned zero run (never inferred), zero-vs-zero, and
            # nonzero-vs-zero, at offsets spanning head, middle, and the
            # last full dword.
            spots = {0, 4, n - (n % 4) - 4 if n >= 8 else 0}
            for at in spots:
                if at + 4 <= n:
                    obj[at : at + 4] = b"\x00" * 4
                    tgt[at : at + 4] = struct.pack("<I", rng.randrange(1, 1 << 32))
            if n >= 9:
                obj[5:9] = b"\x00" * 4  # unaligned zero run: not a slot
                tgt[5:9] = b"\x01\x02\x03\x04"
            if n >= 12:
                obj[8:12] = b"\x00" * 4  # zero-vs-zero: no inference, no diff
                tgt[8:12] = b"\x00" * 4
            if n >= 16:
                obj[12:16] = b"\x07\x00\x00\x00"  # nonzero dword, target zero
                tgt[12:16] = b"\x00" * 4
            # Random byte flips, so inferred slots are not the only
            # diffs a mask drift could hide.
            for _ in range(rng.randint(0, 3)):
                tgt[rng.randrange(n)] ^= 0xFF
            matched, count, _total, valid, _inv = smart_reloc_compare(bytes(obj), bytes(tgt), None)
            want_matched, want_count, want_valid = _scalar(bytes(obj), bytes(tgt))
            assert (matched, count, valid) == (want_matched, want_count, want_valid), (n, obj, tgt)
    # A partial tail dword (fewer than 4 bytes left) is never a slot,
    # and a zero run crossing it must not infer at the tail offset.
    obj_b: bytes = b"\x00" * 6 + b"\x01\x02"
    tgt_b: bytes = b"\x09\x00\x00\x00\x09\x09\x01\x02"
    matched, count, _total, valid, _inv = smart_reloc_compare(obj_b, tgt_b, None)
    assert (matched, count, valid) == _scalar(obj_b, tgt_b)


def test_equal_and_masked_count_forced_vector_and_fallback_match_scalar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Forced NumPy and no-numpy walks equal the scalar counts exactly.

    ``_equal_byte_count`` and ``_masked_equal_count`` route through
    ``numpy_module`` so tests can force each form; the random
    ``smart_reloc_compare`` cases above run whichever lane the process
    already selected, so a ``count_nonzero`` / mask-clip drift in the
    unused lane stays silent. Seeding the probe forces each form on
    random and edge buffers, mixed reloc widths, short last batches, and
    empty input; under-counting by one is a planted fault the compare
    must reject.
    """
    import random

    import rebrew.utils as utils
    from rebrew.compare.coff_reloc import _equal_byte_count, _masked_equal_count

    rng = random.Random(41)

    def _scalar_equal(left: bytes, right: bytes, n: int) -> int:
        if n <= 0:
            return 0
        return sum(a == b for a, b in zip(left[:n], right[:n], strict=True))

    def _scalar_masked(
        obj: bytes, tgt: bytes, n: int, relocs: list[int], widths: dict[int, int]
    ) -> int:
        if n <= 0:
            return 0
        masked: set[int] = set()
        for r in relocs:
            if 0 <= r < n:
                masked.update(range(r, min(r + widths.get(r, 4), n)))
        return sum(1 for i in range(n) if i in masked or obj[i] == tgt[i])

    cases: list[tuple[bytes, bytes, int, list[int], dict[int, int]]] = [
        (b"", b"", 0, [], {}),
        (b"\x00", b"\xff", 1, [], {}),
        (b"\x01\x02\x03\x04", b"\x01\x02\x03\x04", 4, [0], {}),
        (b"\xaa" * 7, b"\xbb" * 7, 7, [0, 3, 5], {0: 2, 3: 1, 5: 8}),
        (b"\x10\x20\x30", b"\x10\x21\x30", 3, [-1, 99], {}),
    ]
    for _ in range(40):
        n = rng.randint(0, 96)
        left = rng.randbytes(n)
        right = bytearray(left)
        for i in range(n):
            if rng.random() < 0.25:
                right[i] = rng.randrange(256)
        extra = rng.randint(0, 8)
        if extra:
            right.extend(rng.randbytes(extra))
        right_b = bytes(right)
        take = rng.randint(0, min(len(left), len(right_b)))
        relocs = [rng.randint(-2, take + 2) for _ in range(rng.randint(0, 5))]
        widths = {r: rng.choice([1, 2, 4, 8]) for r in relocs if r >= 0 and rng.random() < 0.5}
        cases.append((left, right_b, take, relocs, widths))

    monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
    monkeypatch.setattr(utils, "_NUMPY_MOD", None)
    for left, right, n, relocs, widths in cases:
        assert _equal_byte_count(left, right, n) == _scalar_equal(left, right, n)
        assert _masked_equal_count(left, right, n, relocs, widths) == _scalar_masked(
            left, right, n, relocs, widths
        )

    np = pytest.importorskip("numpy")
    monkeypatch.setattr(utils, "_NUMPY_MOD", np)
    for left, right, n, relocs, widths in cases:
        want_eq = _scalar_equal(left, right, n)
        want_masked = _scalar_masked(left, right, n, relocs, widths)
        assert _equal_byte_count(left, right, n) == want_eq
        assert _masked_equal_count(left, right, n, relocs, widths) == want_masked
        # Planted fault: under-counting by one must fail the exact compare.
        if want_eq:
            assert _equal_byte_count(left, right, n) != want_eq - 1
        if want_masked:
            assert _masked_equal_count(left, right, n, relocs, widths) != want_masked - 1


def test_reloc_lane_helpers_cap_short_views_on_forced_vector_and_scalar(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Oversized ``n`` / ``min_len`` caps to both buffers on every forced lane.

    ``_equal_byte_count``, ``_masked_equal_count`` and
    ``_infer_aligned_zero_slots`` clamp the requested window to
    ``min(request, len(left), len(right))`` so a short view never raises in
    NumPy ``frombuffer`` while the scalar walk under-reads (or, for equal
    count, ``zip(..., strict=True)`` rejects unequal slices). The ambient
    forced-lane cases above keep ``n`` inside both lengths, so a missing
    clamp stays silent. Force each form on unequal buffers, ``n`` past both
    ends, empty-vs-nonzero requests, and a partial tail dword; dropping one
    inferred slot or under-counting by one is a planted fault the compare
    must reject.
    """
    import random
    import struct

    import rebrew.utils as utils
    from rebrew.compare.coff_reloc import (
        _equal_byte_count,
        _infer_aligned_zero_slots,
        _masked_equal_count,
    )

    rng = random.Random(59)

    def _scalar_equal(left: bytes, right: bytes, n: int) -> int:
        n = min(n, len(left), len(right))
        if n <= 0:
            return 0
        return sum(a == b for a, b in zip(left[:n], right[:n], strict=True))

    def _scalar_masked(
        obj: bytes, tgt: bytes, n: int, relocs: list[int], widths: dict[int, int]
    ) -> int:
        n = min(n, len(obj), len(tgt))
        if n <= 0:
            return 0
        masked: set[int] = set()
        for r in relocs:
            if 0 <= r < n:
                masked.update(range(r, min(r + widths.get(r, 4), n)))
        return sum(1 for i in range(n) if i in masked or obj[i] == tgt[i])

    def _scalar_zeros(obj: bytes, tgt: bytes, min_len: int) -> list[int]:
        min_len = min(min_len, len(obj), len(tgt))
        if min_len < 4:
            return []
        zero = b"\x00" * 4
        return [
            i for i in range(0, min_len - 3, 4) if obj[i : i + 4] == zero and tgt[i : i + 4] != zero
        ]

    cases: list[tuple[bytes, bytes, int, list[int], dict[int, int]]] = [
        (b"", b"", 8, [], {}),
        (b"\x01\x02", b"\x01\x02\x03\x04", 16, [0, 1], {0: 4}),
        (b"\xaa" * 5, b"\xaa" * 3, 99, [-1, 2, 4], {2: 8}),
        (b"\x00" * 6, b"\x01\x00\x00\x00\x02\x00", 6, [], {}),
        (b"\x00" * 4 + b"\xff", b"\x09\x00\x00\x00\xff", 100, [0], {}),
    ]
    for _ in range(30):
        n_left = rng.randint(0, 48)
        n_right = max(0, n_left + rng.choice([-7, -3, -1, 0, 0, 1, 5, 11]))
        left = bytearray(rng.randbytes(n_left))
        right = bytearray(rng.randbytes(n_right))
        # Plant aligned zero dwords so inference has work on short views.
        for at in (0, 4, 8):
            if at + 4 <= n_left and at + 4 <= n_right:
                left[at : at + 4] = b"\x00" * 4
                right[at : at + 4] = struct.pack("<I", rng.randrange(1, 1 << 32))
        take = rng.choice(
            [
                0,
                min(n_left, n_right),
                max(n_left, n_right) + rng.randint(1, 17),
                max(n_left, n_right, 1) * 2,
            ]
        )
        relocs = [rng.randint(-2, take + 2) for _ in range(rng.randint(0, 4))]
        widths = {r: rng.choice([1, 2, 4, 8]) for r in relocs if r >= 0 and rng.random() < 0.5}
        cases.append((bytes(left), bytes(right), take, relocs, widths))

    monkeypatch.setattr(utils, "_NUMPY_CHECKED", True)
    monkeypatch.setattr(utils, "_NUMPY_MOD", None)
    for left, right, n, relocs, widths in cases:
        assert _equal_byte_count(left, right, n) == _scalar_equal(left, right, n)
        assert _masked_equal_count(left, right, n, relocs, widths) == _scalar_masked(
            left, right, n, relocs, widths
        )
        assert _infer_aligned_zero_slots(left, right, n) == _scalar_zeros(left, right, n)

    np = pytest.importorskip("numpy")
    monkeypatch.setattr(utils, "_NUMPY_MOD", np)
    for left, right, n, relocs, widths in cases:
        want_eq = _scalar_equal(left, right, n)
        want_masked = _scalar_masked(left, right, n, relocs, widths)
        want_zeros = _scalar_zeros(left, right, n)
        assert _equal_byte_count(left, right, n) == want_eq
        assert _masked_equal_count(left, right, n, relocs, widths) == want_masked
        assert _infer_aligned_zero_slots(left, right, n) == want_zeros
        if want_eq:
            assert _equal_byte_count(left, right, n) != want_eq - 1
        if want_masked:
            assert _masked_equal_count(left, right, n, relocs, widths) != want_masked - 1
        # Planted fault: dropping the first inferred slot must fail the exact compare.
        if want_zeros:
            assert _infer_aligned_zero_slots(left, right, n) != want_zeros[1:]


@pytest.mark.parametrize("strict", [False, True])
def test_ambiguous_callee_blocks_only_its_own_operand(tmp_path: Path, strict: bool) -> None:
    """Independent same-symbol providers must not disable unrelated comparisons."""
    from rebrew.compare.coff_reloc import (
        AMBIGUOUS_VA,
        CoffRelocRecord,
        relocation_binding_evidence,
        smart_reloc_compare,
    )
    from rebrew.metadata.bindings import SourceBinding

    (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML, encoding="utf-8")
    (tmp_path / "src").mkdir()
    cfg = load_config(root=tmp_path)
    annotations = [
        SourceBinding(
            module="GAME", va=0x401000, name="predicate", symbol="_helper", filepath="predicate.c"
        ),
        SourceBinding(
            module="GAME", va=0x401100, name="helper", symbol="_helper", filepath="helper.c"
        ),
        SourceBinding(
            module="GAME", va=0x401200, name="unique", symbol="_unique", filepath="unique.c"
        ),
    ]
    names = build_name_to_va(cfg, annotations=annotations)
    assert names["_helper"] == names["helper"] == AMBIGUOUS_VA
    assert names["predicate"] == 0x401000
    assert names["_unique"] == 0x401200
    code = bytes(4)
    # Ambiguous remains invalid even when raw bytes happen to agree.
    for kind in (6, 20):
        relocs = [CoffRelocRecord(0, kind, "_helper")]
        assert not smart_reloc_compare(
            code, code, relocs, names, section_va=0x400000, strict=strict
        )[0]
        evidence = relocation_binding_evidence(code, code, relocs, names, section_va=0x400000)
        assert evidence[0]["status"] == "AMBIGUOUS"
    assert smart_reloc_compare(
        code,
        (0x401200).to_bytes(4, "little"),
        [CoffRelocRecord(0, 6, "_unique")],
        names,
        strict=strict,
    )[0]


def test_scan_anchor_error_names_project_relative_file(tmp_path: Path) -> None:
    from rebrew.compare.coff_reloc import CatalogScanError

    (tmp_path / "rebrew-project.toml").write_text(PROJECT_TOML)
    source = tmp_path / "src/parse_me.c"
    source.parent.mkdir()
    source.write_text(
        "/* ADDRESS: GAME 0x1000 */\n/* recovered candidate */\n#include <windows.h>\n\nvoid f(void) {}\n"
    )
    with pytest.raises(CatalogScanError, match=r"src/parse_me\.c:.*address must precede"):
        build_name_to_va(load_config(tmp_path))


def test_catalog_va_set_is_immutable_and_shared_safely() -> None:
    import threading

    from thread_util import join_all

    from rebrew.compare.coff_reloc import catalog_va_set

    name_to_va = {f"_f{i}": 0x1000 + i for i in range(2000)}
    result = catalog_va_set(name_to_va)
    assert isinstance(result, frozenset)
    with pytest.raises(AttributeError):
        result.add(0x9999)  # ty: ignore[missing-attribute]
    errors: list[BaseException] = []
    errors_lock = threading.Lock()

    def work() -> None:
        try:
            for _ in range(50):
                assert len(catalog_va_set(name_to_va)) == 2000
        except BaseException as exc:
            with errors_lock:
                errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(8)]
    for thread in threads:
        thread.start()
    join_all(threads, timeout=10)
    assert errors == []


def test_elf_arm_thumb2_movt_collision_with_catalog_vas() -> None:
    """R_ARM_THM_MOVT_ABS (type 48) must NOT be routed through x86 _validate_dir32.

    Reproduces ffsdk::socketThread (0x00279b48) where movt r1, #0x27 had
    (actual - addend) == 0x0127f2c0 - 0x0100f2c0 == 0x00270000, colliding with
    an unrelated function at 0x00270000 in catalog_vas.
    """
    import struct

    from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

    obj_bytes = b"\x00\xbf\x00\xbf" + struct.pack("<I", 0x0100F2C0) + b"\x70\x47\x00\xbf"
    tgt_bytes = b"\x00\xbf\x00\xbf" + struct.pack("<I", 0x0127F2C0) + b"\x70\x47\x00\xbf"
    name_to_va = {
        "receiveThread": 0x002795DC,
        "HttpCmdManager_qt_metacall": 0x00270000,
    }
    rec = CoffRelocRecord(offset=4, type=48, symbol="receiveThread", format="elf-arm")
    matched, _, _, valid, invalid = smart_reloc_compare(
        obj_bytes, tgt_bytes, [rec], name_to_va, section_va=0x00279B48
    )
    assert matched is True
    assert valid == [4]
    assert invalid == []
    changed_register = b"\x00\xbf\x00\xbf" + struct.pack("<I", 0x0227F2C0) + b"\x70\x47\x00\xbf"
    assert not smart_reloc_compare(obj_bytes, changed_register, [rec], name_to_va)[0]


def test_elf_arm_abs32_validates_thumb_bit0_and_rejects_wrong_symbol() -> None:
    """Typed R_ARM_ABS32 (type 2) validates exact and Thumb bit-0 pointers and rejects wrong VAs."""
    import struct

    from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

    obj_bytes = b"\x00\xbf\x00\xbf" + struct.pack("<I", 0)
    tgt_thumb_ptr = b"\x00\xbf\x00\xbf" + struct.pack("<I", 0x002795DD)  # 0x002795DC | 1
    tgt_wrong_ptr = b"\x00\xbf\x00\xbf" + struct.pack("<I", 0x00270000)
    name_to_va = {
        "receiveThread": 0x002795DC,
        "otherFn": 0x00270000,
    }
    rec = CoffRelocRecord(offset=4, type=2, symbol="receiveThread", format="elf-arm", thumb=True)

    matched, _, _, valid, invalid = smart_reloc_compare(
        obj_bytes, tgt_thumb_ptr, [rec], name_to_va, check_known_bindings=True
    )
    assert matched is True
    assert valid == [4]
    assert invalid == []

    matched2, _, _, valid2, invalid2 = smart_reloc_compare(
        obj_bytes, tgt_wrong_ptr, [rec], name_to_va
    )
    assert matched2 is False
    assert valid2 == []
    assert invalid2 == [4]


def test_elf_arm_big_endian_binding_and_ignored_none() -> None:
    from rebrew.compare.coff_reloc import (
        CoffRelocRecord,
        relocation_binding_evidence,
        smart_reloc_compare,
    )

    binding = {"callee": 0x1000}
    original = bytes(4)
    native = bytes.fromhex("00 00 10 01")
    record = CoffRelocRecord(0, 2, "callee", "elf-armeb", thumb=True)
    assert smart_reloc_compare(original, native, [record], binding, strict=True)[0]
    assert (
        relocation_binding_evidence(original, native, [record], binding)[0]["status"] == "VALIDATED"
    )
    unmarked = CoffRelocRecord(0, 2, "callee", "elf-armeb")
    assert not smart_reloc_compare(original, native, [unmarked], binding, strict=True)[0]
    ignored = CoffRelocRecord(0, 0, "", "elf-armeb")
    assert smart_reloc_compare(original, original, [ignored], {}, strict=True)[0]


def test_elf_arm_dict_reloc_guard_and_v4bx_none() -> None:
    """Untyped dict relocs with reloc_table='elf-arm' mask safely; R_ARM_V4BX is a no-op."""
    import struct

    from rebrew.compare.coff_reloc import (
        CoffRelocRecord,
        relocation_binding_evidence,
        smart_reloc_compare,
    )

    obj_bytes = b"\x00\xbf\x00\xbf" + struct.pack("<I", 0x0100F2C0)
    tgt_bytes = b"\x00\xbf\x00\xbf" + struct.pack("<I", 0x0127F2C0)
    name_to_va = {
        "receiveThread": 0x002795DC,
        "HttpCmdManager_qt_metacall": 0x00270000,
    }
    matched, _, _, valid, invalid = smart_reloc_compare(
        obj_bytes, tgt_bytes, {4: "receiveThread"}, name_to_va, reloc_table="elf-arm"
    )
    assert matched is True
    assert valid == [4]
    assert invalid == []

    evidence = relocation_binding_evidence(
        obj_bytes, tgt_bytes, {4: "receiveThread"}, name_to_va, reloc_table="elf-arm"
    )
    assert evidence[0]["kind"] == "mask"
    assert "expected_value" not in evidence[0]

    # R_ARM_V4BX (type 40) is a no-op marker: differing bytes must NOT be masked.
    v4bx = CoffRelocRecord(offset=4, type=40, symbol="", format="elf-arm")
    matched_v4, _, _, valid_v4, _ = smart_reloc_compare(obj_bytes, tgt_bytes, [v4bx], name_to_va)
    assert matched_v4 is False
    assert valid_v4 == []


def test_elf_arm_thumb2_call_and_jump24_reloc_masks() -> None:
    """R_ARM_THM_CALL (10) and R_ARM_THM_JUMP24 (30) mask branch immediates while guarding opcodes."""
    import struct

    from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

    name_to_va = {"callee": 0x08001000, "tail_callee": 0x08002000}

    # Thumb-2 bl #0 (f7ff fffe) vs bl <target> (f002 f914) -> R_ARM_THM_CALL (type 10)
    obj_bl = b"\x00\xbf" + struct.pack("<HH", 0xF7FF, 0xFFFE)
    tgt_bl = b"\x00\xbf" + struct.pack("<HH", 0xF002, 0xF914)
    rec_bl = CoffRelocRecord(offset=2, type=10, symbol="callee", format="elf-arm")
    matched, _, _, valid, invalid = smart_reloc_compare(obj_bl, tgt_bl, [rec_bl], name_to_va)
    assert matched is True
    assert valid == [2]
    assert invalid == []

    # Corrupted opcode bits (not bl/blx: 0xE002 instead of 0xF002) must be rejected.
    bad_bl = b"\x00\xbf" + struct.pack("<HH", 0xE002, 0xF914)
    assert not smart_reloc_compare(obj_bl, bad_bl, [rec_bl], name_to_va)[0]

    # Thumb-2 b.w #0 (f7ff bffe) vs b.w <target> (f001 b810) -> R_ARM_THM_JUMP24 (type 30)
    obj_bw = b"\x00\xbf" + struct.pack("<HH", 0xF7FF, 0xBFFE)
    tgt_bw = b"\x00\xbf" + struct.pack("<HH", 0xF001, 0xB810)
    rec_bw = CoffRelocRecord(offset=2, type=30, symbol="tail_callee", format="elf-arm")
    matched_bw, _, _, valid_bw, invalid_bw = smart_reloc_compare(
        obj_bw, tgt_bw, [rec_bw], name_to_va
    )
    assert matched_bw is True
    assert valid_bw == [2]
    assert invalid_bw == []

    # Turning b.w into bl (bit 14 of hw2 flipped) must be rejected by R_ARM_THM_JUMP24 mask.
    bad_bw = b"\x00\xbf" + struct.pack("<HH", 0xF001, 0xF810)
    assert not smart_reloc_compare(obj_bw, bad_bw, [rec_bw], name_to_va)[0]


def test_elf_arm_thumb16_jump11_and_jump8_reloc_masks() -> None:
    """R_ARM_THM_JUMP11 (102) and R_ARM_THM_JUMP8 (103) mask 16-bit Thumb branch immediates."""
    import struct

    from rebrew.compare.coff_reloc import CoffRelocRecord, smart_reloc_compare

    name_to_va = {"tail_callee": 0x08002000}

    # 10-byte virtual thunk ending in 16-bit Thumb b.n (0xe7fe vs 0xe015) at offset 8
    prefix = b"\x1c\x30\x00\xbf\x00\xbf\x00\xbf"
    obj_bn = prefix + struct.pack("<H", 0xE7FE)
    tgt_bn = prefix + struct.pack("<H", 0xE015)
    rec_bn = CoffRelocRecord(offset=8, type=102, symbol="tail_callee", format="elf-arm", width=2)
    matched, _, _, valid, invalid = smart_reloc_compare(obj_bn, tgt_bn, [rec_bn], name_to_va)
    assert matched is True
    assert valid == [8]
    assert invalid == []

    # Opcode mismatch (0xd015 beq.n instead of 0xe015 b.n) must be rejected.
    bad_bn = prefix + struct.pack("<H", 0xD015)
    assert not smart_reloc_compare(obj_bn, bad_bn, [rec_bn], name_to_va)[0]

    # 16-bit Thumb conditional branch bne.n (0xd1fe vs 0xd110) -> R_ARM_THM_JUMP8 (type 103)
    obj_bcc = b"\x00\xbf" + struct.pack("<H", 0xD1FE)
    tgt_bcc = b"\x00\xbf" + struct.pack("<H", 0xD110)
    rec_bcc = CoffRelocRecord(offset=2, type=103, symbol="tail_callee", format="elf-arm", width=2)
    matched_bcc, _, _, valid_bcc, invalid_bcc = smart_reloc_compare(
        obj_bcc, tgt_bcc, [rec_bcc], name_to_va
    )
    assert matched_bcc is True
    assert valid_bcc == [2]
    assert invalid_bcc == []

    # Different condition code (beq.n 0xd010 vs bne.n 0xd1fe) must be rejected.
    bad_bcc = b"\x00\xbf" + struct.pack("<H", 0xD010)
    assert not smart_reloc_compare(obj_bcc, bad_bcc, [rec_bcc], name_to_va)[0]


def test_build_name_to_va_includes_compiled_cpp_metadata_when_source_ext_is_c(
    tmp_path: Path,
) -> None:
    """Standalone build_name_to_va(cfg) loads .cpp FUNCTION rows from rebrew-functions.toml."""
    from rebrew.compare.coff_reloc import build_name_to_va
    from rebrew.config import ProjectConfig
    from rebrew.metadata.functions import update_statuses_batch

    src_dir = tmp_path / "src" / "fw"
    src_dir.mkdir(parents=True)
    cpp_file = src_dir / "app.cpp"
    cpp_file.write_text("/* ADDRESS: FW 0x002795dc */\nvoid receiveThread(void) {}\n")

    update_statuses_batch(
        tmp_path,
        [
            {
                "module": "FW",
                "va": 0x002795DC,
                "new_status": "RELOC",
                "updated_by": "verify",
                "fields": {"size": 64},
                "identity": {
                    "kind": "FUNCTION",
                    "name": "receiveThread",
                    "symbol": "_ZN5ffsdk13receiveThreadEv",
                    "file": "src/fw/app.cpp",
                },
            }
        ],
    )

    cfg = ProjectConfig(
        root=tmp_path,
        target_name="fw",
        module="FW",
        reversed_dir=src_dir,
        source_ext=".c",
    )
    mapping = build_name_to_va(cfg)
    assert mapping.get("receiveThread") == 0x002795DC
    assert mapping.get("_ZN5ffsdk13receiveThreadEv") == 0x002795DC

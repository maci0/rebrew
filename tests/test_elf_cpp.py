"""Unit tests for rebrew.formats.elf_cpp and ``rebrew binary elf-cpp``."""

from __future__ import annotations

import json
import shutil
import subprocess
lazy from pathlib import Path

import pytest
from typer.testing import CliRunner

from rebrew.binary.elf_cpp import app
from rebrew.formats.elf_cpp import (
    ELFImage,
    emit_class_headers,
    emit_dwarf_header,
    emit_tu_skeletons,
    extract_classes,
    extract_dwarf,
    extract_qt4_metaobjects,
    extract_tus,
)

SYNTHETIC_CPP = r"""
#include <stdint.h>

struct SensorPacket {
    uint32_t magic;
    uint16_t temp_c;
    uint16_t flags;
    int32_t  position_um;
};

class Base {
public:
    int base_val;
    Base() : base_val(1) {}
    virtual ~Base() {}
    virtual int compute(int x) const { return x + base_val; }
};

class Mixin {
public:
    int mixin_val;
    Mixin() : mixin_val(2) {}
    virtual ~Mixin() {}
    virtual int tag() const { return mixin_val; }
};

class Derived : public Base {
public:
    int extra;
    Derived() : extra(3) {}
    virtual ~Derived() {}
    virtual int compute(int x) const { return x * extra + base_val; }
    int helper(const SensorPacket *p) const { return p ? (int)p->temp_c : 0; }
};

class Multi : public Base, public Mixin {
public:
    int m_val;
    Multi() : m_val(4) {}
    virtual ~Multi() {}
    virtual int compute(int x) const { return x + m_val; }
    virtual int tag() const { return m_val; }
};

struct QMetaObject {
    const QMetaObject *superdata;
    const char *stringdata;
    const uint32_t *data;
    const void *extradata;
};

static const char mock_stringdata[] =
    "MockWidget\0"
    "\0"
    "changed(int)\0"
    "onReset()\0"
    "enabled\0"
    "bool\0"
    "Mode\0"
    "Fast\0"
    "Slow\0";

static const uint32_t mock_data[] = {
    6,
    0,
    0, 0,
    2, 14,
    1, 24,
    1, 27,
    0, 0,
    0,
    1,
    12, 11, 11, 11, 0x05,
    25, 11, 11, 11, 0x0a,
    35, 43, 0x00095103,
    48, 0x0, 2, 31,
    53, 1,
    58, 0xFFFFFFFEu,
    0,
};

class MockWidget {
public:
    static const QMetaObject staticMetaObject;
};

const QMetaObject MockWidget::staticMetaObject = {
    0, mock_stringdata, mock_data, 0
};

int main() {
    SensorPacket pkt = {0x12345678u, 200u, 1u, -50};
    Derived d;
    Multi m;
    return d.compute(m.tag()) + d.helper(&pkt) + (MockWidget::staticMetaObject.data[0] == 6 ? 0 : 1);
}
"""


@pytest.fixture(scope="module")
def synthetic_elf(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if shutil.which("g++") is None:
        pytest.skip("g++ not available")
    workdir = tmp_path_factory.mktemp("rebrew_elf_cpp")
    src = workdir / "sample_widget.cpp"
    out = workdir / "sample_widget.elf"
    src.write_text(SYNTHETIC_CPP, encoding="utf-8")
    subprocess.run(
        ["g++", "-g", "-O0", "-std=gnu++11", "-no-pie", str(src), "-o", str(out)],
        check=True,
        capture_output=True,
        text=True,
    )
    return out


class TestELFImageNumericRows:
    def test_overlapping_segment_preserves_first_mapped_word(self) -> None:
        import struct

        image = ELFImage.__new__(ELFImage)
        image._u32_struct = struct.Struct("<I")
        image._segments = [
            (4, 4, struct.pack("<I", 7)),
            (0, 12, struct.pack("<III", 1, 2, 3)),
        ]

        assert image._read_u32_row(0, 3) == (1, 7, 3)


def test_library_extractors_and_emitters(synthetic_elf: Path, tmp_path: Path) -> None:
    img = ELFImage(synthetic_elf)
    dw = extract_dwarf(synthetic_elf, is_arm=img.is_arm)
    assert dw.has_dwarf
    structs = {s.name: s for s in dw.structs}
    assert "SensorPacket" in structs
    pkt = structs["SensorPacket"]
    assert pkt.byte_size == 12
    assert {f.name: f.offset for f in pkt.fields} == {
        "magic": 0,
        "temp_c": 4,
        "flags": 6,
        "position_um": 8,
    }

    dwarf_h = tmp_path / "dwarf_types.h"
    assert emit_dwarf_header(dw, dwarf_h) >= 1
    assert "struct SensorPacket" in dwarf_h.read_text(encoding="utf-8")

    dwarf_map = {fn.low_pc: fn.cu_file for fn in dw.functions if fn.low_pc and fn.cu_file}
    tus = extract_tus(img, file_filter="sample_widget", dwarf_func_tu_map=dwarf_map)
    assert len(tus) == 1
    assert len(tus[0].functions) >= 3

    first_va = tus[0].functions[0].va
    tus_matched = extract_tus(
        img,
        rebrew_statuses={first_va: "EXACT"},
        file_filter="sample_widget",
        dwarf_func_tu_map=dwarf_map,
    )
    skel_dir = tmp_path / "skeletons"
    assert emit_tu_skeletons(tus_matched, skel_dir, module="SAMPLE") == 1
    skel_text = (skel_dir / "sample_widget.cpp").read_text(encoding="utf-8")
    assert "// ADDRESS: SAMPLE 0x" in skel_text
    assert f"0x{first_va:08x}" not in skel_text

    classes = {c.name: c for c in extract_classes(img)}
    assert classes["Derived"].rtti_kind == "single_inheritance"
    assert [b.name for b in classes["Derived"].bases] == ["Base"]
    assert any("Derived::compute" in s.demangled for s in classes["Derived"].vtable_slots)
    assert classes["Multi"].rtti_kind == "multiple_inheritance"
    multi_bases = {b.name: b.offset for b in classes["Multi"].bases}
    assert multi_bases["Base"] == 0
    assert multi_bases["Mixin"] > 0

    qt_metas = extract_qt4_metaobjects(img, class_filter="^MockWidget$")
    assert len(qt_metas) == 1
    qm = qt_metas[0]
    assert qm.class_name == "MockWidget"
    assert qm.revision == 6
    assert [m.signature for m in qm.methods if m.kind == "signal"] == ["changed(int)"]
    assert [m.signature for m in qm.methods if m.kind == "slot"] == ["onReset()"]
    assert [(p.name, p.type_name) for p in qm.properties] == [("enabled", "bool")]
    assert [(e.name, e.values) for e in qm.enums] == [("Mode", [("Fast", 1), ("Slow", -2)])]

    hdr_dir = tmp_path / "headers"
    assert (
        emit_class_headers(
            [classes["Derived"]],
            hdr_dir,
            qt_metas={m.class_name: m for m in qt_metas},
        )
        == 1
    )
    assert "class Derived : public Base" in (hdr_dir / "Derived.h").read_text(encoding="utf-8")


def test_cli_subcommands_json(synthetic_elf: Path, tmp_path: Path) -> None:
    runner = CliRunner()

    res_sum = runner.invoke(app, ["summary", str(synthetic_elf), "--json"])
    assert res_sum.exit_code == 0, res_sum.output
    summary = json.loads(res_sum.stdout)
    assert summary["tus"] >= 1
    assert summary["classes"] >= 4
    assert summary["qt4_metaobjects"] == 1
    assert summary["dwarf_structs"] >= 1

    res_cls = runner.invoke(app, ["classes", str(synthetic_elf), "--class", "^Derived$", "--json"])
    assert res_cls.exit_code == 0, res_cls.output
    cls_data = json.loads(res_cls.stdout)
    assert cls_data["total"] == 1
    assert cls_data["items"][0]["name"] == "Derived"

    res_qt = runner.invoke(
        app, ["qt-meta", str(synthetic_elf), "--class", "^MockWidget$", "--json"]
    )
    assert res_qt.exit_code == 0, res_qt.output
    qt_data = json.loads(res_qt.stdout)
    assert qt_data["total"] == 1
    assert qt_data["items"][0]["class_name"] == "MockWidget"

    out_h = tmp_path / "cli_dwarf.h"
    res_dw = runner.invoke(
        app, ["dwarf", str(synthetic_elf), "--emit-header", str(out_h), "--json"]
    )
    assert res_dw.exit_code == 0, res_dw.output
    dw_data = json.loads(res_dw.stdout)
    assert dw_data["has_dwarf"] is True
    assert out_h.is_file()


class TestDwarfExpressionLocations:
    """DWARF 2 stores member offsets as ``DW_OP_plus_uconst`` expression blocks."""

    def test_imported_structure_uses_its_own_type_references(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace

        from rebrew.formats import elf_cpp

        def named(name: str) -> dict[str, SimpleNamespace]:
            return {"DW_AT_name": SimpleNamespace(value=name.encode())}

        def structure(owner: SimpleNamespace, name: str, type_name: str) -> SimpleNamespace:
            field_type = SimpleNamespace(tag="DW_TAG_base_type", attributes=named(type_name))
            member = SimpleNamespace(
                tag="DW_TAG_member",
                attributes={
                    **named("field"),
                    "DW_AT_type": SimpleNamespace(form="DW_FORM_ref4", raw_value=12),
                },
                get_DIE_from_attribute=lambda _: field_type,
            )
            return SimpleNamespace(
                tag="DW_TAG_structure_type",
                cu=owner,
                attributes={**named(name), "DW_AT_byte_size": SimpleNamespace(value=4)},
                iter_children=lambda: iter([member]),
            )

        main = SimpleNamespace(structs=SimpleNamespace())
        supplementary = SimpleNamespace(structs=SimpleNamespace())
        main.get_top_DIE = lambda: SimpleNamespace(attributes=named("main.cpp"))
        main.iter_DIEs = lambda: iter(
            [structure(main, "Local", "int"), structure(supplementary, "Imported", "char")]
        )
        monkeypatch.setattr(
            elf_cpp,
            "ELFFile",
            lambda _: SimpleNamespace(
                has_dwarf_info=lambda: True,
                get_dwarf_info=lambda: SimpleNamespace(iter_CUs=lambda: iter([main])),
            ),
        )
        binary = tmp_path / "sample.elf"
        binary.touch()

        result = extract_dwarf(binary)
        assert {st.name: st.fields[0].type_str for st in result.structs} == {
            "Imported": "char",
            "Local": "int",
        }

    def test_dwarf2_member_offsets_decode_expression(self, tmp_path: Path) -> None:
        if shutil.which("g++") is None:
            pytest.skip("g++ not available")
        src = tmp_path / "packet.cpp"
        out = tmp_path / "packet.elf"
        src.write_text(SYNTHETIC_CPP, encoding="utf-8")
        subprocess.run(
            ["g++", "-gdwarf-2", "-O0", "-std=gnu++11", "-no-pie", str(src), "-o", str(out)],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        structs = {s.name: s for s in extract_dwarf(out).structs}
        assert [(f.name, f.offset) for f in structs["SensorPacket"].fields] == [
            ("magic", 0),
            ("temp_c", 4),
            ("flags", 6),
            ("position_um", 8),
        ]

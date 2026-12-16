"""Create isolated synthetic projects for the CLI observations in docs/PERFORMANCE_ACTIONS.md."""

import argparse
import json
import shutil
import struct
from pathlib import Path

from bin_util import make_coff_obj, make_elf, make_lib_archive, make_ne, make_pe

from rebrew.metadata.functions import save_metadata


def _mini(d: Path) -> None:
    tests = Path(__file__).resolve().parent
    for path in [d, d / "src", d / "a", d / "b", d / "pat"]:
        path.mkdir()
    for name in ["mini_pe.exe", "mini.elf", "mini.obj", "mini.lib"]:
        shutil.copyfile(tests / "fixtures" / name, d / name)
    shutil.copyfile(d / "mini.obj", d / "a/mini.obj")
    shutil.copyfile(d / "mini.obj", d / "b/mini.obj")
    shutil.copyfile(d / "mini_pe.exe", d / "copy.exe")
    code = (
        bytes.fromhex("55 8b ec 33 c0")
        + b"".join(bytes([0x83, 0xC0, i]) for i in range(1, 24))
        + bytes.fromhex("5d c3")
    )
    obj = make_coff_obj(code, func_symbol="_example")
    (d / "long.obj").write_bytes(obj)
    (d / "long.lib").write_bytes(make_lib_archive([("long.obj", obj)]))
    (d / "long.exe").write_bytes(make_pe(code))
    (d / "tiny.ne").write_bytes(make_ne(segments=[(code, 0)]))
    shutil.copyfile(d / "tiny.ne", d / "copy.ne")
    (d / "resource.exe").write_bytes(make_pe(b"example fixture", section_name=".rsrc"))
    shutil.copyfile(d / "resource.exe", d / "resource2.exe")
    (d / "debug.exe").write_bytes(
        make_pe(code, codeview=b"RSDS" + bytes(range(16)) + bytes([1, 0, 0, 0]) + b"example.pdb\0")
    )
    (d / "inventory.json").write_text(
        json.dumps(
            [
                {"va": 0x401000, "size": 11, "name": "_func1"},
                {"va": 0x401010, "size": 10, "name": "_func2"},
            ]
        )
    )
    (d / "long.json").write_text(
        json.dumps([{"va": 0x401000, "size": len(code), "name": "_example"}])
    )
    config = '[project]\nname="Fixture"\ndefault_target="mini"\njobs=1\n'
    for name, binary, inventory, fmt in [
        ("mini", "mini_pe.exe", "inventory.json", "pe"),
        ("long", "long.exe", "long.json", "pe"),
        ("elf", "mini.elf", "inventory.json", "elf"),
    ]:
        config += f'\n[targets.{name}]\nbinary="{binary}"\nmodule="{name.upper()}"\narch="x86_32"\nformat="{fmt}"\nreversed_dir="src"\ninventory_file="{inventory}"\n'
    (d / "rebrew-project.toml").write_text(config)
    (d / "sample.dfm").write_bytes(
        b"TPF0" + bytes([5]) + b"TForm" + bytes([4]) + b"Main" + bytes(2)
    )


def _widget(d: Path) -> None:
    (d / "src").mkdir(parents=True)
    # Fixed synthetic ELF32 payload with RTTI, a vtable and a Qt4 metaobject.
    va = 0x401000
    payload = bytearray(176)
    payload[:3] = bytes.fromhex("31 c0 c3")
    struct.pack_into("<II", payload, 16, 0, va + 48)
    struct.pack_into("<III", payload, 28, 0, va + 16, va)
    payload[48:56] = b"6Widget\0"
    payload[56:63] = b"Widget\0"
    struct.pack_into("<IIII", payload, 64, 0, va + 56, va + 80, 0)
    struct.pack_into("<I", payload, 80, 6)
    elf = bytearray(make_elf(payload, image_base=0x400000, text_va=va))
    names = bytearray(1)
    table = bytearray(16)
    for name, offset, size, kind, section in [
        ("widget.cpp", 0, 0, 4, 0xFFF1),
        ("_ZN6Widget5valueEv", 0, 3, 2, 1),
        ("_ZTI6Widget", 16, 8, 17, 1),
        ("_ZTV6Widget", 28, 12, 17, 1),
        ("_ZTS6Widget", 48, 8, 17, 1),
        ("_ZN6Widget16staticMetaObjectE", 64, 16, 17, 1),
    ]:
        table += struct.pack(
            "<IIIBBH", len(names), va + offset if section == 1 else 0, size, kind, 0, section
        )
        names += name.encode() + b"\0"
    # Minimal DWARF4 unit with one named subprogram.
    abbrev = bytes.fromhex("01 11 01 03 08 00 00 02 2e 00 03 08 11 01 12 06 00 00 00")
    unit = (
        struct.pack("<HIB", 4, 0, 4)
        + b"\x01widget.cpp\0\x02value\0"
        + struct.pack("<II", va, 3)
        + b"\0"
    )
    original = struct.unpack_from("<I", elf, 32)[0]
    headers = bytearray(elf[original : original + 80])
    labels = bytearray(b"\0.text\0")
    sections = [
        (".strtab", 3, names, 0, 0, 0),
        (".symtab", 2, table, 2, 3, 16),
        (".debug_abbrev", 1, abbrev, 0, 0, 0),
        (".debug_info", 1, struct.pack("<I", len(unit)) + unit, 0, 0, 0),
        (".shstrtab", 3, labels, 0, 0, 0),
    ]
    for label, kind, contents, link, info, size in sections:
        index = len(labels)
        labels += label.encode() + b"\0"
        elf += bytes(-len(elf) % 4)
        headers += struct.pack(
            "<10I", index, kind, 0, 0, len(elf), len(contents), link, info, 4, size
        )
        elf += contents
    elf += bytes(-len(elf) % 4)
    struct.pack_into("<I", elf, 32, len(elf))
    struct.pack_into("<HH", elf, 48, 7, 6)
    (d / "widget.elf").write_bytes(elf + headers)
    (d / "rebrew-project.toml").write_text(
        '[project]\nname="Synthetic"\ndefault_target="widget"\njobs=1\n[targets.widget]\nbinary="widget.elf"\nmodule="WIDGET"\narch="x86_32"\nformat="elf"\nreversed_dir="src"\n'
    )
    (d / "src/widget.c").write_text(
        "// ADDRESS: WIDGET 0x00401000\nint value(void) { return 0; }\n"
    )
    entry = {
        ("WIDGET", va): {
            "file": "src/widget.c",
            "symbol": "_ZN6Widget5valueEv",
            "kind": "FUNCTION",
            "name": "value",
            "size": 3,
        }
    }
    save_metadata(d, entry)


def main() -> None:
    """Populate a new directory without replacing an existing project's files."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    root = parser.parse_args().destination.resolve()
    root.mkdir()
    _mini(root / "mini")
    _widget(root / "widget")
    _widget(root / "clean")


if __name__ == "__main__":
    main()

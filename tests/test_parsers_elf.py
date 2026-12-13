"""Integration tests for ELF .o parsing via a real gcc-compiled object file."""

import shutil
import subprocess
lazy from pathlib import Path

import pytest

from rebrew.matcher.parsers import (
    list_obj_symbols,
    parse_obj_relocs_full,
    parse_obj_symbol_and_relocs,
    parse_obj_symbol_bytes,
)

_CC = shutil.which("cc") or shutil.which("gcc")

pytestmark = pytest.mark.skipif(_CC is None, reason="no C compiler available")


def _compile(tmp_path: Path) -> Path:
    src = tmp_path / "sample.c"
    src.write_text(
        "int helper(int x) { return x + 1; }\nint caller(int y) { return helper(y) + 2; }\n",
        encoding="utf-8",
    )
    obj = tmp_path / "sample.o"
    subprocess.run([_CC, "-c", "-O0", "-o", str(obj), str(src)], check=True, capture_output=True)
    return obj


class TestElfObjParsing:
    @pytest.mark.parametrize("machine", ["I386", "M68K"])
    def test_short_relocation_cannot_hide_adjacent_opcodes(self, monkeypatch, machine) -> None:
        import types

        import lief

        from rebrew.matcher.parsers import _parse_elf_symbol_bytes

        section = types.SimpleNamespace(name=".text", content=b"12345678")
        symbol = types.SimpleNamespace(name="helper", section=section, value=0, size=8)
        reloc = types.SimpleNamespace(address=2, size=16, section=section)
        elf = types.SimpleNamespace(
            header=types.SimpleNamespace(machine_type=getattr(lief.ELF.ARCH, machine)),
            symbols=[symbol],
            relocations=[reloc],
        )
        monkeypatch.setattr(lief.ELF, "parse", lambda _: elf)
        assert _parse_elf_symbol_bytes("unused.o", "helper") == (None, None)

    @pytest.mark.parametrize("bad_size", [0, 12.9, True, float("nan")])
    def test_zero_or_corrupt_reloc_size_keeps_consumer_default_width(
        self, monkeypatch, bad_size: object
    ) -> None:
        """size 0 / non-int bits must not invent a 1-byte mask.

        Bare ``int(size)//8`` then ``max(..., 1)`` turned size 0 (unknown/NONE)
        and truncating floats (12.9 → 12 → 1 byte) into a one-byte slot, so
        scoring masked one byte of a 4-byte abs32 fixup. Typed records keep
        width 0 (consumer default) instead.
        """
        import types

        import lief

        from rebrew.compare.coff_reloc import CoffRelocRecord
        from rebrew.matcher.parsers import _parse_elf_symbol_bytes

        section = types.SimpleNamespace(name=".text", content=b"12345678")
        symbol = types.SimpleNamespace(name="helper", section=section, value=0, size=8)
        reloc = types.SimpleNamespace(
            address=2,
            size=bad_size,
            section=section,
            symbol=types.SimpleNamespace(name="ext"),
            r_info=lambda _cls: 6,
        )
        elf = types.SimpleNamespace(
            header=types.SimpleNamespace(
                machine_type=lief.ELF.ARCH.I386,
                identity_data=lief.ELF.Header.ELF_DATA.LSB,
            ),
            symbols=[symbol],
            relocations=[reloc],
        )
        monkeypatch.setattr(lief.ELF, "parse", lambda _: elf)
        records: list[CoffRelocRecord] = []
        code, offsets = _parse_elf_symbol_bytes("unused.o", "helper", records=records)
        assert code == b"12345678"
        assert offsets == {2: "ext"}
        assert records == [
            CoffRelocRecord(offset=2, type=6, symbol="ext", format="elf-i386", width=0)
        ]

    def test_untyped_assembly_function_ignores_local_labels(self, monkeypatch) -> None:
        import types

        import lief

        from rebrew.matcher.parsers import _parse_elf_symbol_bytes

        section = types.SimpleNamespace(name=".text", content=b"12345678")
        symbols = [
            types.SimpleNamespace(
                name=name,
                section=section,
                value=value,
                size=0,
                type=lief.ELF.Symbol.TYPE.NOTYPE,
                binding=binding,
            )
            for name, value, binding in [
                ("_helper", 0, lief.ELF.Symbol.BINDING.GLOBAL),
                ("Lpool", 2, lief.ELF.Symbol.BINDING.LOCAL),
                ("_next", 6, lief.ELF.Symbol.BINDING.GLOBAL),
            ]
        ]
        elf = types.SimpleNamespace(
            header=types.SimpleNamespace(machine_type=lief.ELF.ARCH.SH),
            symbols=symbols,
            relocations=[],
        )
        monkeypatch.setattr(lief.ELF, "parse", lambda _: elf)
        assert _parse_elf_symbol_bytes("unused.o", "helper") == (b"123456", {})

    def test_mos_objects_cannot_use_four_byte_relocation_masks(self, tmp_path: Path) -> None:
        from rebrew.library.gen_flirt_pat import parse_elf_obj

        obj = _compile(tmp_path)
        data = bytearray(obj.read_bytes())
        data[18:20] = (6502).to_bytes(2, "little")
        obj.write_bytes(data)
        with pytest.warns(RuntimeWarning, match="6502"):
            assert parse_obj_symbol_bytes(obj, "helper") == (None, None)
        assert list(parse_elf_obj(bytes(data))) == []

    @pytest.mark.parametrize("thumb", [False, True])
    def test_sized_arm_functions_preserve_tail_bytes(self, monkeypatch, thumb) -> None:
        import types

        import lief

        from rebrew.matcher.parsers import _parse_elf_symbol_bytes

        section = types.SimpleNamespace(name=".text", content=b"\x01\x02\x00\x00")
        symbol = types.SimpleNamespace(
            name="helper",
            section=section,
            value=int(thumb),
            size=4,
            type=lief.ELF.Symbol.TYPE.FUNC,
        )
        elf = types.SimpleNamespace(
            header=types.SimpleNamespace(machine_type=lief.ELF.ARCH.ARM),
            symbols=[symbol],
            relocations=[],
        )
        monkeypatch.setattr(lief.ELF, "parse", lambda _: elf)
        assert _parse_elf_symbol_bytes("unused.o", "helper") == (bytes(section.content), {})

    def test_exact_symbol_wins_over_underscore_alias(self, tmp_path: Path) -> None:
        source = tmp_path / "aliases.c"
        source.write_text("int helper(void) { return 1; }\nint _helper(void) { return 2; }\n")
        obj = tmp_path / "aliases.o"
        subprocess.run([_CC, "-c", "-o", str(obj), str(source)], check=True, capture_output=True)
        bare, _ = parse_obj_symbol_bytes(obj, "helper")
        prefixed, _ = parse_obj_symbol_bytes(obj, "_helper")
        assert bare and prefixed and bare != prefixed

    def test_combined_parser_preserves_non_coff_objects(self, tmp_path: Path) -> None:
        obj = _compile(tmp_path)
        code, relocs = parse_obj_symbol_bytes(obj, "caller")
        full_code, full_relocs, typed = parse_obj_symbol_and_relocs(obj, "caller")
        assert full_code == code and full_relocs == relocs
        assert typed == []

    def test_symbol_bytes_extracted(self, tmp_path: Path) -> None:
        obj = _compile(tmp_path)
        code, relocs = parse_obj_symbol_bytes(str(obj), "helper")
        caller_code, _ = parse_obj_symbol_bytes(str(obj), "caller")
        assert code is not None and len(code) > 0
        # A parser returning caller's bytes for helper (symbol swap)
        # passed the old ``len(code) > 0`` check.
        assert code != caller_code
        assert code[-1:] == b"\xc3"  # helper ends in ``ret``
        # helper makes no calls, so no relocations expected.
        assert relocs == {}

    def test_caller_has_call_reloc(self, tmp_path: Path) -> None:
        obj = _compile(tmp_path)
        code, relocs = parse_obj_symbol_bytes(str(obj), "caller")
        helper_code, _ = parse_obj_symbol_bytes(str(obj), "helper")
        assert code is not None and len(code) > 0
        assert code != helper_code
        # caller() calls helper() → exactly one relocation, to helper.
        assert relocs is not None and set(relocs.values()) == {"helper"}

    def test_missing_symbol_returns_none(self, tmp_path: Path) -> None:
        obj = _compile(tmp_path)
        code, relocs = parse_obj_symbol_bytes(str(obj), "no_such_fn")
        assert code is None
        assert relocs is None

    def test_list_symbols(self, tmp_path: Path) -> None:
        obj = _compile(tmp_path)
        syms = list_obj_symbols(str(obj))
        assert "helper" in syms
        assert "caller" in syms

    def test_relocs_full_is_coff_only(self, tmp_path: Path) -> None:
        # parse_obj_relocs_full is COFF-only; ELF call relocs surface via the
        # reloc_offsets dict from parse_obj_symbol_bytes (see caller test).
        obj = _compile(tmp_path)
        assert parse_obj_relocs_full(str(obj), "caller") == []


def test_parse_elf_obj_takes_static_functions_on_request(tmp_path: Path) -> None:
    from rebrew.library.gen_flirt_pat import parse_elf_obj

    src = tmp_path / "statics.c"
    src.write_text(
        "static int hidden(int x) { return x * 3 + 7; }\n"
        "int shown(int y) { return hidden(y) - hidden(y + 1); }\n",
        encoding="utf-8",
    )
    obj = tmp_path / "statics.o"
    subprocess.run([_CC, "-c", "-O0", "-o", str(obj), str(src)], check=True, capture_output=True)
    data = obj.read_bytes()
    assert [f.name for f in parse_elf_obj(data)] == ["shown"]
    assert sorted(f.name for f in parse_elf_obj(data, include_local=True)) == [
        "hidden",
        "shown",
    ]


def test_arm_thumb_unsized_odd_st_value_uses_section_size(monkeypatch) -> None:
    """Thumb asm symbols (e.g. newlib memchr) have st_size=0 and st_value=1."""
    import types

    import lief

    from rebrew.matcher.parsers import (
        _build_parsed_elf,
        _extract_from_parsed_elf,
        _parse_elf_symbol_bytes,
    )

    body = bytes(range(160))
    section = types.SimpleNamespace(name=".text", content=body)
    sym = types.SimpleNamespace(
        name="memchr",
        section=section,
        value=1,  # Thumb bit 0 set
        size=0,
        type=lief.ELF.Symbol.TYPE.FUNC,
        binding=lief.ELF.Symbol.BINDING.GLOBAL,
    )
    elf = types.SimpleNamespace(
        header=types.SimpleNamespace(
            machine_type=lief.ELF.ARCH.ARM,
            identity_data=lief.ELF.Header.ELF_DATA.LSB,
        ),
        sections=[],
        symbols=[sym],
        relocations=[],
    )
    monkeypatch.setattr(lief.ELF, "parse", lambda _: elf)

    code, relocs = _parse_elf_symbol_bytes("memchr.o", "memchr")
    assert code == body
    assert relocs == {}

    parsed = _build_parsed_elf(elf, (0, 0, 0, 0), None)
    cached_code, cached_relocs, cached_records = _extract_from_parsed_elf(parsed, "memchr")
    assert cached_code == body
    assert cached_relocs == {}
    assert cached_records == []


def test_arm_elf_emits_typed_elf_arm_reloc_records() -> None:
    """ARM32 ELF relocations emit CoffRelocRecord(..., format='elf-arm') with raw rtype."""
    import types

    import lief

    from rebrew.matcher.parsers import (
        _build_parsed_elf,
        _extract_from_parsed_elf,
        _parse_elf_symbol_bytes,
    )

    body = b"\x00" * 16
    section = types.SimpleNamespace(name=".text", content=body)
    sym = types.SimpleNamespace(
        name="socketThread",
        section=section,
        value=1,
        size=16,
        type=lief.ELF.Symbol.TYPE.FUNC,
        binding=lief.ELF.Symbol.BINDING.GLOBAL,
    )
    relocs = [
        types.SimpleNamespace(
            section=section,
            address=4,
            symbol=types.SimpleNamespace(name="receiveThread"),
            size=32,
            type=47,  # R_ARM_THM_MOVW_ABS_NC
            r_info=lambda _cls: 47,
            addend=0,
        ),
        types.SimpleNamespace(
            section=section,
            address=8,
            symbol=types.SimpleNamespace(name="receiveThread"),
            size=32,
            type=48,  # R_ARM_THM_MOVT_ABS
            r_info=lambda _cls: 48,
            addend=0,
        ),
        types.SimpleNamespace(
            section=section,
            address=12,
            symbol=types.SimpleNamespace(name="g_table"),
            size=32,
            type=2,  # R_ARM_ABS32
            r_info=lambda _cls: 2,
            addend=0,
        ),
    ]
    elf = types.SimpleNamespace(
        header=types.SimpleNamespace(
            machine_type=lief.ELF.ARCH.ARM,
            identity_data=lief.ELF.Header.ELF_DATA.LSB,
        ),
        sections=[],
        symbols=[sym],
        relocations=relocs,
    )

    records: list = []
    code, offsets = _parse_elf_symbol_bytes("arm.o", "socketThread", elf=elf, records=records)
    assert code == body
    assert offsets == {4: "receiveThread", 8: "receiveThread", 12: "g_table"}
    assert [(r.offset, r.type, r.symbol, r.format) for r in records] == [
        (4, 47, "receiveThread", "elf-arm"),
        (8, 48, "receiveThread", "elf-arm"),
        (12, 2, "g_table", "elf-arm"),
    ]

    parsed = _build_parsed_elf(elf, (0, 0, 0, 0), None)
    c_code, c_offsets, c_records = _extract_from_parsed_elf(parsed, "socketThread")
    assert c_code == body
    assert c_offsets == offsets
    assert c_records == records


def test_elf_parse_cache_reuses_single_lief_parse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Multi-symbol extraction from one ELF .o calls lief.ELF.parse only once."""
    import lief

    obj = _compile(tmp_path)
    if obj.read_bytes()[:4] != b"\x7fELF":
        pytest.skip("host compiler does not produce ELF")
    real_parse = lief.ELF.parse
    calls = 0

    def counting_parse(path: object) -> object:
        nonlocal calls
        calls += 1
        return real_parse(path)

    monkeypatch.setattr(lief.ELF, "parse", counting_parse)
    code1, _, _ = parse_obj_symbol_and_relocs(obj, "helper")
    code2, _, _ = parse_obj_symbol_and_relocs(obj, "caller")
    assert code1 and code2 and code1 != code2
    assert calls == 1

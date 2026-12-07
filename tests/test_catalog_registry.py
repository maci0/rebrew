"""Tests for catalog/registry.py jump-table detection."""

import struct
from unittest.mock import patch

from rebrew.catalog.registry import (
    is_jump_table,
)


class TestIsJumpTable:
    def test_pointers_into_text(self) -> None:
        data = b"".join(struct.pack("<I", 0x1000 + i * 4) for i in range(4))
        assert is_jump_table(data, 0x1000, 0x1000) is True

    def test_long_table_reads_only_the_deciding_pair(self) -> None:
        pointer = struct.pack("<I", 0x1000)
        table = b"\x8b\xff" + pointer * 255 + bytes(4)
        with patch.object(struct, "unpack_from", wraps=struct.unpack_from) as decode:
            assert is_jump_table(table, 0x1000, 0x1000)
        assert sum(struct.calcsize(call.args[0]) for call in decode.call_args_list) <= 8
        assert not is_jump_table(pointer + bytes(4) + pointer * 254, 0x1000, 0x1000)

    def test_non_pointer_bytes(self) -> None:
        assert is_jump_table(b"\x01\x02\x03\x04\x05\x06\x07\x08", 0x1000, 0x1000) is False

    def test_pointer_width_follows_arch(self) -> None:
        """A 64-bit table is read at 8-byte stride, not mis-strided as 4."""
        data = b"".join(struct.pack("<Q", 0x1000 + i * 8) for i in range(4))
        assert is_jump_table(data, 0x1000, 0x1000, arch="x86_64") is True
        # Read 4 bytes at a time the low dwords still land in .text, so the
        # old 4-byte path accepted this too; the reverse is the real trap.
        assert is_jump_table(data, 0x1000, 0x1000, arch="x86_32") is False

    def test_byte_order_follows_arch(self) -> None:
        """MIPS is big-endian, so a big-endian table is the one that matches."""
        data = b"".join(struct.pack(">I", 0x1000 + i * 4) for i in range(4))
        assert is_jump_table(data, 0x1000, 0x1000, arch="mips32") is True
        assert is_jump_table(data, 0x1000, 0x1000, arch="x86_32") is False

    def test_image_endian_overrides_arch_default(self) -> None:
        """A little-endian MIPS build (PlayStation) reads little-endian.

        The arch default says big-endian; the image header says otherwise and
        wins, the way it does for the instruction stream.
        """
        data = b"".join(struct.pack("<I", 0x1000 + i * 4) for i in range(4))
        assert is_jump_table(data, 0x1000, 0x1000, arch="mips32", endian="little") is True
        # The same bytes under the arch default are not a table.
        assert is_jump_table(data, 0x1000, 0x1000, arch="mips32") is False

    def test_hotpatch_prefix_before_32bit_table(self) -> None:
        """``mov edi, edi`` before a 32-bit pointer pair is still a jump table.

        The two-byte hotpatch makes the slice length 2 mod 4. Rejecting any
        slice whose length is not a multiple of the pointer width dropped the
        table before the prefix skip ran.
        """
        pointers = b"".join(struct.pack("<I", 0x1000 + i * 4) for i in range(2))
        assert is_jump_table(b"\x8b\xff" + pointers, 0x1000, 0x1000) is True

    def test_one_nop_does_not_align_a_table(self) -> None:
        """A single NOP leaves the pointer slots off a 4-byte boundary."""
        pointers = b"".join(struct.pack("<I", 0x1000 + i * 4) for i in range(2))
        assert is_jump_table(b"\x90" + pointers, 0x1000, 0x1000) is False

    def test_big_endian_image_header_on_little_endian_arch(self) -> None:
        """A BE image of a normally-LE arch reads big-endian, not reversed."""
        data = b"".join(struct.pack(">I", 0x1000 + i * 4) for i in range(4))
        assert is_jump_table(data, 0x1000, 0x1000, arch="x86_32", endian="big") is True
        assert is_jump_table(data, 0x1000, 0x1000, arch="x86_32") is False

"""The compiler an ELF file names itself: the ident strings of its ``.comment`` section."""

from __future__ import annotations

import re
import struct

lazy from .tables import ToolchainInfo

_GCC = re.compile(r"^GCC: \(.*?\)+ (\d+(?:\.\w+)*(?:-\w+)?)")
_CLANG = re.compile(r"\bclang version (\d+(?:\.\d+)*)")
#: What libstdc++ has since GCC 5: the new string ABI, and the symbol versions from 5.1 on.
_LIBSTDCXX_5 = re.compile(rb"__cxx11|GLIBCXX_3\.4\.(?:2[1-9]|[3-9]\d)(?!\d)")
#: The most ident strings the evidence lists; a file linked from many parts has one per compiler.
_MAX_IDENTS = 5
#: The file is untrusted: how much of the section is read, and the longest ident string.
_MAX_COMMENT = 1 << 16
_MAX_IDENT_CHARS = 256


def elf_idents(raw: bytes) -> list[str]:
    """The distinct printable strings of ``.comment`` in file order; empty without a readable one."""
    if not raw.startswith(b"\x7fELF") or raw[4:5] not in (b"\1", b"\2"):
        return []
    end, wide = ">" if raw[5:6] == b"\2" else "<", raw[4] == 2
    try:
        (table,) = struct.unpack_from(end + ("Q" if wide else "I"), raw, 40 if wide else 32)
        step, count, names = struct.unpack_from(end + "3H", raw, 58 if wide else 46)

        def section(index: int) -> tuple[int, int, int]:
            entry = table + index * step
            (name,) = struct.unpack_from(end + "I", raw, entry)
            offset, size = struct.unpack_from(
                end + ("2Q" if wide else "2I"), raw, entry + (24 if wide else 16)
            )
            return name, offset, min(size, _MAX_COMMENT)

        labels = section(names)[1]
        body = b""
        for index in range(count):
            name, offset, size = section(index)
            if raw.startswith(b".comment\0", labels + name):
                body = raw[offset : offset + size]
                break
    except struct.error, OverflowError:
        return []
    texts = [part.decode("latin-1").strip() for part in body.split(b"\0")]
    return list(
        dict.fromkeys(
            text
            for text in texts
            if 0 < len(text) <= _MAX_IDENT_CHARS and text.isascii() and text.isprintable()
        )
    )


def _order(version: str) -> tuple[int, ...]:
    """A version as numbers, to compare: "13-win32" is before "13.2.0"."""
    return tuple(int(part) for part in re.findall(r"\d+", version.partition("-")[0]))


def detect_with_comment(raw: bytes) -> ToolchainInfo | None:
    """The compiler the ELF file *raw* names, ``None`` when it names neither GCC nor Clang.

    A program built with Clang names GCC too: the startup files of the C library come from GCC.
    So does one of another compiler ("rustc version 1.75.0"), which lowers the confidence.
    """
    idents = elf_idents(raw)
    clang = [found[1] for text in idents if (found := _CLANG.search(text))]
    gcc = [found[1] for text in idents if (found := _GCC.match(text))]
    if not clang and not gcc:
        return None
    compilers = [text for text in idents if _GCC.match(text) or " version " in text]
    info = ToolchainInfo(
        family="clang" if clang else "gcc",
        version_hint=f"{'Clang' if clang else 'GCC'} {max(clang or gcc, key=_order)}",
        confidence="high" if len(compilers) == 1 else "medium",
        detected_by="comment",
    )
    for text in idents[:_MAX_IDENTS]:
        info.add(f".comment: {text.replace('GCC: (GNU) ', 'GCC ').replace('GCC: ', 'GCC ')}")
    return info


def raise_to_libstdcxx(info: ToolchainInfo, raw: bytes) -> None:
    """Drop a GCC version of *info* that is older than the libstdc++ names in *raw*.

    Detect It Easy reads "GCC 3.x" from GCC_3.0, a symbol version of libgcc that every C++ program needs.
    """
    version = re.match(r"GCC (?:\(.*\) )?(\d+)", info.version_hint)
    if info.family != "gcc" or not version or int(version[1]) >= 5 or not _LIBSTDCXX_5.search(raw):
        return
    info.version_hint = "GCC 5 or later"
    info.evidence = [
        text for text in info.evidence if not text.startswith("Detect It Easy: compiler ")
    ]
    info.add("libstdc++ names of GCC 5 or later")

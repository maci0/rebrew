"""Placement rules of CL 12 and LINK 6 for x86 COFF objects.

CL keeps the file-scope names of a unit in 1024 hash buckets and writes its symbol table from the
highest bucket down. LINK places COMMON variables in the reverse of all symbol tables, so their
addresses ascend with the bucket inside one unit.
"""

from __future__ import annotations

import bisect
lazy from collections.abc import Sequence

BUCKETS = 1024
_MAX_COMMON_ALIGNMENT = 32


def name_bucket(name: str) -> int:
    """Return the hash bucket of a C name, without the linker's leading underscore."""
    value = 0
    for char in name.encode("latin-1", "replace"):
        value = ((value >> 4) + value * 4 + char) & 0xFFFFFFFF
    return ((value >> 16) ^ value) & (BUCKETS - 1)


def align_up(address: int, alignment: int) -> int:
    """Round *address* up to a power of two."""
    return (address + alignment - 1) & -alignment


def common_alignment(size: int) -> int:
    """LINK aligns a COMMON variable to its size rounded up to a power of two, at most 32."""
    return min(_MAX_COMMON_ALIGNMENT, 1 << max(0, size - 1).bit_length())


def section_alignment(flags: int) -> int:
    """Alignment in the characteristics of a COFF section; 16 when the field is empty."""
    field = flags >> 20 & 15
    return 1 << field - 1 if field else 16


def ascending_lengths(keys: Sequence[int]) -> list[int]:
    """Return, for every prefix of *keys*, the length of its longest non-decreasing subsequence."""
    tails: list[int] = []
    result: list[int] = []
    for key in keys:
        place = bisect.bisect_right(tails, key)
        tails[place : place + 1] = [key]
        result.append(len(tails))
    return result


def common_boundary(addresses: Sequence[int], users: Sequence[int]) -> int | None:
    """Find the first COMMON variable among the variables without an initial value.

    *addresses* ascend; *users* holds the address of the first function that uses each variable.
    ``.bss`` follows the order of the objects and COMMON its reverse, so the users ascend up to
    the boundary and descend behind it. The library's own ``.bss`` stands between the two, which
    settles the last variables in doubt: the boundary is at the largest distance.
    """
    count = len(addresses)
    if count < 3:
        return None
    up = ascending_lengths(users)
    down = ascending_lengths(users[::-1])[::-1]
    fit = [up[index - 1] + down[index] for index in range(1, count)]
    best = max(fit)
    places = [index + 1 for index, value in enumerate(fit) if value >= best - 1]
    chosen = max(places, key=lambda index: (addresses[index] - addresses[index - 1], -index))
    return addresses[chosen]


def ascending(keys: Sequence[int]) -> list[int]:
    """Return the indexes of a longest non-decreasing subsequence of *keys*.

    Among equally long ones the result is fixed by the input, so repeated runs agree.
    """
    tails: list[int] = []
    last: list[int] = []
    previous: list[int] = []
    for index, key in enumerate(keys):
        place = bisect.bisect_right(tails, key)
        tails[place : place + 1] = [key]
        last[place : place + 1] = [index]
        previous.append(last[place - 1] if place else -1)
    result: list[int] = []
    index = last[-1] if last else -1
    while index >= 0:
        result.append(index)
        index = previous[index]
    result.reverse()
    return result

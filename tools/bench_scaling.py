"""Compare synthetic scaling workloads against a source archive using fresh Linux workers."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
lazy import argparse
lazy import gc
lazy import json
lazy import logging
lazy import math
lazy import os
lazy import platform
lazy import resource
lazy import statistics
lazy import subprocess
lazy import tempfile
lazy import time
lazy import tracemalloc
lazy from collections.abc import Callable
lazy from types import FrameType

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
lazy from tools.bench_hotpaths import refuse_optimized_mode, refuse_uncounted_saving_run

BUILD_MODE = "optimized" if sys.flags.optimize else "standard"
#: Young-generation GC threshold the ``rebrew`` CLI sets before a command
#: (``_GC_YOUNG_THRESHOLD`` in ``rebrew.app.main``). At CPython's default
#: (2000), collections over the growing live heap made 1e4-1e5 rows look
#: superlinear in workloads the CLI runs linearly.
CLI_GC_YOUNG_THRESHOLD = 20_000

# Maximum decimal exponent per case, including setup and instrumented runs.
CASES = {
    "preview": ("verified functions after as many inventory starts", 3),
    "stale": ("unverified functions after as many inventory starts", 3),
    "embedded": ("embedded extents crossing as many claims", 3),
    "linked": ("embedded extents checked against a raw link", 3),
    "replay": ("already merged tails on one head", 3),
    "merge": ("tails merged into one head", 3),
    "nested": ("functions after as many nested sections and labels", 3),
    "retire": ("retired starts behind as many retained rows", 3),
    "bss": ("logical BSS bytes", 11),
    "data": ("logical data bytes", 11),
    "overlap": ("overlapping symbols and file ranges per side", 3),
    "json": ("ASCII payload bytes", 8),
    "aliases": ("shared header declarations with typedef parameters", 5),
    "linkage": ("same-file linkage declarations", 4),
    "contracts": ("header declarations across translation units", 5),
    "hot": ("cache-hot bytes compared", 11),
    "early": ("image bytes, first byte differs", 8),
    "late": ("image bytes, last byte differs", 8),
    "grid": ("bytes", 6),
    "document": ("bytes", 6),
    "snapshot": ("bytes", 6),
    "missing": ("functions", 4),
    "conflict": ("functions", 3),
    "aligned": ("functions", 4),
    "rename": ("callers", 3),
    "globals": ("functions", 4),
    "calls": ("functions", 4),
    "decorated": ("symbols", 3),
    "direct": ("symbols", 3),
}


def nested_grid_workload(
    n: int, root: Path, *, count: int | None = None
) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Place n functions after nested labels and sections ending before the first function."""
    import msgspec

    from rebrew.catalog.grid import build_coverage_data
    from rebrew.formats.binary_model import BinaryInfo, SectionInfo
    from rebrew.metadata.bindings import SourceBinding

    base = 0x401000
    count = n if count is None else count
    # A 65-byte gap exceeds the automatic tail threshold. The outer
    # data label must survive the inner labels for each gap to be absorbed.
    length = count + n * 66
    sections = {".text": SectionInfo(".text", base, length, 0, length)}
    labels = [{"va": base, "size": length}]
    for i in range(1, count):
        name = f".inner{i}"
        sections[name] = SectionInfo(name, base + i, 1, 0, 1)
        labels.append({"va": base + i, "size": 1})
    (root / "ghidra_data_labels.json").write_bytes(msgspec.json.encode(labels))
    image = BinaryInfo(root / "sample", "PE", sections=sections, _data=bytes(length))
    entries = [
        SourceBinding(
            va=base + count + i * 66, size=1, name=f"f{i}", kind="FUNCTION", status="STUB"
        )
        for i in range(n)
    ]

    def run() -> Any:
        return build_coverage_data(entries, [], length, src_dir=root, bin_info=image)

    def validate(result: Any) -> None:
        assert result["summary"]["totalFunctions"] == n
        assert result["summary"]["coveredBytes"] == length
        assert len(result["sections"]) == count
        cells = {
            cell["functions"][0]: cell
            for cell in result["sections"][".text"]["cells"]
            if cell["functions"]
        }
        for entry in entries:
            va = f"0x{entry.va:08x}"
            offset = entry.va - base
            row = result["functions"][va]
            assert row["size"] == entry.size and row["fileOffset"] == offset
            assert (cells[va]["start"], cells[va]["end"]) == (offset, offset + 66)

    return run, validate


def _merges(n: int, root: Path, *, replay: bool) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Preview a chain with one growing head, or replay it against its saved evidence."""
    import msgspec
    from bin_util import make_pe

    from rebrew.catalog.inventory import repair_inventory_extents
    from rebrew.config import ProjectConfig

    src = root / "src"
    src.mkdir()
    binary = root / "sample.exe"
    binary.write_bytes(make_pe(bytes(n + 1)))
    cfg = ProjectConfig(root=root, reversed_dir=src, module="GAME", target_binary=binary)
    base = 0x401000
    pairs = [(base, base + i) for i in range(1, n + 1)]
    if replay:
        history = [{"merged": {"va": tail, "size": 1}} for _, tail in pairs]
        rows = [{"va": base, "size": n + 1, "extent_history": history}]
    else:
        rows = [{"va": base + i, "size": 1} for i in range(n + 1)]
    (src / "function_structure.json").write_bytes(msgspec.json.encode(rows))

    def run() -> Any:
        return repair_inventory_extents(cfg, {}, reason="one extent", merges=pairs, dry_run=True)

    def validate(report: Any) -> None:
        assert report["changed"] != replay and report["dry_run"]
        assert len(report["merges"]) == n
        for i, item in enumerate(report["merges"], 1):
            assert item["tail"] == f"0x{base + i:x}"
            assert item["new_size"] == (n + 1 if replay else i + 1)
            assert item.get("already_applied", False) == replay

    return run, validate


def embedded_workload(
    n: int, root: Path, *, claims: int | None = None, linked: bool = False
) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Overlap n embedded objects across alternating one-byte function claims."""
    from bin_util import make_pe

    from rebrew.config import ProjectConfig
    from rebrew.metadata.data import save_data_metadata
    from rebrew.status.collect import collect_status

    count = n if claims is None else claims
    base = 0x401000
    size = n + 2 * count
    src = root / "src"
    src.mkdir()
    binary = root / "sample.exe"
    binary.write_bytes(make_pe(bytes(size)))
    cfg = ProjectConfig(root=root, reversed_dir=src, module="GAME", target_binary=binary)
    if linked:
        cfg.raw_link = root / "built.exe"
        cfg.raw_link.write_bytes(binary.read_bytes())
    save_data_metadata(
        cfg.metadata_dir,
        {
            ("GAME", base + i): {"section": ".text", "storage_kind": "span", "size": size - i}
            for i in range(n)
        },
        expected_hash=None,
    )
    rows = {base + n + 2 * i: {"status": "EXACT", "size": "1"} for i in range(count)}

    def validate(report: Any) -> None:
        assert report.embedded_data_bytes == size - count
        assert report.embedded_data_matched_bytes == (size - count if linked else 0)
        assert report.matched_bytes == count

    return lambda: collect_status(cfg, data=([], rows, {})), validate


def _coverage(case: str, n: int) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    from rebrew.catalog.grid import build_coverage_data
    from rebrew.coverage.toml import coverage_document, snapshot_from_document
    from rebrew.formats.binary_model import BinaryInfo, SectionInfo

    path = Path("sample")
    section = SectionInfo(".rdata", 0x402000, n, 0, n)
    image = BinaryInfo(path, "PE", sections={section.name: section}, _data=bytes(n))

    def grid() -> dict[str, Any]:
        return build_coverage_data([], [], 0, bin_info=image)

    def snapshot() -> Any:
        return snapshot_from_document(path, coverage_document("sample", grid()), "sample")

    def validate(result: Any) -> None:
        if case == "snapshot":
            cells = result.sections[section.name].cells
            assert len(cells) == (n + 15) // 16
            for i, cell in enumerate(cells):
                assert (cell.start, cell.end, cell.span, cell.state, cell.functions) == (
                    i * 16,
                    min(n, i * 16 + 16),
                    1,
                    "none",
                    (),
                )
        else:
            rows = result["sections"][section.name]["cells"]
            assert len(rows) == (n + 15) // 16
            for i, row in enumerate(rows):
                assert row["start"] == i * 16 and row["end"] == min(n, i * 16 + 16)
                assert row["span"] == 1 and row["state"] == "none" and row["functions"] == []

    if case == "document":
        data = grid()
        return lambda: coverage_document("sample", data), validate
    return (grid if case == "grid" else snapshot), validate


def _bindings(case: str, n: int, root: Path) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    from rebrew.metadata.bindings import source_bindings

    path = root / "sample.c"
    base = 0x401000
    rows = {
        ("TL", base + i): {
            "file": path.name,
            "kind": "FUNCTION",
            "name": f"f{i}" if case == "aligned" else f"missing{i}",
        }
        for i in range(n)
    }
    text = "".join(
        (f"/* ADDRESS: TL 0x{base + i:x} */\n" if case == "conflict" else "")
        + f"int f{i}(void) {{ return {i}; }}\n"
        for i in reversed(range(n))
    )

    def run() -> Any:
        return source_bindings(
            text,
            path,
            "TL",
            None,
            root,
            project_root=root,
            function_entries=rows,
            data_entries={},
            preloaded_data_rows=[],
            with_prototypes=case != "conflict",
        )

    def validate(result: Any) -> None:
        if case == "conflict":
            assert result == []
        else:
            assert len(result) == n
            assert {r.va for r in result} == set(range(base, base + n))
            for row in result:
                assert row.name == rows["TL", row.va]["name"]
                assert bool(row.prototype) == (case == "aligned")

    return run, validate


def _references(case: str, n: int) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    from rebrew.source.c_rename import ParsedSource, function_reference_occurrences

    declarations = "".join(f"int g{i};\n" for i in range(n)) if case == "globals" else ""
    functions = "".join(f"int f{i}(void) {{ return target(); }}\n" for i in range(n))
    src = ParsedSource.parse(f"extern int target(void);\n{declarations}{functions}")
    first_call = 2 + (n if declarations else 0)

    def run() -> Any:
        return function_reference_occurrences(src, "target")

    def validate(result: Any) -> None:
        assert len(result) == n + 1 and result[0].line == 1
        for i, hit in enumerate(result[1:], first_call):
            assert hit.line == i and src.data[hit.start : hit.end] == b"target"

    return run, validate


def _rename(n: int, root: Path) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    from types import SimpleNamespace

    from rebrew.metadata.functions import save_metadata
    from rebrew.source.rename_ops import rename_function_everywhere

    cfg: Any = SimpleNamespace(reversed_dir=root, metadata_dir=root)
    primary = root / "client.c"
    primary.write_text("int old_fn(void) { return 1; }", encoding="utf-8")
    server = root / "server.c"
    server.write_text("int old_fn(void) { return 2; }", encoding="utf-8")
    rows = {
        (module, 0x401000): {"name": "old_fn", "kind": "FUNCTION", "file": path.name}
        for module, path in [("TL", primary), ("SERVER", server)]
    }
    for i in range(n):
        name = f"caller{i}"
        path = root / f"{name}.c"
        path.write_text(
            f"extern int old_fn(void);\nint {name}(void) {{ return old_fn(); }}",
            encoding="utf-8",
        )
        rows["TL", 0x402000 + i] = {"name": name, "kind": "FUNCTION", "file": path.name}
    # Other translation units in the same store have no references to rename.
    for i in range(20 * n):
        rows["TL", 0x500000 + i] = {"name": f"other{i}", "kind": "FUNCTION", "file": "other.c"}
    (root / "other.c").write_text("/* no references */", encoding="utf-8")
    save_metadata(root, rows)

    def run() -> int:
        return rename_function_everywhere(cfg, primary, "old_fn", "_old_fn", "new_fn", dry_run=True)

    def validate(result: int) -> None:
        assert result == n + 1
        assert "old_fn" in primary.read_text() and "old_fn" in server.read_text()

    return run, validate


def _objects(case: str, n: int, root: Path) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    from types import SimpleNamespace

    from bin_util import make_coff_obj

    from rebrew.compiler.compile import compile_and_compare

    cfg: Any = SimpleNamespace(target_binary=root / "absent")
    obj = root / "sample.obj"
    body = b"\x55\x8b\xec\xc3"
    names = [f"@f{i}@4" for i in range(n)]
    obj.write_bytes(
        make_coff_obj(
            body * n,
            func_symbol=names[0],
            extra_funcs=[(name, i * len(body)) for i, name in enumerate(names) if i],
        )
    )
    # Fix the mtime outside the parser's recent-write window for every sample.
    os.utime(obj, (1, 1))
    if case == "decorated":
        names = [f"_f{i}" for i in range(n)]

    def run() -> list[str]:
        return [
            compile_and_compare(cfg, "sample.c", name, body, "", _precompiled_obj=str(obj)).status
            for name in names
        ]

    def validate(result: list[str]) -> None:
        assert result == ["EXACT"] * n

    return run, validate


def preview_workload(
    n: int, root: Path, *, retained: int | None = None, verified: bool = True
) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Preview n functions after a long owner and many expired inventory starts."""
    import hashlib

    import msgspec
    from bin_util import make_pe

    from rebrew.catalog.inventory import preview_verified_extents
    from rebrew.config import ProjectConfig
    from rebrew.metadata.functions import save_metadata

    count = n if retained is None else retained
    src = root / "src"
    src.mkdir()
    binary = root / "sample.exe"
    binary.write_bytes(make_pe(b"A" * (count + n)))
    cfg = ProjectConfig(root=root, reversed_dir=src, module="GAME", target_binary=binary)
    base = 0x401000
    rows = [{"va": base, "size": count + n}]
    rows.extend({"va": base + i, "size": 1} for i in range(1, count))
    (src / "function_structure.json").write_bytes(msgspec.json.encode(rows))
    row: dict[str, Any] = {"status": "EXACT", "size": 1, "kind": "FUNCTION"}
    if verified:
        row["verification"] = {
            "status": "EXACT",
            "reference_size": "1",
            "reference_hash": hashlib.sha256(b"A").hexdigest(),
        }
    save_metadata(
        cfg.metadata_dir,
        {("GAME", base + count + i): row.copy() for i in range(n)},
        expected_hash=None,
    )

    def validate(report: Any) -> None:
        assert report["total"] == len(report["items"]) == n
        for i, item in enumerate(report["items"]):
            address = f"0x{base + count + i:x}"
            assert item["va"] == address
            if verified:
                assert item["updates"] == {address: 1, f"0x{base:x}": count + i}
                assert item["state"] == ("candidate" if i == n - 1 else "review-trailing-code")
            else:
                assert item == {"va": address, "state": "unverified", "size": 1}

    return lambda: preview_verified_extents(cfg), validate


def retirement_workload(
    n: int, root: Path, *, retained: int | None = None
) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Preview n retirements inside a single long owner behind expired spans."""
    import msgspec

    from rebrew.catalog.inventory import repair_inventory_extents
    from rebrew.config import ProjectConfig

    count = n if retained is None else retained
    src = root / "src"
    src.mkdir()
    binary = Path(__file__).resolve().parents[1] / "tests/fixtures/mini_pe.exe"
    cfg = ProjectConfig(root=root, reversed_dir=src, module="GAME", target_binary=binary)
    base = 1 << 32
    retired = list(range(base + count, base + count + n))
    rows = [{"va": base, "size": count + n}]
    rows.extend({"va": va, "size": 1} for va in range(base + 1, base + count + n))
    (src / "function_structure.json").write_bytes(msgspec.json.encode(rows))

    def run() -> Any:
        return repair_inventory_extents(cfg, {}, reason="interior", retire=retired, dry_run=True)

    def validate(report: Any) -> None:
        assert report["changed"] and report["dry_run"] and not report["measurements_changed"]
        for item, va in zip(report["retirements"], retired, strict=True):
            assert item["row"] == {"va": va, "size": 1}
            assert item["va"] == f"0x{va:x}"

    return run, validate


def _overlap(n: int) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Intersect two internally overlapping unions with n squared intersecting pairs."""
    from rebrew.status.collect import data_byte_coverage

    spans = [(i, i + 2 * n) for i in range(n)]
    ranges = [(n + i, 3 * n + i) for i in reversed(range(n))]

    def validate(result: Any) -> None:
        assert result == (2 * n - 1, 3 * n - 1)

    return lambda: data_byte_coverage(spans, ranges), validate


def _sparse(case: str, n: int) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Count logical bytes in a 64-bit section via roughly sqrt(n) sparse objects."""
    base = 1 << 32
    stride = math.isqrt(n)
    width = max(1, stride // 2)
    offsets = range(0, n, stride)
    whole, tail = divmod(n, stride)
    covered = whole * width + min(tail, width)

    if case == "data":
        from rebrew.status.collect import data_byte_coverage

        # Include an interior view for each extent to test union accounting.
        spans = [
            (base + offset + delta, base + offset + width)
            for offset in reversed(offsets)
            for delta in (0, width // 2)
        ]
        ranges = [(base, base + n)]

        def validate_data(result: Any) -> None:
            assert result == (covered, n)

        return lambda: data_byte_coverage(spans, ranges), validate_data

    from rebrew.data.scan import GlobalEntry, ScanResult, verify_bss_layout

    scan = ScanResult(
        globals={
            str(i): GlobalEntry(name=str(i), va=base + i, annotated=True, size=width)
            for i in reversed(offsets)
        }
    )
    sections = {".bss": {"va": base, "size": n}}

    def validate_bss(report: Any) -> None:
        assert (report.bss_va, report.bss_size, report.coverage_bytes) == (base, n, covered)
        for i, entry in zip(offsets, report.known_entries, strict=True):
            assert (entry.va, entry.name, entry.size_hint, entry.source_file) == (
                base + i,
                str(i),
                width,
                "",
            )
        # Only interior gaps of at least four bytes are reported.
        holes = offsets[:-1] if stride - width >= 4 else range(0)
        for i, gap in zip(holes, report.gaps, strict=True):
            assert (gap.offset, gap.size, gap.before, gap.after) == (
                base + i + width,
                stride - width,
                str(i),
                str(i + stride),
            )

    return lambda: verify_bss_layout(scan, sections), validate_bss


_HOT_BLOCK = 128 * 1024


def _hot(n: int) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Compare n cumulative bytes using two distinct equal buffers reused in cache."""
    from rebrew.binary.gate import compare_bytes

    def pair(size: int) -> tuple[bytes, bytes]:
        pattern = bytes(range(256))
        left = (pattern * ((size + 255) // 256))[:size]
        # A bytearray round trip can return the interned singleton at size 1.
        right = b"".join((left, b""))
        assert left is not right and len(left) == size and left == right
        return left, right

    size = min(_HOT_BLOCK, n)
    count, remainder = divmod(n, size)
    left, right = pair(size)
    tail = pair(remainder) if remainder else None
    expected = {"match": True, "first_diff": None}

    def run() -> int:
        # Reduce exact results in place to avoid retaining a dict per block.
        compared = 0
        for _ in range(count):
            if compare_bytes(left, right) == expected:
                compared += size
        if tail and compare_bytes(*tail) == expected:
            compared += remainder
        return compared

    def validate(result: int) -> None:
        assert result == n

    return run, validate


def _drift(case: str, n: int) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Find a single differing byte in an otherwise identical image."""
    from rebrew.binary.gate import compare_bytes

    offset = 0 if case == "early" else n - 1
    image = b"x" * n
    changed = image[:offset] + b"y" + image[offset + 1 :]

    def validate(result: Any) -> None:
        assert result == {"match": False, "first_diff": offset}

    return lambda: compare_bytes(image, changed), validate


def _json_output(n: int) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Count UTF-8 bytes without retaining the output or measuring disk speed."""
    import io
    from contextlib import redirect_stdout
    from typing import override

    from rebrew.cli import json_print

    class Sink(io.BytesIO):
        count = 0

        @override
        def write(self, data: Any, /) -> int:
            self.count += len(data)
            return len(data)

    whole, tail = divmod(n, 100)
    rows = ["x" * 100] * whole
    if tail:
        rows.append("x" * tail)
    data = {"rows": rows}
    expected = len(b'{"rows":[]}') + n + 3 * len(rows)
    sink = Sink()
    stream = io.TextIOWrapper(sink, encoding="utf-8", newline="\n")

    def run() -> int:
        sink.count = 0
        with redirect_stdout(stream):
            json_print(data)
            stream.flush()
        return sink.count

    def validate(count: int) -> None:
        if count != expected:
            raise ValueError(f"expected {expected} JSON bytes, received {count}")

    return run, validate


def _linkage(n: int, root: Path) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Exercise the full no-conflict scan with static declarations before externs."""
    from rebrew.config import ProjectConfig
    from rebrew.metadata.functions import save_metadata
    from rebrew.source.contracts import audit_contracts

    src = root / "src"
    src.mkdir()
    cfg = ProjectConfig(root=root, reversed_dir=src, module="GAME")
    (src / "tu.c").write_text(
        "static int queue(int id);\n" * ((n + 1) // 2)
        + "extern int queue(int id);\n" * (n // 2)
        + "int anchor(void) { return 0; }\n"
    )
    row = {"name": "anchor", "symbol": "anchor", "file": "src/tu.c", "kind": "FUNCTION", "size": 8}
    save_metadata(cfg.metadata_dir, {("GAME", 4096): row})

    def validate(report: Any) -> None:
        assert not report["findings"] and not report["unknown"]
        assert len(report["sites"]) == n + 1
        assert sum(site["static"] for site in report["sites"]) == (n + 1) // 2

    return lambda: audit_contracts(cfg), validate


def _contracts(
    n: int, root: Path, *, aliases: bool
) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Expand n declarations from one header across independently compiled units."""
    from rebrew.config import ProjectConfig
    from rebrew.metadata.functions import save_metadata
    from rebrew.source.contracts import audit_contracts

    src = root / "src"
    src.mkdir()
    cfg = ProjectConfig(root=root, reversed_dir=src, module="GAME")
    units = 10 ** ((len(str(n)) - 1) // 2)
    symbols = n // units
    declarations = (
        f"typedef int T{i};\nint api{i}(T{i});\n" if aliases else f"int api{i}(int);\n"
        for i in range(symbols)
    )
    (src / "api.h").write_text("".join(declarations))
    rows = {}
    for i in range(units):
        path = src / f"tu{i}.c"
        path.write_text(f'#include "api.h"\nint f{i}(void) {{ return {i}; }}\n')
        rows["GAME", 4096 + 8 * i] = {
            "name": f"f{i}",
            "symbol": f"f{i}",
            "file": f"src/{path.name}",
            "kind": "FUNCTION",
            "size": 8,
        }
    save_metadata(cfg.metadata_dir, rows)

    def validate(report: Any) -> None:
        assert not report["findings"] and not report["unknown"] and not report["header_duplicates"]
        assert len(report["source_units"]) == units
        assert len(report["sites"]) == n + units
        if aliases:
            assert all(row["key"] == "int(int)" for row in report["sites"] if not row["definition"])
        assert sum(site["definition"] for site in report["sites"]) == units
        assert {site["name"] for site in report["sites"] if not site["definition"]} == {
            f"api{i}" for i in range(symbols)
        }

    return lambda: audit_contracts(cfg), validate


def _profile(run: Callable[[], Any]) -> dict[str, int]:
    """Fold deterministic Python call stacks by exclusive process CPU, including native callees."""
    stacks: dict[str, int] = {}
    active: list[str] = []
    clock = time.process_time_ns
    last = clock()

    def event(frame: FrameType, kind: str, _arg: Any) -> None:
        nonlocal last
        if kind not in ("call", "return"):
            return
        now = clock()
        if active:
            key = active[-1]
            stacks[key] = stacks.get(key, 0) + now - last
        if kind == "call":
            name = frame.f_code.co_qualname
            active.append(f"{active[-1]};{name}" if active else name)
        elif active:
            active.pop()
        last = clock()

    sys.setprofile(event)
    try:
        run()
    finally:
        sys.setprofile(None)
    top = dict(sorted(stacks.items(), key=lambda item: -item[1])[:40])
    if len(top) < len(stacks):
        top["other"] = sum(stacks.values()) - sum(top.values())
    return top


def workload(case: str, n: int, root: Path) -> tuple[Callable[[], Any], Callable[[Any], None]]:
    """Prepare one workload and its untimed result check in a fresh temporary directory."""
    if case == "nested":
        return nested_grid_workload(n, root)
    if case in ("merge", "replay"):
        return _merges(n, root, replay=case == "replay")
    if case in ("embedded", "linked"):
        return embedded_workload(n, root, linked=case == "linked")
    if case == "json":
        return _json_output(n)
    if case in ("preview", "stale"):
        return preview_workload(n, root, verified=case == "preview")
    if case == "retire":
        return retirement_workload(n, root)
    if case == "linkage":
        return _linkage(n, root)
    if case in {"aliases", "contracts"}:
        return _contracts(n, root, aliases=case == "aliases")
    if case == "overlap":
        return _overlap(n)
    if case in ("bss", "data"):
        return _sparse(case, n)
    if case in ("early", "late"):
        return _drift(case, n)
    if case == "hot":
        return _hot(n)
    if case in ("globals", "calls"):
        return _references(case, n)
    if case == "rename":
        return _rename(n, root)
    if case in ("direct", "decorated"):
        return _objects(case, n, root)
    if CASES[case][0] == "bytes":
        return _coverage(case, n)
    return _bindings(case, n, root)


def _measure(case: str, n: int, root: Path) -> dict[str, Any]:
    run, validate = workload(case, n, root)
    # Measure conflict handling independently of terminal speed.
    logging.getLogger("rebrew.metadata.bindings").setLevel(logging.ERROR)
    cpu, wall = time.process_time_ns, time.perf_counter_ns
    start = wall()
    result = run()
    first = wall() - start
    validate(result)
    del result
    samples: list[int] = []
    elapsed: list[int] = []
    usage = resource.getrusage
    children = usage(resource.RUSAGE_CHILDREN)
    before = usage(resource.RUSAGE_SELF)
    for _ in range(9):
        gc.collect()
        start = wall()
        t = cpu()
        result = run()
        samples.append(cpu() - t)
        elapsed.append(wall() - start)
        validate(result)
        del result
    after = usage(resource.RUSAGE_SELF)
    if usage(resource.RUSAGE_CHILDREN) != children:
        raise RuntimeError("scaling workloads must run in the measuring process")
    gc.collect()
    tracemalloc.start()
    result = run()
    live, peak = tracemalloc.get_traced_memory()
    blocks = len(tracemalloc.take_snapshot().traces)
    tracemalloc.stop()
    validate(result)
    del result
    return {
        "first_wall_ns": first,
        "cpu_ns": samples,
        "wall_ns": elapsed,
        # Darwin reports bytes, Linux reports KiB.
        "rss_kib": after.ru_maxrss // 1024 if sys.platform == "darwin" else after.ru_maxrss,
        "peak_bytes": peak,
        "live_bytes": live,
        "live_blocks": blocks,
        "minor_faults": after.ru_minflt - before.ru_minflt,
        "major_faults": after.ru_majflt - before.ru_majflt,
        "in_blocks": after.ru_inblock - before.ru_inblock,
        "out_blocks": after.ru_oublock - before.ru_oublock,
        "switches": after.ru_nvcsw + after.ru_nivcsw - before.ru_nvcsw - before.ru_nivcsw,
        "stacks_ns": _profile(run) if n == 10 ** CASES[case][1] else {},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", nargs=2)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--revision")
    parser.add_argument("--cases", nargs="+", choices=CASES, default=list(CASES))
    args = parser.parse_args()
    refuse_optimized_mode(parser, BUILD_MODE)
    refuse_uncounted_saving_run(parser, saving=True)
    if args.worker:
        case, size = args.worker
        if case not in CASES or size not in {str(10**k) for k in range(CASES[case][1] + 1)}:
            parser.error("worker requires a known workload and a supported power of ten")
        gc.set_threshold(CLI_GC_YOUNG_THRESHOLD, *gc.get_threshold()[1:])
        with tempfile.TemporaryDirectory() as directory:
            print(json.dumps(_measure(case, int(size), Path(directory))))
        return
    if not args.base or not args.revision:
        parser.error("pass --base <unpacked git archive> and --revision <baseline commit>")
    for source in (args.base, Path.cwd()):
        if not (source / "src/rebrew/__init__.py").is_file():
            parser.error(f"missing Rebrew source tree under {source}")
    candidate = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if subprocess.check_output(["git", "status", "--porcelain", "--", "src"]):
        candidate += " (modified sources)"
    results = []
    for case in args.cases:
        unit, limit = CASES[case]
        for exponent in range(limit + 1):
            n = 10**exponent
            row: dict[str, Any] = {"case": case, "unit": unit, "n": n}
            if case in ("bss", "data"):
                stride = math.isqrt(n)
                row["intervals"] = len(range(0, n, stride)) * (2 if case == "data" else 1)
            elif case == "hot":
                row["comparisons"] = (n + _HOT_BLOCK - 1) // _HOT_BLOCK
            versions = [("before", args.base.resolve()), ("after", Path.cwd())]
            for side, source in versions[:: -1 if exponent % 2 else 1]:
                env = dict(
                    os.environ,
                    PYTHONPATH=os.pathsep.join((str(source / "src"), str(Path.cwd() / "tests"))),
                    PYTHONHASHSEED="0",
                    OPENBLAS_NUM_THREADS="1",
                    OMP_NUM_THREADS="1",
                    MKL_NUM_THREADS="1",
                )
                output = subprocess.check_output(
                    [sys.executable, __file__, "--worker", case, str(n)], env=env, timeout=180
                )
                row[side] = json.loads(output)
            results.append(row)
            gain = statistics.median(row["before"]["cpu_ns"]) / statistics.median(
                row["after"]["cpu_ns"]
            )
            print(case, n, f"{gain:.2f}x", file=sys.stderr)
    print(
        json.dumps(
            {
                "build_mode": BUILD_MODE,
                "host": f"{platform.platform()} {sys.version}",
                "baseline": args.revision,
                "candidate": candidate,
                "results": results,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

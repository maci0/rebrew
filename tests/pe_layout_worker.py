"""Read a persisted PE layout in a fresh interpreter for cache boundary tests."""

from __future__ import annotations

import importlib.metadata
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

import rebrew
from rebrew.formats.binary_loader import cache_pe_layouts, load_binary


def read_layout(path: Path, fmt: str = "auto") -> dict[str, Any]:
    with cache_pe_layouts():
        info = asdict(load_binary(path, fmt))
    return {name: value for name, value in info.items() if not name.startswith("_")}


if __name__ == "__main__":
    path = Path(sys.argv[1])
    override = sys.argv[2]
    fmt = "auto"
    if override == "lief":
        installed_version = importlib.metadata.version

        def fake_version(distribution_name: str) -> str:
            return "999.0" if distribution_name == "lief" else installed_version(distribution_name)

        importlib.metadata.__dict__["version"] = fake_version
    elif override == "rebrew":
        vars(rebrew)["__version__"] = "999.0"
    elif override == "format":
        fmt = "pe"
    elif override == "extractor":
        from rebrew.formats import binary_loader

        edited = path.with_name("binary_loader.py")
        edited.write_bytes(Path(binary_loader.__file__).read_bytes() + b"\n# edited\n")
        binary_loader.__file__ = str(edited)
    facts = read_layout(path, fmt)
    print(json.dumps(["lief" in sys.modules, facts], default=str))

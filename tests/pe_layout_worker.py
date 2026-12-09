"""Read a persisted PE layout in a fresh interpreter for cache boundary tests."""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from rebrew.formats.binary_loader import cache_pe_layouts, load_binary


def read_layout(path: Path, fmt: str = "auto") -> dict[str, Any]:
    with cache_pe_layouts():
        info = asdict(load_binary(path, fmt))
    return {name: value for name, value in info.items() if not name.startswith("_")}


if __name__ == "__main__":
    facts = read_layout(Path(sys.argv[1]))
    print(json.dumps(["lief" in sys.modules, facts], default=str))

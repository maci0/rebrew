"""Atheris (libFuzzer) target: build-tree check parsers.

``buildsys.check`` reads the gitignored ``build/`` tree CMake wrote:
``flags.make`` / ``build.make`` text, ``compile_commands.json``, and the
CMake File API reply.  That tree is hand-editable and invisible to review,
so its bytes are untrusted: arbitrary bytes must surface as the documented
``None`` / empty result, never an unhandled ``TypeError``, and every
accepted parse must keep its documented shape.

Same harness body and invariants as ``tests/test_property_build_check.py``
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).  Pair assertion across the persistence
boundary: parsing the same reply tree bytes twice yields identical results.

    uv run --frozen --group fuzz --group dev python tests/fuzz_build_check.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_build_check.py tests/fixtures/build_check -runs=1000

Seed corpus: tests/fixtures/build_check/{compile_commands.json,
codemodel-v2-1.json,target-1.json,flags.make}.
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import atheris  # type: ignore[import-untyped]

from rebrew.buildsys.check import (
    parse_cmake_file_api,
    parse_compile_commands,
    parse_compile_lines,
    parse_recorded,
    parse_sources,
)


def _seed_tree(root: Path, data: bytes) -> None:
    """Lay *data* out as a build tree: compile database + File API reply + Make text."""
    (root / "compile_commands.json").write_bytes(data)
    reply = root / ".cmake" / "api" / "v1" / "reply"
    reply.mkdir(parents=True)
    (reply / "index-1.json").write_bytes(data)
    (reply / "codemodel-v2-1.json").write_bytes(data)
    (reply / "target-1.json").write_bytes(data)
    (root / "flags.make").write_bytes(data)
    (root / "build.make").write_bytes(data)


def TestOneInput(data: bytes) -> None:
    """Only failure mode is the documented ``None`` / empty result."""
    if not data:
        return
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = ""
    if text:
        for obj, tokens in parse_recorded(text).items():
            assert obj.endswith(".obj")
            assert all(isinstance(tok, str) and tok for tok in tokens)
        for obj, line in parse_compile_lines(text):
            assert obj.endswith(".obj") and isinstance(line, str)
        for src in parse_sources(text):
            assert src.endswith((".c", ".cc", ".cpp", ".cxx"))

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _seed_tree(root, data)
        entries = parse_compile_commands(root)
        if entries is not None:
            for entry in entries:
                assert isinstance(entry["file"], str)
                assert isinstance(entry["directory"], str)
                assert isinstance(entry["output"], str)
                assert all(isinstance(tok, str) for tok in entry["tokens"])
            # Pair: same bytes re-parsed yield identical entries.
            assert parse_compile_commands(root) == entries
        result = parse_cmake_file_api(root)
        if result is not None:
            assert result["source_root"] is None or isinstance(result["source_root"], Path)
            assert set(result["order"]) == set(result["sources"])
            for path, tokens in result["sources"].items():
                assert isinstance(path, str)
                assert all(isinstance(tok, str) for tok in tokens)
            assert parse_cmake_file_api(root) == result


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()

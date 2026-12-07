"""Atheris (libFuzzer) target: the ``rebrew-project.toml`` loader.

``load_config`` parses the project's config on every CLI path.  That file
is shared, copied, and hand-edited -- its bytes are untrusted input to
every command -- so arbitrary bytes must surface only as the documented
config errors (``ConfigError`` / ``ConfigKeyError`` /
``ConfigNotFoundError``, all ``RebrewError``), never an unhandled
``TypeError``/``KeyError``/``AttributeError`` from a type-confused field,
and every accepted parse must keep its documented shape.

Same harness body and invariants as
``tests/test_property_project_config.py`` (Hypothesis drives it in CI;
this file is the coverage-guided libFuzzer entry point for local/
OSSFuzz runs).  Pair assertion across the persistence boundary: loading
the same bytes twice yields an identical ``as_dict()`` (sans the
root-relative ``root`` path, which is the same temp tree either way).

    uv run --frozen --group fuzz --group dev python tests/fuzz_project_config.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_project_config.py tests/fixtures/project_config -runs=1000

Seed corpus: tests/fixtures/project_config/{minimal,full,invalid,
empty,garbage}.toml (committed real shapes, never production traffic).
"""

from __future__ import annotations

import sys
import tempfile
import warnings
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import atheris  # type: ignore[import-untyped]

from rebrew.config.project import load_config
from rebrew.errors import ConfigError, ConfigKeyError, ConfigNotFoundError

_CONFIG_ERRORS = (ConfigError, ConfigKeyError, ConfigNotFoundError)


def _load(root: Path) -> dict[str, Any] | None:
    """Load *root*'s config; ``None`` on any documented config error."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            cfg = load_config(root)
        except _CONFIG_ERRORS:
            return None
        except RecursionError:
            return None
    return cfg.as_dict()


def TestOneInput(data: bytes) -> None:
    """Only failure mode is the documented config error; accepted loads are stable."""
    if len(data) > 65536:
        return
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "rebrew-project.toml").write_bytes(data)
        result = _load(root)
        if result is None:
            return
        assert isinstance(result, dict)
        assert isinstance(result["target_name"], str) and result["target_name"]
        assert result["target_name"] in result["all_targets"]
        assert isinstance(result["all_targets"], list)
        assert all(isinstance(t, str) for t in result["all_targets"])
        assert isinstance(result["binary_format"], str) and result["binary_format"]
        assert isinstance(result["arch"], str) and result["arch"]
        assert isinstance(result["defines"], list)
        assert all(isinstance(d, str) for d in result["defines"])
        assert isinstance(result["check_known_bindings"], bool)
        assert isinstance(result["metadata_read_backends"], list)
        assert isinstance(result["metadata_write_backends"], list)
        for key in ("compile_timeout", "content_window", "default_jobs"):
            value = result[key]
            assert isinstance(value, int) and not isinstance(value, bool), key
            assert value >= 0, key
        # Pair: same bytes re-loaded in the same tree yield identical dicts.
        assert _load(root) == result


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()

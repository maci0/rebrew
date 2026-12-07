"""Atheris (libFuzzer) target: C security scanner.

``scan_source`` scans C text from a directory the user pointed at
(unreviewed reversed/third-party sources) and reports unsafe calls.  The
findings are what a reviewer triages, so arbitrary bytes must scan to a
well-formed, deterministic, rule-backed report -- never raise, invent a
severity/CWE, or quote a line the parser never saw.  Hostile shapes
(NUL bytes, astral-plane code points, unterminated literals, calls
outside any function) exercise tree-sitter error recovery.

    uv run --frozen --group fuzz python tests/fuzz_security_scan.py <corpus_dir> [flags]
    uv run --frozen --group fuzz python tests/fuzz_security_scan.py tests/fixtures/security_scan -runs=1000

Seed corpus: ``tests/fixtures/security_scan/*.c`` (planted unsafe calls
and hostile truncated text, never production traffic).  Same harness
body and invariants as ``tests/test_property_security_scan.py``
(Hypothesis drives it in CI); that file asserts the same invariants over
generated sources.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    import atheris  # type: ignore[import-untyped]
except ImportError:  # Hypothesis twin import in a fuzz-less env (bare pytest)

    class _MissingAtheris:
        @staticmethod
        def Setup(*_args: object) -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

        @staticmethod
        def Fuzz() -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

    atheris = _MissingAtheris()

from rebrew.c_syntax.parser import get_ts_parser
from rebrew.security_scan import _RULES, _SNIPPET_MAX_CHARS, SEVERITY_ORDER, scan_source
from rebrew.utils import split_source_lines

_MAX_BYTES = 65536
_BY_RULE = {rule.rule: rule for rule in _RULES}


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    if len(data) > _MAX_BYTES or get_ts_parser() is None:
        return
    text = data.decode("utf-8", errors="replace")
    findings = scan_source(text, file="fuzz.c")
    # Deterministic + sorted (pair assertion across a re-read).
    assert findings == scan_source(text, file="fuzz.c")
    assert findings == sorted(findings, key=lambda f: (f["line"], f["rule"]))
    lines = split_source_lines(text)
    for finding in findings:
        rule = _BY_RULE[finding["rule"]]
        assert finding["cwe"] == rule.cwe
        assert finding["severity"] in SEVERITY_ORDER
        assert finding["severity"] == rule.severity
        assert finding["confidence"] == rule.confidence
        assert finding["file"] == "fuzz.c"
        assert 1 <= finding["line"] <= len(lines)
        assert finding["snippet"] == lines[finding["line"] - 1].strip()[:_SNIPPET_MAX_CHARS]
        assert finding["message"].endswith(rule.description)
        assert (finding["function"] and finding["function"] in text) or not finding["function"]


def TestOneInput(data: bytes) -> None:
    """Every finding is rule-backed, on a real line, deterministic."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()

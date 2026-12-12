"""Lint the dashboard shell and generated reports with Biome.

Biome parses the HTML (unclosed and mismatched tags) and lints it and its
inline ``<style>`` CSS with every rule in ``tests/biome-html.jsonc``.
Local tests skip when the ``biome`` launcher is absent from PATH.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from typing import override
lazy from collections.abc import Sequence

import pytest

_CONFIG = Path(__file__).with_name("biome-html.jsonc")
#: Seconds one lint run may take; Biome checks a whole report site in well under one.
_TIMEOUT_S = 60


_VOID = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}
_CLOSE_PARAGRAPH = {
    "address",
    "article",
    "aside",
    "blockquote",
    "div",
    "dl",
    "fieldset",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hgroup",
    "hr",
    "main",
    "menu",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "ul",
}
_TABLE_CHILDREN = {
    "table": {"caption", "colgroup", "tbody", "tfoot", "thead", "tr"},
    "colgroup": {"col"},
    "tbody": {"tr"},
    "tfoot": {"tr"},
    "thead": {"tr"},
    "tr": {"td", "th"},
}


class _BrowserTreeChecks(HTMLParser):
    """Check the repairs that would hide nesting and attributes from readers."""

    def __init__(self, path: Path) -> None:
        super().__init__()
        self._path = path
        self._elements: list[str] = []

    def _require(self, condition: bool, message: str) -> None:
        line, column = self.getpos()
        assert condition, f"{self._path}:{line}:{column + 1}: {message}"

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._require(
            len({name for name, _ in attrs}) == len(attrs), f"duplicate attribute on <{tag}>"
        )
        self._require(
            tag not in _CLOSE_PARAGRAPH or "p" not in self._elements,
            f"<{tag}> implicitly closes <p>",
        )
        if self._elements and (parent := self._elements[-1]) in _TABLE_CHILDREN:
            self._require(
                tag in _TABLE_CHILDREN[parent] or tag in {"script", "template"},
                f"<{tag}> is invalid inside <{parent}>",
            )
        if tag not in _VOID:
            self._elements.append(tag)

    @override
    def handle_endtag(self, tag: str) -> None:
        # Biome checks the matching delimiters. Drop optional end tags
        # when the enclosing element closes.
        if tag in self._elements:
            offset = len(self._elements) - 1 - self._elements[::-1].index(tag)
            del self._elements[offset:]

    @override
    def handle_data(self, data: str) -> None:
        if self._elements and (parent := self._elements[-1]) in _TABLE_CHILDREN:
            self._require(not data.strip(), f"text is invalid inside <{parent}>")


def assert_valid(paths: Sequence[Path]) -> None:
    """Fail on Biome errors and warnings in the markup and its inline CSS."""
    if not paths:
        return
    for path in paths:
        parser = _BrowserTreeChecks(path)
        parser.feed(path.read_text(encoding="utf-8"))
        parser.close()

    biome = shutil.which("biome")
    if biome is None:
        message = "Biome not on PATH (install with 'make biome')"
        assert os.environ.get("REBREW_REQUIRE_BIOME") != "1", message
        pytest.skip(f"SKIPPED-biome: {message}")

    result = subprocess.run(
        [
            biome,
            "lint",
            f"--config-path={_CONFIG}",
            "--error-on-warnings",
            "--max-diagnostics=none",
            "--colors=off",
            *[str(path) for path in paths],
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_TIMEOUT_S,
        check=False,
    )
    report = result.stdout + result.stderr
    assert result.returncode == 0, f"biome exited {result.returncode}:\n{report}"

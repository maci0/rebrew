"""Hypothesis property tests for rebrew.skills frontmatter parsing.

Same harness body and invariants as tests/fuzz_skills_frontmatter.py
(Atheris/libFuzzer drives it locally; this file is the CI twin).
Arbitrary text only ever yields a ``str -> str`` frontmatter mapping and
an idempotent safe skill name -- never another exception.

    uv run --frozen --group dev pytest tests/test_property_skills.py
"""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from rebrew.skills import parse_frontmatter, safe_skill_name

_SAFE_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def _assert_safe_name(name: str) -> None:
    assert name == "" or (
        set(name) <= _SAFE_CHARS
        and name.strip(".") != ""
        and not name.startswith("-")
        and not name.endswith("-")
    ), f"unsafe skill name {name!r}"
    assert safe_skill_name(name) == name, f"safe_skill_name not idempotent on {name!r}"


def _check(text: str) -> None:
    frontmatter = parse_frontmatter(text)
    assert parse_frontmatter(text) == frontmatter
    for key, value in frontmatter.items():
        assert isinstance(key, str) and isinstance(value, str), (key, value)
    _assert_safe_name(safe_skill_name(text))


class TestSkillsFrontmatter:
    @given(st.binary(max_size=4096))
    def test_arbitrary_bytes(self, data: bytes) -> None:  # type: ignore[misc]
        _check(data.decode("utf-8", errors="surrogateescape"))

    @given(st.text(max_size=4096))
    def test_arbitrary_text(self, text: str) -> None:  # type: ignore[misc]
        _check(text)

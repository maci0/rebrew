"""Lazy round-trip documents must render exactly what a full tomlkit parse would."""

import functools
import tomllib
from collections import OrderedDict
from collections.abc import Callable  # ruff: ignore[typing-only-standard-library-import] -- tests keep eager imports
from typing import Any

import pytest
import tomlkit
from tomlkit.exceptions import ParseError

from rebrew.metadata import lazydoc, rendered_toml
from rebrew.metadata.lazydoc import LAZY_MIN_CHARS, LazyDocument, parse_roundtrip, render

#: Every store record renders to at least this many characters.
_RECORD_CHARS_MIN = 230
#: ``LAZY_MIN_CHARS`` patched in where a test compares the lazy path with a
#: full parse; the real threshold is exercised by test_validation_sees_every_record.
_TEST_LAZY_MIN_CHARS = 8 * 1024


def test_segment_copies_records_without_materializing_value_lines() -> None:
    class CountLines(str):
        __slots__ = ()

        def splitlines(self, keepends: bool = False) -> list[str]:
            lines = super().splitlines(keepends)
            materialized.append(len(lines))
            return lines

    materialized: list[int] = []
    preamble = "format = 3\r\n"
    first = '  ["GAME.1"]\r\n' + 'value = "[literal]"\r\n' + "# field\r\n" * 4096
    nested = '\t[["GAME.1".history]]\rvalue = 2\r'
    last = "[other]\nname = 'end'\n"
    split = lazydoc._segment(CountLines(preamble + first + nested + last))
    assert split is not None
    head, chunks = split
    assert head == preamble
    assert [(c.keys, c.raw) for c in chunks] == [(["GAME.1"], first + nested), (["other"], last)]
    assert sum(materialized) == 0


def _records_over(min_chars: int) -> int:
    """Records a store needs to reach *min_chars* characters."""
    return min_chars // _RECORD_CHARS_MIN + 1


@functools.cache
def _store_text(records: int) -> str:
    parts = ["format = 3\n"]
    for index in range(records):
        key = f"GAME.0x{0x1000 + index * 16:08x}"
        parts.append(
            f'\n["{key}"]\n'
            f'name = "fcn_{index:05x}"\n'
            'status = "RELOC"\n'
            'note = "quoted \\"text\\" with \\\\ backslash"\n'
            f'\n["{key}".verification]\n'
            f"aligned_pairs = {index}\n"
            f'\n[["{key}".status_history]]\n'
            'old_status = "STUB"\n'
            'new_status = "RELOC"\n'
        )
    return "".join(parts)


@pytest.fixture
def store(monkeypatch: pytest.MonkeyPatch) -> str:
    """A store over :data:`_TEST_LAZY_MIN_CHARS`, patched in as ``LAZY_MIN_CHARS``."""
    monkeypatch.setattr(lazydoc, "LAZY_MIN_CHARS", _TEST_LAZY_MIN_CHARS)
    text = _store_text(_records_over(_TEST_LAZY_MIN_CHARS))
    assert len(text) >= _TEST_LAZY_MIN_CHARS
    return text


def _edit_existing(doc: Any) -> None:
    entry = doc["GAME.0x00001010"]
    entry["status"] = "EXACT"
    entry["blocker"] = "new field"
    entry["verification"]["aligned_pairs"] = 99


def _add_record(doc: Any) -> None:
    table = tomlkit.table()
    table["name"] = "added"
    doc["GAME.0x7fff0000"] = table


def _delete_record(doc: Any) -> None:
    del doc["GAME.0x00001020"]


def _append_history(doc: Any) -> None:
    row = tomlkit.table()
    row["old_status"] = "RELOC"
    row["new_status"] = "EXACT"
    doc["GAME.0x00001030"]["status_history"].append(row)


def _stamp_format(doc: Any) -> None:
    doc["format"] = 3


EDITS: list[Callable[[Any], None]] = [
    _edit_existing,
    _add_record,
    _delete_record,
    _append_history,
    _stamp_format,
]


@pytest.mark.parametrize("edit", EDITS, ids=lambda edit: edit.__name__)
def test_lazy_edit_renders_like_full_parse(store: str, edit: Callable[[Any], None]) -> None:
    text = store
    lazy = parse_roundtrip(text)
    assert isinstance(lazy, LazyDocument)
    full = tomlkit.parse(text)
    edit(lazy)
    edit(full)
    assert render(lazy) == tomlkit.dumps(full)


def test_all_edits_together_render_like_full_parse(store: str) -> None:
    text = store
    lazy = parse_roundtrip(text)
    full = tomlkit.parse(text)
    for edit in EDITS:
        edit(lazy)
        edit(full)
    assert render(lazy) == tomlkit.dumps(full)


@pytest.mark.parametrize("edit", [*EDITS, None], ids=lambda edit: getattr(edit, "__name__", "all"))
def test_a_render_remembers_the_split_its_text_segments_to(
    store: str, edit: Callable[[Any], None] | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The replication digest of a write reads the render's split instead of segmenting again."""
    lazy = parse_roundtrip(store)
    for each in EDITS if edit is None else [edit]:
        each(lazy)
    edited = render(lazy)
    segmented: list[str] = []
    real = lazydoc._segment

    def segment(text: str) -> Any:
        segmented.append(text)
        return real(text)

    monkeypatch.setattr(lazydoc, "_segment", segment)
    remembered = lazydoc.split_records(edited)
    assert segmented == []
    monkeypatch.setattr(lazydoc, "_SPLITS", OrderedDict())
    assert remembered is not None
    assert remembered == lazydoc.split_records(edited)
    assert segmented == [edited]


def test_a_render_whose_pieces_do_not_segment_alone_remembers_nothing(
    store: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A re-dumped record holding a multi-line string leaves the split to a full segmentation."""
    lazy = parse_roundtrip(store)
    lazy["GAME.0x00001010"]["note"] = tomlkit.string("two\nlines", multiline=True)
    monkeypatch.setattr(lazydoc, "_SPLITS", OrderedDict())
    edited = render(lazy)
    assert '"""' in edited
    assert list(lazydoc._SPLITS) == []
    assert lazydoc.split_records(edited) is None


def test_untouched_document_renders_verbatim_and_iterates_in_order(store: str) -> None:
    text = store
    lazy = parse_roundtrip(text)
    assert render(lazy) == text
    full = tomlkit.parse(text)
    assert list(lazy) == list(full)
    assert len(lazy) == len(full)
    assert "GAME.0x00001000" in lazy
    assert lazy.get("GAME.0x00001000")["name"] == "fcn_00000"


def test_validation_sees_every_record() -> None:
    records = _records_over(LAZY_MIN_CHARS)
    text = _store_text(records)
    assert len(text) >= LAZY_MIN_CHARS
    seen: list[int] = []
    doc = parse_roundtrip(text, lambda plain: seen.append(len(plain)))
    assert isinstance(doc, LazyDocument)
    assert seen == [records + 1]


@pytest.mark.parametrize(
    ("extra", "check"),
    [
        (
            '\n["GAME.0x00000001"]\ntext = """\n[not a header]\n"""\n',
            lambda doc: doc["GAME.0x00000001"]["text"] == "[not a header]\n",
        ),
        (
            '\n["GAME.0x00001000".late]\nvalue = 1\n',
            lambda doc: doc["GAME.0x00001000"]["late"] == {"value": 1},
        ),
    ],
    ids=["multi-line-string", "non-contiguous-record"],
)
def test_unsplittable_text_falls_back_to_full_parse(
    store: str, extra: str, check: Callable[[Any], bool]
) -> None:
    import tomllib

    text = store + extra
    doc = parse_roundtrip(text)
    assert not isinstance(doc, LazyDocument)
    assert isinstance(doc, tomlkit.TOMLDocument)
    # Full-parse fallback must preserve content, not just type: a fallback
    # that dropped the extra record/table would pass a type-only check.
    assert check(doc), "extra record missing or wrong in fallback parse"
    assert doc["GAME.0x00001000"]["name"] == "fcn_00000"
    plain = tomllib.loads(text)
    assert list(doc) == list(plain)


@pytest.fixture
def no_parsed_records(monkeypatch: pytest.MonkeyPatch) -> None:
    """Empty record and split caches, so a test sees which records a parse reads."""
    monkeypatch.setattr(lazydoc, "_RECORDS", OrderedDict())
    monkeypatch.setattr(lazydoc, "_RECORDS_CHARS", 0)
    monkeypatch.setattr(lazydoc, "_SPLITS", OrderedDict())


def _parsed_texts(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every text :mod:`rendered_toml` parses from now on."""
    parsed: list[str] = []
    real = rendered_toml.loads

    def loads(text: str) -> dict[str, Any]:
        parsed.append(text)
        return real(text)

    monkeypatch.setattr(rendered_toml, "loads", loads)
    return parsed


@pytest.mark.parametrize(
    ("prefix", "extra", "expect"),
    [
        # A line of a multi-line array starting with "[" splits the record in two.
        ("", '\n["GAME.0x00000001"]\nvalues = [\n[1, 2],\n]\n', ("GAME.0x00000001", "values")),
        # Dotted keys before the first header define the record a later header extends.
        ('fruit.kind = "x"\n', '\n[fruit.apple]\ncolor = "red"\n', ("fruit", "kind")),
    ],
    ids=["array-line-like-a-header", "preamble-defines-a-record"],
)
def test_records_that_do_not_parse_alone_fall_back_to_full_parse(
    store: str, prefix: str, extra: str, expect: tuple[str, str]
) -> None:
    text = prefix + store + extra
    doc = parse_roundtrip(text)
    assert not isinstance(doc, LazyDocument)
    assert lazydoc.split_records(text) is None
    key, field = expect
    assert doc[key][field] == tomllib.loads(text)[key][field]
    assert lazydoc.loads(text) == tomllib.loads(text)


@pytest.mark.parametrize(
    "extra",
    ['\n["GAME.0x\x01"]\nname = "x"\n', '\n["GAME.0x00000001"]\nname = \n'],
    ids=["control-character-in-header", "missing-value"],
)
def test_invalid_records_raise_the_tomlkit_error(store: str, extra: str) -> None:
    with pytest.raises(ParseError):
        parse_roundtrip(store + extra)


@pytest.mark.usefixtures("no_parsed_records")
def test_records_split_alone_hold_the_whole_document_values(store: str) -> None:
    split = lazydoc.split_records(store)
    assert split is not None
    preamble, head, records = split
    whole = tomllib.loads(store)
    assert head == {"format": 3}
    assert list(head) + [key for key, _raw, _value in records] == list(whole)
    assert {key: value for key, _raw, value in records} == {
        key: value for key, value in whole.items() if key != "format"
    }
    assert preamble + "".join(raw for _key, raw, _value in records) == store


@pytest.mark.usefixtures("no_parsed_records")
def test_an_edited_document_parses_only_the_record_it_changed(
    store: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    lazy = parse_roundtrip(store)
    _edit_existing(lazy)
    parsed = _parsed_texts(monkeypatch)
    edited = render(lazy)
    # The render splits its own text: the preamble, then the one record it re-rendered.
    assert len(parsed) == 2
    assert parsed[1].startswith('["GAME.0x00001010"]')
    doc = parse_roundtrip(edited)
    assert isinstance(doc, LazyDocument)
    assert len(parsed) == 2
    whole = tomllib.loads(edited)
    assert all(doc.peek(key) == whole[key] for key in whole if key != "format")
    assert render(doc) == edited


@pytest.mark.usefixtures("no_parsed_records")
def test_loads_copies_the_records_of_a_recent_split(
    store: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    parse_roundtrip(store)
    parsed = _parsed_texts(monkeypatch)
    first = lazydoc.loads(store)
    assert parsed == []
    assert first == tomllib.loads(store)
    assert list(first) == list(tomllib.loads(store))
    first["GAME.0x00001000"]["name"] = "mutated"
    first["GAME.0x00001000"]["status_history"].append({"old_status": "x"})
    assert lazydoc.loads(store) == tomllib.loads(store)
    assert parse_roundtrip(store).peek("GAME.0x00001000")["name"] == "fcn_00000"


@pytest.mark.usefixtures("no_parsed_records")
def test_loads_without_copy_shares_the_split_records(
    store: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    parse_roundtrip(store)
    parsed = _parsed_texts(monkeypatch)
    shared = lazydoc.loads(store, copy=False)
    assert parsed == []
    assert shared == tomllib.loads(store)
    assert list(shared) == list(tomllib.loads(store))
    assert lazydoc.loads(store, copy=False)["GAME.0x00001000"] is shared["GAME.0x00001000"]
    assert lazydoc.loads(store)["GAME.0x00001000"] is not shared["GAME.0x00001000"]


@pytest.mark.usefixtures("no_parsed_records")
def test_loads_parses_a_document_no_write_split(
    store: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    parsed = _parsed_texts(monkeypatch)
    assert lazydoc.loads(store) == tomllib.loads(store)
    assert parsed == [store]


def test_small_documents_use_a_full_parse() -> None:
    doc = parse_roundtrip('format = 3\n\n["GAME.0x1000"]\nname = "a"\n')
    assert isinstance(doc, tomlkit.TOMLDocument)
    # Type alone passes on an empty or wrongly-parsed document: pin content.
    assert doc.unwrap() == {"format": 3, "GAME.0x1000": {"name": "a"}}


def test_peek_reads_untouched_records_without_parsing_them(store: str) -> None:
    lazy = parse_roundtrip(store)
    assert isinstance(lazy, LazyDocument)
    full = tomlkit.parse(store)
    for key in full:
        if key != "format":
            assert lazy.peek(key) == full[key].unwrap()
    assert all(chunk.doc is None for chunk in lazy._chunks)
    assert lazydoc.peek(lazy, "GAME.0x00001010")["name"] == "fcn_00001"


def test_peek_sees_edits_made_through_the_document(store: str) -> None:
    lazy = parse_roundtrip(store)
    _edit_existing(lazy)
    _add_record(lazy)
    _delete_record(lazy)
    assert lazy.peek("GAME.0x00001010")["status"] == "EXACT"
    assert lazy.peek("GAME.0x00001010")["blocker"] == "new field"
    assert lazy.peek("GAME.0x7fff0000")["name"] == "added"
    with pytest.raises(KeyError):
        lazy.peek("GAME.0x00001020")


def test_peek_on_a_full_document_is_plain_item_access() -> None:
    doc = tomlkit.parse('["GAME.0x1000"]\nname = "f"\n')
    assert lazydoc.peek(doc, "GAME.0x1000")["name"] == "f"


#: Characters ``str.splitlines`` ends a line at and TOML does not: inside a
#: comment they are comment text, so a ``[b]`` after one is no header.
_NOT_TOML_LINE_ENDS = (chr(0x2028), chr(0x2029), chr(0x85))
#: The same for characters TOML refuses in a comment: the whole parse fails.
_INVALID_IN_TOML_COMMENTS = ("\v", "\f", "\x1c")


def _store_with_comment_separator(separator: str) -> str:
    """A store past ``LAZY_MIN_CHARS`` whose first comment holds *separator* then ``[b]``."""
    head = f'[a]\nx = 1 # note{separator}[b]\ny = "smuggled"\n\n'
    pad = "x" * 400
    filler = "".join(
        f'[f{i:05d}]\nname = "func_{i:05d}"\nsize = {i}\nstatus = "EXACT"\nnote = "{pad}"\n\n'
        for i in range(600)
    )
    text = head + filler
    assert len(text) >= LAZY_MIN_CHARS
    return text


@pytest.mark.parametrize("separator", _INVALID_IN_TOML_COMMENTS, ids=ascii)
def test_a_comment_character_toml_refuses_fails_the_lazy_parse_too(separator: str) -> None:
    text = _store_with_comment_separator(separator)
    with pytest.raises(tomllib.TOMLDecodeError):
        tomllib.loads(text)
    assert lazydoc.split_records(text) is None
    with pytest.raises(tomllib.TOMLDecodeError):
        lazydoc.loads(text)


@pytest.mark.parametrize("separator", _NOT_TOML_LINE_ENDS, ids=ascii)
def test_a_comment_line_end_toml_does_not_know_splits_no_record(separator: str) -> None:
    """Every view of a large store is the whole document's ``tomllib`` parse."""
    text = _store_with_comment_separator(separator)
    whole = tomllib.loads(text)
    assert whole["a"] == {"x": 1, "y": "smuggled"} and "b" not in whole

    split = lazydoc.split_records(text)
    # Unguarded: a split_records regression returning None for the whole
    # large store must fail here, not skip the parity check.
    assert split is not None
    assert {key: value for key, _raw, value in split[2]} == whole
    segmented = lazydoc.segment_records(text)
    # Unguarded: split_records succeeding proves the text segments exactly,
    # so segment_records must too; an `or ... is None` escape would pass a
    # regression to None.
    assert segmented is not None
    assert "b" not in dict(segmented[1])
    assert lazydoc.loads(text) == whole
    seen: list[dict[str, Any]] = []
    doc = parse_roundtrip(text, validate=lambda plain: seen.append(dict(plain)))
    assert list(doc) == list(whole)
    assert seen == [whole]
    # A writer that drops the record it was shown as "b" must not merge records.
    edited = parse_roundtrip(text)
    edited["a"]["x"] = 5
    after = tomllib.loads(render(edited))
    assert after["a"] == {"x": 5, "y": "smuggled"} and after["f00000"]["size"] == 0


def test_split_key_hashes_one_text_object_once(monkeypatch: pytest.MonkeyPatch) -> None:
    text = "format = 3\n" * 10
    first = lazydoc._split_key(text)
    equal_copy = "".join(["format = 3\n"] * 10)

    def _no_hash(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("hashed the same text object again")

    monkeypatch.setattr(lazydoc.hashlib, "blake2b", _no_hash)
    assert lazydoc._split_key(text) == first
    monkeypatch.undo()
    assert equal_copy is not text
    assert lazydoc._split_key(equal_copy) == first

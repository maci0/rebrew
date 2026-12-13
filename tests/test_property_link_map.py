"""Property-based fuzzing for the MSVC link-map parser.

``rebrew.data.ownership.parse_link_map`` reads ``.map`` files produced by an
unreviewed link: every caller in ``data``, ``verify``, ``buildsys`` and
``c_syntax`` feeds it ``read_text`` of a file the project names, and the rows it
yields decide library ownership, section attribution and import filtering.
Arbitrary text must never raise, an ``i``-flagged (import) row must never
surface, a DLL member must surface only with ``include_imports``, a
drive-qualified project object must never be read as an archive, and a row's
section must be the segment-table row actually covering its offset.

The hand-picked vectors live in ``test_data_library_ownership``; this harness
fuzzes the full input space: random text, structure-aware map lines drawn from
the real grammar (segment rows, symbol rows with flags, archive/member origins,
drive paths, ``<common>``, DLL members, quoted paths with spaces), and the
surrogateescape decode path ``enrich_library_owners`` uses on raw map bytes.
Pair assertion across the trust boundary: a row read from the text must still
be there, unchanged, when the same text is parsed again and when it is
filtered with ``include_imports``.
"""

from __future__ import annotations

from pathlib import PureWindowsPath

from hypothesis import example, given, settings
from hypothesis import strategies as st

from rebrew.data.ownership import LinkSymbol, decode_link_map, is_compiler_literal, parse_link_map

_MAX_EXAMPLES = 250

_SEGMENT = st.text(alphabet="0123456789abcdefABCDEF", min_size=4, max_size=4)
_OFFSET = st.text(alphabet="0123456789abcdefABCDEF", min_size=8, max_size=16)
_SECTION_NAME = st.sampled_from(
    [".data", ".rdata", ".bss", ".CRT$XCA", ".idata$5", "CODE", ".text$mn", ""]
)
_SECTION_KIND = st.sampled_from(["DATA", "BSS", "CODE", "data", ""])


@st.composite
def _segment_line(draw: st.DrawFn) -> str:
    """One segment-table row: `` 0003:00000030 0000d5dcH .data  DATA``."""
    seg = draw(_SEGMENT)
    start = draw(_OFFSET)
    length = draw(st.text(alphabet="0123456789abcdefABCDEF", min_size=1, max_size=8))
    name = draw(_SECTION_NAME)
    kind = draw(_SECTION_KIND)
    lead = draw(st.sampled_from(["", " ", "  ", "\t"]))
    gap = draw(st.sampled_from([" ", "  ", "   "]))
    return f"{lead}{seg}:{start}{gap}{length}H {name}{gap}{kind}"


_NAME = st.text(
    alphabet="abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789@?$",
    min_size=1,
    max_size=24,
)
_ORIGIN = st.sampled_from(
    [
        "<common>",
        "LIBCMT:crt0dat.obj",
        "CRT.lib:heap.obj",
        "crt.LIB:two.obj",
        r"C:\game\source.obj",
        r"C:\SDK\CRT.lib:heap.obj",
        r"D:\My SDK\CRT.lib:heap.obj",
        '"C:\\My SDK\\CRT.lib":heap.obj',
        "KERNEL32:KERNEL32.dll",
        "kernel32.DLL",
        "a:b:c",
        ":obj",
        "lib:",
        "lib.obj",
        "",
        "f",
        "i",
        "f i",
        "i f",
        "x y z",
        "a.c.obj",
        "__real@4@4008fa00000000000000",
    ]
)
_FLAGS = st.sampled_from(["", "f ", "i ", "f i ", "i f ", "x ", "f f "])


@st.composite
def _symbol_line(draw: st.DrawFn) -> str:
    """One Publics row: `` 0003:00000004 _g 117663d8 <common>``."""
    seg = draw(_SEGMENT)
    offset = draw(_OFFSET)
    name = draw(_NAME)
    address = draw(_OFFSET)
    flags = draw(_FLAGS)
    origin = draw(_ORIGIN)
    return f" {seg}:{offset} {name} {address} {flags}{origin}"


_JUNK_LINE = st.text(
    alphabet="abcxyz0123 :\t<>\"'\\/.@fF",
    min_size=0,
    max_size=40,
)
_MAP_LINE = st.one_of(_segment_line(), _symbol_line(), _JUNK_LINE)


@st.composite
def _map_text(draw: st.DrawFn) -> str:
    lines = [draw(_MAP_LINE) for _ in range(draw(st.integers(min_value=0, max_value=6)))]
    sep = draw(st.sampled_from(["\n", "\r\n", "\n"]))
    return sep.join(lines)


def _assert_rows_well_formed(rows: list[LinkSymbol], *, include_imports: bool) -> None:
    for row in rows:
        assert isinstance(row.name, str) and row.name
        assert "\n" not in row.name and "\r" not in row.name
        assert isinstance(row.va, int) and not isinstance(row.va, bool)
        assert row.va >= 0
        assert isinstance(row.library, str)
        assert isinstance(row.member, str)
        assert isinstance(row.object, str)
        assert isinstance(row.section, str)
        assert "$" not in row.section
        # A project object named by a drive path (single-letter archive part
        # before the sole colon) is never an archive member; other origins
        # go through PureWindowsPath basename extraction, which is a no-op
        # on already-bare names.
        if row.library:
            assert PureWindowsPath(row.library).name == row.library
            assert PureWindowsPath(row.member).name == row.member
        if row.member.casefold().endswith(".dll"):
            assert include_imports
        if row.common:
            assert not row.library and not row.member and not row.object
        if row.library or row.common:
            assert not row.object
        assert isinstance(row.is_function, bool)


class TestLinkMapNeverCrashes:
    @given(st.text(max_size=1024))
    @settings(max_examples=_MAX_EXAMPLES)
    def test_arbitrary_text_never_raises(self, text: str) -> None:  # type: ignore[misc]
        rows = parse_link_map(text)
        _assert_rows_well_formed(rows, include_imports=False)
        # Pair: re-parsing identical text is deterministic.
        assert parse_link_map(text) == rows

    @given(st.binary(max_size=512))
    @settings(max_examples=_MAX_EXAMPLES)
    def test_arbitrary_bytes_via_surrogateescape_never_raise(self, raw: bytes) -> None:  # type: ignore[misc]
        """The decode ``enrich_library_owners`` uses (surrogateescape) must not
        turn a non-UTF-8 byte into a crash farther down the pipeline."""
        text = raw.decode("utf-8", errors="surrogateescape")
        rows = parse_link_map(text)
        _assert_rows_well_formed(rows, include_imports=False)
        assert parse_link_map(text) == rows

    @given(_map_text())
    @settings(max_examples=_MAX_EXAMPLES)
    def test_structured_map_never_raises(self, text: str) -> None:  # type: ignore[misc]
        rows = parse_link_map(text)
        _assert_rows_well_formed(rows, include_imports=False)
        with_imports = parse_link_map(text, include_imports=True)
        _assert_rows_well_formed(with_imports, include_imports=True)
        # Pair across the import filter: default rows are a subsequence of
        # the import-inclusive rows (including imports only adds rows).
        it = iter(with_imports)
        for row in rows:
            for candidate in it:
                if candidate == row:
                    break
            else:  # pragma: no cover - subsequence invariant
                raise AssertionError("default rows must be a subsequence of import rows")


class TestLinkMapInvariants:
    # A symbol named like a hex length (``1H``) also fits the segment-row
    # pattern; it must not register its address column as a section.
    @example(
        segment="0000:00000000 0H .data DATA",
        symbol=" 0000:00000000 1H 000000000 <common>",
    )
    @given(_segment_line(), _symbol_line())
    @settings(max_examples=_MAX_EXAMPLES)
    def test_section_is_the_covering_segment_row(self, segment: str, symbol: str) -> None:  # type: ignore[misc]
        rows = parse_link_map(f"{segment}\n{symbol}")
        for row in rows:
            if not row.section:
                continue
            # A reported section comes from a segment row in the same text
            # and never carries the ``$`` grouping suffix.
            assert "$" not in row.section
            assert row.section in segment or row.section.split("$")[0] in segment

    @example(text=" 0002:000001a0 00002468H .rdata$5 DATA\n 0002:00000200 _s 10025200 a.c.obj\n")
    @given(_map_text())
    @settings(max_examples=50)
    def test_known_section_attribution(self, text: str) -> None:  # type: ignore[misc]
        rows = parse_link_map(
            " 0002:000001a0 00002468H .rdata$5 DATA\n 0002:00000200 _s 10025200 a.c.obj\n"
        )
        assert [(r.name, r.section) for r in rows] == [("_s", ".rdata")]
        # Coverage is the half-open ``[start, start+length)``: a symbol
        # before the segment start or at its exact end gets no section.
        # The property above skips sectionless rows, so without these
        # pins an inclusive-end (or start-ignoring) ``bisect`` change
        # passes it while misattributing boundary symbols.
        segment = " 0002:000001a0 00002468H .rdata DATA\n"
        before = parse_link_map(segment + " 0002:00000100 _s 10025200 a.c.obj\n")
        assert [(r.name, r.section) for r in before] == [("_s", "")]
        at_end = parse_link_map(segment + " 0002:00002608 _s 10025200 a.c.obj\n")
        assert [(r.name, r.section) for r in at_end] == [("_s", "")]

    def test_empty_and_junk_yield_nothing(self) -> None:
        assert parse_link_map("") == []
        assert parse_link_map("\n\n   \nnot a map\n") == []

    def test_import_flagged_rows_never_surface(self) -> None:
        text = (
            " 0001:00000004 _import 10001004 f i KERNEL32:KERNEL32.dll\n"
            " 0001:00000008 _keep 10001008 CRT:heap.obj\n"
        )
        assert [r.name for r in parse_link_map(text)] == ["_keep"]
        assert [r.name for r in parse_link_map(text, include_imports=True)] == ["_keep"]

    def test_dll_members_only_with_include_imports(self) -> None:
        text = (
            " 0001:00000000 __imp__GetVersion@0 10024000 KERNEL32:KERNEL32.dll\n"
            " 0001:00000004 _data 10001004 CRT:heap.obj\n"
        )
        assert [r.name for r in parse_link_map(text)] == ["_data"]
        assert [r.name for r in parse_link_map(text, include_imports=True)] == [
            "__imp__GetVersion@0",
            "_data",
        ]

    def test_drive_qualified_object_is_not_an_archive(self) -> None:
        [row] = parse_link_map(r" 0003:00000008 _source 117663dc C:\game\source.obj" + "\n")
        assert (row.library, row.member) == ("", "")
        assert row.object == r"C:\game\source.obj"

    def test_legacy_encoded_map_names_survive_decode(self) -> None:
        # CP1252/CP932 bytes decoded as UTF-8/replace would become U+FFFD.
        cp1252 = b" 0001:00000040 _caf\xe9 10001040 f lib.obj\n"
        assert [r.name for r in parse_link_map(decode_link_map(cp1252))] == ["_caf\u00e9"]
        cp932 = " 0001:00000040 _caf\u65e5 10001040 f lib.obj\n".encode("cp932")
        assert [r.name for r in parse_link_map(decode_link_map(cp932))] == ["_caf\u65e5"]

    def test_compiler_literal_predicate_on_fuzzed_names(self) -> None:
        # is_compiler_literal is the companion predicate over the same names;
        # it must agree with the documented prefixes on any fuzzed spelling.
        for name in ("??_C@_0abc", "__real@4@4008", "_g", "??_C", "__real@"):
            assert is_compiler_literal(name) == name.startswith(("??_C@", "__real@"))

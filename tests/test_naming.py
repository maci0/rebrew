"""Tests for naming.py — name normalization, delta parsing, difficulty, filenames."""

from types import SimpleNamespace

import pytest

from rebrew.naming import (
    estimate_difficulty,
    make_filename,
    normalize_name,
    parse_byte_delta,
    sanitize_name,
)


class TestNormalizeName:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            pytest.param("__imp__printf", "printf", id="imp_prefix"),
            pytest.param("_func_a", "func_a", id="cdecl_leading_underscore"),
            pytest.param("_func@8", "func", id="stdcall_suffix"),
        ],
    )
    def test_decoration_stripped(self, raw: str, expected: str) -> None:
        assert normalize_name(raw) == expected

    def test_vectorcall_and_fastcall_decoration(self) -> None:
        """``name@@N`` and ``@name@N`` are the same C name.

        One ``@N`` strip left ``hook@`` and ``@keeps``, so they did not
        match ``hook`` and ``keeps``.
        """
        assert normalize_name("hook@@12") == "hook"
        assert normalize_name("__imp__hook@@0") == "hook"
        assert normalize_name("@keeps@4") == "keeps"
        assert normalize_name("foo@bar") == "foo@bar"
        # MSVC writes ASCII digits: a Unicode-digit tail is not decoration.
        assert normalize_name("foo@\u0661\u0662") == "foo@\u0661\u0662"

    def test_double_underscore_untouched(self) -> None:
        # "__imp" lacks the trailing underscore, so the __imp_ prefix doesn't match.
        assert normalize_name("__imp") == "__imp"
        assert normalize_name("__imp_foo") == "foo"

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            pytest.param("func_b", "func_b", id="already_normal"),
            pytest.param("FUNC_A", "func_a", id="case_insensitive"),
        ],
    )
    def test_plain_name(self, raw: str, expected: str) -> None:
        assert normalize_name(raw) == expected

    def test_unicode_nfc_nfd(self) -> None:
        # NFD (e + combining acute) and NFC (precomposed é) normalize identically
        nfc = "func_\u00e9"
        nfd = "func_\u0065\u0301"
        assert normalize_name(nfc) == normalize_name(nfd) == "func_\u00e9"

    def test_sharp_s_casefold(self) -> None:
        # str.lower leaves ß unmatched against SS; casefold unifies them.
        assert normalize_name("stra\u00dfe") == normalize_name("STRASSE") == "strasse"


class TestParseByteDelta:
    @pytest.mark.parametrize(
        ("text", "expected"),
        [
            pytest.param("(2B diff)", 2, id="small_diff"),
            pytest.param("24B diff:", 24, id="diff_with_colon"),
            pytest.param("229B vs 205B", 24, id="vs_pattern"),
            pytest.param("no delta here", None, id="none_for_unparseable"),
            pytest.param("", None, id="empty_string"),
        ],
    )
    def test_byte_delta(self, text: str, expected: int | None) -> None:
        assert parse_byte_delta(text) == expected

    def test_oversized_counts_read_as_none(self) -> None:
        # A hand-edited blocker with thousands of digits must not raise
        # past the interpreter int-conversion limit, nor overflow signed 64.
        assert parse_byte_delta("(" + "9" * 5000 + "B diff)") is None
        assert parse_byte_delta("9223372036854775808B diff") is None
        assert parse_byte_delta("9223372036854775807B diff") == 9223372036854775807
        assert parse_byte_delta("9" * 5000 + "B vs 1B") is None


class TestEstimateDifficulty:
    def test_ignored_symbol(self) -> None:
        level, reason = estimate_difficulty(100, "__imp_foo", ignored={"__imp_foo"})
        assert level == 0
        assert "ignored" in reason

    def test_library_module_small(self) -> None:
        cfg = SimpleNamespace(library_modules={"MSVCRT"})
        level, _ = estimate_difficulty(50, "f", module="MSVCRT", cfg=cfg)
        assert level == 2

    def test_library_module_large(self) -> None:
        cfg = SimpleNamespace(library_modules={"MSVCRT"})
        level, _ = estimate_difficulty(200, "f", module="MSVCRT", cfg=cfg)
        assert level == 3

    def test_size_tiers(self) -> None:
        assert estimate_difficulty(50, "f")[0] == 1
        assert estimate_difficulty(100, "f")[0] == 2
        assert estimate_difficulty(200, "f")[0] == 3
        assert estimate_difficulty(300, "f")[0] == 4
        assert estimate_difficulty(500, "f")[0] == 5

    def test_negative_size_reads_as_unknown_tiny(self) -> None:
        # Corrupt negative size must not stay on a separate path; clamp to 0
        # so it matches the unknown-extent band (same level as size 0).
        assert estimate_difficulty(-1, "f") == estimate_difficulty(0, "f")
        assert estimate_difficulty(True, "f") == estimate_difficulty(0, "f")  # type: ignore[arg-type]


class TestSanitizeName:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("FUN_10001000", "func_10001000"),
            ("my-func!name", "my_func_name"),
            ("123abc", "_123abc"),
            ("!!!", "unnamed"),
            ("a__b", "a_b"),
        ],
    )
    def test_sanitize_name(self, raw: str, expected: str) -> None:
        assert sanitize_name(raw) == expected

    def test_unicode_nfc_nfd_sanitization(self) -> None:
        # NFC and NFD yield the same ASCII name, the accented letter folded
        # to its base, not deleted.
        nfc = "caf\u00e9"
        nfd = "caf\u0065\u0301"
        assert sanitize_name(nfc) == sanitize_name(nfd) == "cafe"

    def test_accented_letters_fold_to_ascii_base(self) -> None:
        assert sanitize_name("\u00dcber") == "Uber"
        assert sanitize_name("na\u00efve") == "naive"
        assert sanitize_name("\u65e5\u672c\u8a9e") == "unnamed"

    def test_sharp_s_expands_before_decomposition(self) -> None:
        assert sanitize_name("stra\u00dfe") == "strasse"

    def test_punctuation_run_becomes_one_underscore(self) -> None:
        # A run of non-alphanumerics collapses to one underscore (no empty
        # runs the character sub alone leaves).
        assert sanitize_name("my.func!@#$") == "my_func"
        assert sanitize_name("my___func") == "my_func"

    def test_surrounding_underscores_stripped(self) -> None:
        assert sanitize_name("__my_func__") == "my_func"

    def test_empty_and_all_underscore_are_unnamed(self) -> None:
        assert sanitize_name("") == "unnamed"
        assert sanitize_name("   ") == "unnamed"
        assert sanitize_name("___") == "unnamed"

    def test_capped_at_64_chars(self) -> None:
        # The cap keeps identifiers within MSVC's limit; slicing after the
        # strip stops a leading underscore run eating the cap.
        assert len(sanitize_name("a" * 100)) == 64
        assert sanitize_name("_" * 10 + "b" * 100) == "b" * 64

    def test_cap_does_not_leave_trailing_underscore(self) -> None:
        # Stripped names never end in "_"; slicing at the cap must not
        # reintroduce one when the cut lands on the separator.
        assert sanitize_name("a" * 63 + "_b") == "a" * 63
        assert sanitize_name("a" * 63 + "_bcdef") == "a" * 63


class TestMakeFilename:
    def test_custom_name_wins(self) -> None:
        assert make_filename("FUN_10001000", custom_name="my_func") == "my_func.c"

    def test_fun_uses_hex(self) -> None:
        assert make_filename("FUN_10001000") == "func_10001000.c"

    def test_sanitized_ghidra_name(self) -> None:
        # sanitize_name preserves case; only special chars are replaced.
        assert make_filename("BitReverse") == "BitReverse.c"

    def test_crt_symbol_gets_its_own_file(self) -> None:
        # A CRT import's name is the file's subject; a prefix would bury it
        # under a directory the reversing guide never mentions.
        assert make_filename("memset") == "memset.c"

    def test_existing_prefix_is_kept_verbatim(self) -> None:
        assert make_filename("game_something") == "game_something.c"

    def test_custom_extension(self) -> None:
        cfg = SimpleNamespace(source_ext=".cpp")
        assert make_filename("FUN_10001000", cfg=cfg) == "func_10001000.cpp"

    def test_custom_name_accented_letters_fold(self) -> None:
        assert make_filename("FUN_10001000", custom_name="caf\u00e9") == "cafe.c"
        assert make_filename("FUN_10001000", custom_name="\u00dcber") == "Uber.c"
        assert make_filename("FUN_10001000", custom_name="stra\u00dfe") == "strasse.c"


class TestMakeFilenameWindowsReserved:
    """Windows reserves device basenames on every directory: ``aux.c`` etc.
    cannot be created there, so generated filenames get a trailing underscore
    for portability. Symbol names retain the spelling needed for byte matching."""

    def test_aux_gets_underscore(self) -> None:
        assert make_filename("aux") == "aux_.c"

    def test_reserved_is_case_insensitive(self) -> None:
        assert make_filename("AUX") == "AUX_.c"
        assert make_filename("Con") == "Con_.c"

    def test_all_reserved_families(self) -> None:
        for name in ("con", "prn", "aux", "nul", "com1", "com9", "lpt1", "lpt9"):
            assert make_filename(name) == f"{name}_.c"

    def test_near_misses_unchanged(self) -> None:
        assert make_filename("console") == "console.c"
        assert make_filename("aux_buffer") == "aux_buffer.c"
        assert make_filename("com10") == "com10.c"
        assert make_filename("lpt0") == "lpt0.c"

    def test_custom_name_guarded(self) -> None:
        assert make_filename("FUN_10001000", custom_name="nul") == "nul_.c"

    def test_dotted_reserved_stem_guarded(self) -> None:
        # Win32 reads only the stem before the first dot: ``nul.best.c``
        # is the null device, so the underscore lands before the dot.
        from rebrew.naming import avoid_windows_reserved

        assert avoid_windows_reserved("CON.txt") == "CON_.txt"
        assert avoid_windows_reserved("nul.best.c") == "nul_.best.c"
        assert avoid_windows_reserved("com10.txt") == "com10.txt"

    def test_symbol_sanitization_not_guarded(self) -> None:
        assert sanitize_name("aux") == "aux"

    def test_binsync_sanitize_name_guards_device_stems(self) -> None:
        from rebrew.binsync.serial import sanitize_name as binsync_sanitize_name

        assert binsync_sanitize_name("CON") == "CON_"
        assert binsync_sanitize_name("nul") == "nul_"
        assert binsync_sanitize_name("MyStruct") == "MyStruct"


class TestDetectUnmatchablePatterns:
    def _run(self, monkeypatch, raw: bytes, size: int, name: str = "") -> str | None:
        from rebrew.naming import detect_unmatchable

        binary = SimpleNamespace()
        monkeypatch.setattr("rebrew.naming.extract_bytes_at_va", lambda *a, **k: raw)
        return detect_unmatchable(0x1000, size, binary, name=name)

    def test_single_ret(self, monkeypatch) -> None:
        assert self._run(monkeypatch, b"\xc3\x90\x90", 2) == "single-byte RET stub"

    def test_int3_padding(self, monkeypatch) -> None:
        assert self._run(monkeypatch, b"\xcc\xcc\xcc", 2) == "INT3 padding"

    def test_nop_padding(self, monkeypatch) -> None:
        assert self._run(monkeypatch, b"\x90\x90\x90", 2) == "NOP padding"

    def test_iat_jmp_thunk(self, monkeypatch) -> None:
        assert self._run(monkeypatch, b"\xff\x25\x00\x10\x00\x00", 6) == "IAT jmp [addr] thunk"

    def test_seh_handler(self, monkeypatch) -> None:
        assert (
            self._run(monkeypatch, b"\x64\xa1\x00\x00\x00\x00\x8b\x00", 8)
            == "SEH handler (fs:[0] access)"
        )

    def test_bt_instruction(self, monkeypatch) -> None:
        # 0f a3 c8 = bt eax, ecx
        assert self._run(monkeypatch, b"\x0f\xa3\xc8\xc3", 4) == "ASM-origin CRT (BT/BTS)"

    def test_repne_scasb(self, monkeypatch) -> None:
        assert self._run(monkeypatch, b"\xf2\xae\xc3", 3) == "ASM-origin CRT (repne scasb)"

    def test_rep_movsb(self, monkeypatch) -> None:
        assert self._run(monkeypatch, b"\xf3\xa4\xc3", 3) == "ASM-origin CRT (rep movs)"

    def test_normal_code_returns_none(self, monkeypatch) -> None:
        assert self._run(monkeypatch, b"\x55\x8b\xec\x5d\xc3", 5) is None

    @pytest.mark.parametrize(
        ("raw", "size"),
        [(b"\xc3\x00", 2), (b"\xff\x25\x00\x10\x00\x00\x00\x00", 8), (b"\x64\xa1" + bytes(6), 8)],
    )
    def test_x86_patterns_are_not_applied_to_other_arches(
        self, monkeypatch, raw: bytes, size: int
    ) -> None:
        """x86 opcode bytes mean nothing in a MIPS function (D-engines10-1004)."""
        import capstone

        from rebrew.naming import detect_unmatchable

        monkeypatch.setattr("rebrew.naming.extract_bytes_at_va", lambda *a, **k: raw)
        mode = capstone.CS_MODE_MIPS32 | capstone.CS_MODE_BIG_ENDIAN
        assert (
            detect_unmatchable(
                0x1000, size, SimpleNamespace(), cs_arch=capstone.CS_ARCH_MIPS, cs_mode=mode
            )
            is None
        )


class TestDetectUnmatchableConfig:
    def test_iat_thunk_config(self) -> None:
        from rebrew.naming import detect_unmatchable

        assert detect_unmatchable(0x1000, 10, None, iat_thunks={0x1000}) == "IAT thunk (config)"

    def test_ignored_symbol(self) -> None:
        from rebrew.naming import detect_unmatchable

        assert (
            detect_unmatchable(0x1000, 10, None, ignored_symbols={"_chkstk"}, name="_chkstk")
            == "ignored symbol: _chkstk"
        )

    def test_no_binary_returns_none(self) -> None:
        from rebrew.naming import detect_unmatchable

        assert detect_unmatchable(0x1000, 10, None) is None

    def test_no_bytes_returns_none(self, monkeypatch) -> None:
        from rebrew.naming import detect_unmatchable

        monkeypatch.setattr("rebrew.naming.extract_bytes_at_va", lambda *a, **k: None)
        assert detect_unmatchable(0x1000, 10, SimpleNamespace()) is None


class TestNeighborFileSkipsHeaders:
    def test_library_header_is_not_an_append_target(self) -> None:
        """`covered_vas`/`load_existing_vas` include `library_*.h` markers, and
        this result becomes a `skeleton --append` target — appending C into a
        header."""
        from rebrew.naming import find_neighbor_file

        assert find_neighbor_file(0x1050, {0x1000: "library_crt.h"}) is None
        # A .c neighbour is still returned.
        assert find_neighbor_file(0x1050, {0x1000: "func_a.c"}) == "func_a.c"
        # The nearest APPENDABLE neighbour wins over a closer header.
        assert (
            find_neighbor_file(0x1050, {0x1040: "library_crt.h", 0x1080: "func_a.c"}) == "func_a.c"
        )
        # Same rule when the closer header is the LEFT neighbour: the
        # appendable file just beyond it is still the nearest appendable.
        assert (
            find_neighbor_file(0x1050, {0x1000: "func_a.c", 0x1040: "library_crt.h"}) == "func_a.c"
        )
        # Headers on both sides do not hide an appendable file beyond them.
        assert (
            find_neighbor_file(
                0x1050,
                {0x1000: "func_a.c", 0x1040: "library_crt.h", 0x1060: "library_ieee.h"},
            )
            == "func_a.c"
        )


class TestInsideAnnotatedVasLanes:
    def test_numpy_lanes_match_scalar_on_random_spans(self) -> None:
        """At/above the numpy threshold the lanes equal the scalar predicate.

        ``inside_annotated_vas`` switches at >=4096 spans and >=1024 probes
        to searchsorted over prefix-max ends; a lane drift there drops or
        invents pseudo-functions in status/todo. Compared exactly against
        the strict-interior scalar form on random overlapping, inverted
        and duplicate spans, including probes on span boundaries.
        """
        import random

        from rebrew.naming import inside_annotated_vas

        rng = random.Random(3)
        for n_spans in (4096, 5000):
            existing: dict[int, dict[str, str]] = {}
            for _ in range(n_spans):
                va = rng.randint(0, 100_000)
                existing[va] = {"size": str(rng.randint(-5, 5000))}
            funcs = [SimpleNamespace(va=rng.randint(0, 100_000)) for _ in range(2000)]
            funcs += [SimpleNamespace(va=v) for v in list(existing)[:50]]
            # Endpoint probes: span end is outside, end-1 inside. An isolated
            # span makes probe==end hit a lane whose prefix-max end is that
            # probe (random spans can nest it in a wider span, hiding an
            # off-by-one).
            existing[900_000] = {"size": "100"}
            funcs += [SimpleNamespace(va=900_100), SimpleNamespace(va=900_099)]
            spans = [
                (va, va + int(info["size"]))
                for va, info in existing.items()
                if info["size"].strip().isdecimal()
            ]
            probes = {f.va for f in funcs if f.va not in existing}
            want = {p for p in probes if any(s < p < e for s, e in spans)}
            assert inside_annotated_vas(funcs, existing) == want

    def test_numpy_lanes_forced_when_numpy_imported(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """The lane gate needs numpy imported; forcing it must keep the scalar result.

        ``inside_annotated_vas`` takes the NumPy lanes only when numpy is
        already in ``sys.modules`` (or at 100k spans), so the threshold
        test above runs the scalar predicate against itself in a worker
        where nothing imported numpy. Importing numpy first forces the
        lanes; the scalar oracle must still agree exactly. The import
        assert proves the lanes ran (a drift in the searchsorted /
        prefix-max lanes would drop or invent pseudo-functions).
        """
        import random
        import sys

        np = pytest.importorskip("numpy")
        monkeypatch.setitem(sys.modules, "numpy", np)

        from rebrew.naming import inside_annotated_vas

        rng = random.Random(31)
        for n_spans in (4096, 5000):
            existing: dict[int, dict[str, str]] = {}
            for _ in range(n_spans):
                va = rng.randint(0, 100_000)
                existing[va] = {"size": str(rng.randint(-5, 5000))}
            existing[900_000] = {"size": "100"}
            funcs = [SimpleNamespace(va=rng.randint(0, 100_000)) for _ in range(2000)]
            funcs += [SimpleNamespace(va=v) for v in list(existing)[:50]]
            funcs += [SimpleNamespace(va=900_100), SimpleNamespace(va=900_099)]
            spans = [
                (va, va + int(info["size"]))
                for va, info in existing.items()
                if info["size"].strip().isdecimal()
            ]
            probes = {f.va for f in funcs if f.va not in existing}
            want = {p for p in probes if any(s < p < e for s, e in spans)}
            assert "numpy" in sys.modules
            assert inside_annotated_vas(funcs, existing) == want


class TestClipToNextStartLanes:
    def test_bool_size_reads_as_unknown_extent(self) -> None:
        import rebrew.naming as naming_mod

        # ``max(0, True)`` is True; writing it back made the next clip treat
        # the entry as a 1-byte span (va+True). Non-int sizes stay 0.
        funcs = [
            SimpleNamespace(va=0x1000, size=True),
            SimpleNamespace(va=0x1100, size=0x40),
        ]
        naming_mod._clip_to_next_start(funcs, set())
        assert funcs[0].size == 0
        assert funcs[1].size == 0x40

    def test_batch_lanes_match_scalar_clip_on_random_inventory(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """At/above 4096 funcs with numpy imported, ``_clip_to_next_start`` equals scalar ``clip_span``.

        The gate delegates to ``clip_spans_batch`` (tested in isolation);
        a drift in the gate's va/size lists or the in-place assign would
        clip inventoried sizes wrong while the batch test stays green.
        Overlapping, inverted (negative) and duplicate-VA entries and
        annotated-only starts must agree exactly.
        """
        import random
        import sys

        np = pytest.importorskip("numpy")
        import rebrew.naming as naming_mod
        from rebrew.utils import clip_span

        monkeypatch.setitem(sys.modules, "numpy", np)
        rng = random.Random(41)
        for n in (4096, 5000):
            funcs = [
                SimpleNamespace(va=rng.randint(0, 100_000), size=rng.randint(-5, 5000))
                for _ in range(n)
            ]
            # Duplicate VA: both entries clip at the same next start.
            funcs[1].va = funcs[0].va
            annotated = {rng.randint(0, 100_000) for _ in range(100)}
            starts = sorted({f.va for f in funcs} | annotated)
            want = [clip_span(starts, f.va, max(f.size, 0)) for f in funcs]
            assert "numpy" in sys.modules
            naming_mod._clip_to_next_start(funcs, annotated)
            assert [f.size for f in funcs] == want


class TestUnmatchableStopsAtFunctionEnd:
    def test_next_functions_bytes_do_not_mark_this_one(self, monkeypatch) -> None:
        """`raw` is max(size, 8) bytes; scanning past `size` let the NEXT
        function's first instruction mark an ordinary 6-byte C function as
        unmatchable (dropping it from `todo`)."""
        raw = bytes.fromhex("55 8b ec 33 c0 5d") + bytes.fromhex("0f a3 c8")  # ...; bt eax, ecx
        binary = SimpleNamespace()
        monkeypatch.setattr("rebrew.naming.extract_bytes_at_va", lambda *a, **k: raw)
        from rebrew.naming import detect_unmatchable

        assert detect_unmatchable(0x1000, 6, binary) is None

"""Tests for :mod:`rebrew.matching.climb` -- statement chunking and the hill-climb search.

The CLI layer needs a project and a docker compile, so these drive the search
itself through ``_climb`` with a stub scorer: that is where the logic lives, and
the stub makes the expected winning order explicit.
"""

from __future__ import annotations

import difflib
import os
import random
import re
import signal
import subprocess
import sys
from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import SourceFixture, write_source

import rebrew.compare.alignment
import rebrew.matching.climb
from rebrew.matching.climb import _climb, _statements, _swap, _within_size_budget, function_span
from rebrew.utils import SOURCE_BACKUP_DIRNAME

REPO_SRC = str(Path(rebrew.matching.climb.__file__).resolve().parents[1])

SOURCE = SourceFixture(
    "/* ADDRESS: SERVER 0x10001000 */\n// demo\nint demo(int arg)\n{\n\tint a;\n\ta = arg;\n\n\tif (a > 3) {\n\t\ta = 5;\n\t}\n\n\tb = a;\n\treturn b;\n}\n",
    {"SERVER.0x10001000": {"kind": "FUNCTION"}},
)


def _lines() -> list[str]:
    return SOURCE.splitlines(keepends=True)


class TestFunctionSpan:
    def test_span_covers_body_to_closing_brace(self) -> None:
        lines = _lines()
        lo, hi = function_span(lines, "_demo")
        assert lines[lo].startswith("int demo(int arg)")
        assert lines[hi].strip() == "}"

    def test_symbol_without_leading_underscore(self) -> None:
        lo, _ = function_span(_lines(), "demo")
        assert "demo" in _lines()[lo]

    def test_stdcall_decoration_is_stripped(self) -> None:
        # `_demo@4` is the decorated name of `demo`; the source never writes
        # the "@4", so the lookup must strip it as well as the leading `_`.
        lines = _lines()
        lo, hi = function_span(lines, "_demo@4")
        assert lines[lo].startswith("int demo(int arg)")
        assert lines[hi].strip() == "}"

    def test_vectorcall_and_fastcall_decoration_is_stripped(self) -> None:
        """``hook@@12`` and ``@keeps@4`` name the C functions ``hook`` and ``keeps``.

        One ``@N`` strip looked for ``hook@`` and ``@keeps``, so the
        definition was not found.
        """
        lines = ("void __vectorcall hook(int a, int b, int c)\n{\n\treturn;\n}\n").splitlines(
            keepends=True
        )
        lo, hi = function_span(lines, "hook@@12")
        assert lines[lo].startswith("void __vectorcall hook(")
        assert lines[hi].strip() == "}"

        lines = ("void __fastcall keeps(int a)\n{\n\treturn;\n}\n").splitlines(keepends=True)
        lo, hi = function_span(lines, "@keeps@4")
        assert lines[lo].startswith("void __fastcall keeps(")
        assert lines[hi].strip() == "}"

    def test_prototype_before_definition_is_skipped(self) -> None:
        lines = (
            "int demo(int arg);\n"
            "\n"
            "struct Thing {\n"
            "\tint a;\n"
            "\tint b;\n"
            "};\n"
            "\n"
            "int demo(int arg)\n"
            "{\n"
            "\treturn arg;\n"
            "}\n"
        ).splitlines(keepends=True)
        lo, hi = function_span(lines, "demo")
        assert lines[lo].startswith("int demo(int arg)") and not lines[lo].rstrip().endswith(";")
        assert lines[hi].strip() == "}"


class TestStatements:
    def test_multiline_block_is_one_statement(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))
        texts = ["".join(lines[a : b + 1]).strip() for a, b in chunks]
        assert "int a;" in texts[0]
        assert any(t.startswith("if (a > 3)") and t.endswith("}") for t in texts), texts

    def test_declaration_and_assignment_are_separate(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))
        texts = ["".join(lines[a : b + 1]).strip() for a, b in chunks]
        assert texts[0] == "int a;"
        assert texts[1] == "a = arg;"

    def test_nested_braces_do_not_split(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))
        joined = ["".join(lines[a : b + 1]) for a, b in chunks]
        assert sum(1 for text in joined if text.lstrip().startswith("if (a > 3)")) == 1


class TestScoreAligned:
    def _result(self, monkeypatch):
        from types import SimpleNamespace

        import rebrew.binary.analysis

        result = SimpleNamespace(
            obj_bytes=b"obj", full_obj_size=12, full_obj_bytes=None, reloc_offsets=[]
        )
        monkeypatch.setattr(rebrew.matching.climb, "compile_and_compare", lambda *a, **k: result)
        return result, rebrew.binary.analysis

    def test_score_includes_full_object_tail(self, monkeypatch, tmp_path) -> None:
        from types import SimpleNamespace

        result, _ = self._result(monkeypatch)
        target = b"\x50\x58\xc3"
        result.obj_bytes = b"\x90\x50\x58"
        result.full_obj_bytes = result.obj_bytes + b"\xc3"
        result.full_obj_size = 4
        cfg = SimpleNamespace()
        score, size = rebrew.matching.climb._score_aligned(
            cfg,
            tmp_path / "f.c",
            "_f",
            target,
            "",
            {},
            0x401000,
            None,
            rebrew.compare.alignment.instruction_texts(cfg, target, 0x401000),
        )
        assert score == (3 + 1) * 5 - 1
        assert size == 4

    def test_score_is_pairs_dominated_with_hunks_as_tie_break(self, monkeypatch, tmp_path) -> None:
        """Pairs dominate the score: distance first, region count breaks ties.

        Scoring aligned bytes instead let one long instruction outweigh two
        short ones (1886 -> 2004 bytes was worth only 740 -> 743 pairs), and
        pairs alone tied two candidates that differ in how many places they
        differ.
        """
        from types import SimpleNamespace

        _result, nd = self._result(monkeypatch)

        def insn(mnemonic: str, op: str = "") -> object:
            return SimpleNamespace(mnemonic=mnemonic, op_str=op)

        streams = {
            b"obj": [insn("mov"), insn("ret"), insn("call", "0x1")],
            b"target": [insn("mov"), insn("ret"), insn("jmp", "0x2")],
        }
        monkeypatch.setattr(nd, "disasm_insns", lambda code, *a, **k: list(streams[code]))
        cfg = SimpleNamespace(capstone_arch="CS_ARCH_X86", capstone_mode="CS_MODE_32")

        score, obj_len = rebrew.matching.climb._score_aligned(
            cfg,
            tmp_path / "f.c",
            "_f",
            b"target",
            "/O2",
            {},
            0x1000,
            None,
            rebrew.compare.alignment.instruction_texts(cfg, b"target", 0x1000),
        )

        assert score == (2 + 1) * 5 - 1  # two pairs, one hunk, scale len(target) + 2
        assert obj_len == 12

    def test_more_pairs_win_regardless_of_hunk_count(self, monkeypatch, tmp_path) -> None:
        """A fixed ``pairs * 1000`` let >1000 hunks outweigh a whole pair.

        Against a 2200-instruction target, 1002 scattered one-instruction
        replacements (1198 pairs) must beat one 1003-instruction deletion
        (1197 pairs, one hunk).
        """
        from types import SimpleNamespace

        _result, nd = self._result(monkeypatch)

        def insn(mnemonic: str, op: str = "") -> object:
            return SimpleNamespace(mnemonic=mnemonic, op_str=op)

        target = [i for n in range(1100) for i in (insn("mov"), insn("t", f"{n}"))]
        scattered = [
            i for n in range(1100) for i in (insn("mov"), insn("c" if n < 1002 else "t", f"{n}"))
        ]
        streams = {b"target": target, b"scattered": scattered, b"deleted": target[:-1003]}
        monkeypatch.setattr(nd, "disasm_insns", lambda code, *a, **k: list(streams[code]))
        cfg = SimpleNamespace(capstone_arch="CS_ARCH_X86", capstone_mode="CS_MODE_32")

        def score_of(obj: bytes) -> tuple[float, int]:
            _result.obj_bytes = obj
            score = rebrew.matching.climb._score_aligned(
                cfg,
                tmp_path / "f.c",
                "_f",
                b"target",
                "/O2",
                {},
                0x1000,
                None,
                rebrew.compare.alignment.instruction_texts(cfg, b"target", 0x1000),
            )[0]
            return score, rebrew.compare.alignment.AlignedMatcher.last_visits

        scattered, scattered_visits = score_of(b"scattered")
        deleted, deleted_visits = score_of(b"deleted")
        assert scattered > deleted > 0.0
        # Half the stream is "mov". difflib's index walk reads every copy on
        # both sides per longest-match pass, and the scattered candidate needs
        # one pass per isolated mov. The counter (token positions read) ignores load.
        quadratic_pass = 1100 * 1100
        assert scattered_visits < quadratic_pass
        assert deleted_visits < quadratic_pass


class TestAlignedMatcher:
    """The climb aligner returns optimal LCS blocks and reconstructs right from left."""

    def test_blocks_and_opcodes_are_optimal_lcs(self) -> None:
        from rapidfuzz.distance import LCSseq

        from rebrew.compare.alignment import AlignedMatcher

        streams: list[tuple[list[str], list[str]]] = [
            ([], []),
            (["mov"], ["mov"]),
            (["mov"], ["ret"]),
            (["mov", "t0"] * 20, ["mov", "c"] * 8 + ["mov", "t0"] * 12),
            (["mov"] * 30, ["mov"] * 30),
            (["mov"] * 30, ["mov"] * 10),
            (["a", "b", "a", "b"], ["a", "b", "x", "a", "b"]),
        ]
        rng = random.Random(0)
        alphabet = ["mov", "push", "pop", "call", "ret", "only"]
        for length in (1, 2, 8, 40):
            for _ in range(15):
                streams.append(
                    (
                        [rng.choice(alphabet) for _ in range(length)],
                        [rng.choice(alphabet) for _ in range(length + 3)],
                    )
                )
        for left, right in streams:
            got = AlignedMatcher(a=left, b=right, autojunk=False)
            ref = difflib.SequenceMatcher(a=left, b=right, autojunk=False)
            blocks = list(got.get_matching_blocks())
            assert blocks[-1] == difflib.Match(len(left), len(right), 0)
            matched = sum(b.size for b in blocks)
            assert matched == LCSseq.similarity(left, right)
            assert matched >= sum(b.size for b in ref.get_matching_blocks())
            rebuilt: list[str] = []
            for tag, i1, i2, j1, j2 in got.get_opcodes():
                if tag == "equal":
                    assert left[i1:i2] == right[j1:j2]
                    rebuilt.extend(left[i1:i2])
                elif tag in ("replace", "insert"):
                    rebuilt.extend(right[j1:j2])
            assert rebuilt == right


class TestSwap:
    def test_swaps_two_statement_ranges(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))
        swapped = _swap(lines, chunks[0], chunks[1])
        texts = ["".join(swapped[a : b + 1]).strip() for a, b in chunks]
        assert texts[0] == "a = arg;"
        assert texts[1] == "int a;"


class TestSizeBudget:
    """Matched bytes alone can be raised by emitting more code, so a candidate
    is admissible only while it stays within the function's own divergence from
    the target's length."""

    def test_compiling_candidate_inside_budget_is_kept(self) -> None:
        assert _within_size_budget(900.0, 3681, 3689, 8)

    def test_candidate_that_grows_further_is_refused(self) -> None:
        assert not _within_size_budget(861.0, 3706, 3689, 8)

    def test_candidate_that_shrinks_closer_is_kept(self) -> None:
        assert _within_size_budget(500.0, 3689, 3689, 8)

    def test_exact_length_raises_the_bar_to_zero(self) -> None:
        assert _within_size_budget(2434.0, 2434, 2434, 0)
        assert not _within_size_budget(2433.0, 2433, 2434, 0)

    def test_failed_compile_is_refused_whatever_the_length(self) -> None:
        assert not _within_size_budget(-1.0, 3689, 3689, 8)


class TestClimb:
    def test_finds_the_swap_the_scorer_prefers(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))
        want = _swap(lines, chunks[0], chunks[1])

        def score(candidate: list[str]) -> float:
            return 100.0 if candidate == want else 0.0

        result, best, moves = _climb(lines, chunks, score, passes=2, symbol="demo")
        assert result == want
        assert best == 100.0
        assert len(moves) == 1

    def test_leaves_the_source_alone_when_nothing_improves(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))

        def score(_: list[str]) -> float:
            return 42.0

        result, best, moves = _climb(lines, chunks, score, passes=2, symbol="demo")
        assert result == lines
        assert best == 42.0
        assert moves == []

    def test_nan_baseline_still_accepts_a_finite_improvement(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))
        want = _swap(lines, chunks[0], chunks[1])
        calls = 0

        def score(candidate: list[str]) -> float:
            nonlocal calls
            calls += 1
            # First call is the baseline; NaN > x is always false, so without
            # a usable-score gate the climb would refuse every swap.
            if calls == 1:
                return float("nan")
            return 100.0 if candidate == want else 0.0

        result, best, moves = _climb(lines, chunks, score, passes=2, symbol="demo")
        assert result == want
        assert best == 100.0
        assert len(moves) == 1

    def test_stops_after_one_sweep_without_improvement(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))
        calls = 0

        def score(_: list[str]) -> float:
            nonlocal calls
            calls += 1
            return 0.0

        _climb(lines, chunks, score, passes=5, symbol="demo")
        # one baseline call plus a single sweep over the adjacent pairs
        assert calls == 1 + max(len(chunks) - 1, 0)

    def test_on_move_reports_each_accepted_move(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))
        want = _swap(lines, chunks[0], chunks[1])
        seen: list[dict[str, int | float]] = []

        def score(candidate: list[str]) -> float:
            return 100.0 if candidate == want else 0.0

        _climb(lines, chunks, score, passes=1, symbol="demo", on_move=seen.append)
        assert [move["index"] for move in seen] == [0]
        assert seen[0]["after"] == 100.0

    def test_passes_below_one_is_rejected_not_a_silent_no_search(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        # passes<=0 never sweeps: the CLI would compile a baseline, spend a
        # toolchain run, and report 0 moves as done. Invoke main() directly:
        # climb's group-style callback cannot parse positional-then-option
        # (see run_standalone), so CliRunner never reaches the option.
        from types import SimpleNamespace

        import typer

        import rebrew.matching.climb as climb_mod

        source = tmp_path / "demo.c"
        write_source(
            source,
            "/* ADDRESS: SERVER 0x1000 */\n"
            "int demo(int arg)\n{\n\tint a;\n\ta = arg;\n\treturn a;\n}\n",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        cfg = SimpleNamespace(
            root=str(tmp_path), metadata_dir=str(tmp_path), target_binary=str(tmp_path / "t.bin")
        )
        ann = SimpleNamespace(symbol="demo", size=4, va=0x1000, module="SERVER", cflags=None)
        scored: list[int] = []

        def _score(*_args: object, **_kwargs: object) -> tuple[float, int]:
            scored.append(1)
            return 2.0, 4

        monkeypatch.setattr(climb_mod, "require_config", lambda **kw: cfg)
        monkeypatch.setattr(climb_mod, "target_module", lambda c: "SERVER")
        monkeypatch.setattr(climb_mod, "read_source_bindings", lambda *a, **k: [ann])
        monkeypatch.setattr(climb_mod, "extract_raw_bytes", lambda *a: bytes([0x90] * 4))
        monkeypatch.setattr(
            climb_mod, "resolve_compile_overrides", lambda *a, **k: ("msvc-6.0", "")
        )
        monkeypatch.setattr(climb_mod, "build_name_to_va", lambda c: {})
        monkeypatch.setattr(climb_mod, "_score", _score)

        for bad in (0, -1):
            with pytest.raises(typer.Exit) as excinfo:
                climb_mod.main(
                    source=str(source),
                    va=None,
                    symbol=None,
                    size=None,
                    cflags=None,
                    passes=bad,
                    objective="positional",
                    dry_run=True,
                    json_output=True,
                    target=None,
                )
            assert excinfo.value.exit_code == 2, bad
        assert scored == [], "a rejected --passes must not compile/score anything"

    def test_no_progress_callback_when_nothing_is_kept(self) -> None:
        lines = _lines()
        chunks = _statements(lines, *function_span(lines, "demo"))
        seen: list[dict[str, int | float]] = []

        def score(_: list[str]) -> float:
            return 7.0

        _climb(lines, chunks, score, passes=1, symbol="demo", on_move=seen.append)
        assert seen == []


class TestCommentAndLiteralSafety:
    """Depth/statement tracking must ignore comments and string/char literals."""

    def test_line_comment_inside_string_is_not_stripped(self) -> None:
        lines = (
            'int demo(int arg)\n{\n\tconst char *url = "http://example/x";\n\treturn arg;\n}\n'
        ).splitlines(keepends=True)
        lo, hi = function_span(lines, "demo")
        chunks = _statements(lines, lo, hi)
        texts = ["".join(lines[a : b + 1]).strip() for a, b in chunks]
        assert texts[0] == 'const char *url = "http://example/x";'
        assert texts[1] == "return arg;"
        assert lines[hi].strip() == "}"

    def test_braces_inside_string_do_not_change_depth(self) -> None:
        lines = ('int demo(void)\n{\n\tputs("{");\n\treturn 0;\n}\n').splitlines(keepends=True)
        lo, hi = function_span(lines, "demo")
        chunks = _statements(lines, lo, hi)
        assert lines[hi].strip() == "}"
        texts = ["".join(lines[a : b + 1]).strip() for a, b in chunks]
        assert texts[0] == 'puts("{");'
        assert texts[1] == "return 0;"

    def test_multiline_block_comment_braces_ignored(self) -> None:
        lines = (
            "/* decompiled reference:\n"
            "int demo(void) {\n"
            "    if (x) { y(); }\n"
            "}\n"
            "*/\n"
            "int demo(void)\n"
            "{\n"
            "\treturn 0;\n"
            "}\n"
        ).splitlines(keepends=True)
        lo, hi = function_span(lines, "demo")
        assert lo == 5 and lines[lo].startswith("int demo(void)")
        assert lines[hi].strip() == "}"
        assert len(_statements(lines, lo, hi)) == 1


class TestRestoreOnSignal:
    """Scoring writes candidates into the real source, so a signal that skips
    the normal and exception paths must still put the original back."""

    def test_partial_signal_install_restores_the_first(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import signal

        from rebrew.matching.climb import _install_restore_handler

        watched = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
        before = {number: signal.getsignal(number) for number in watched}
        real = signal.signal
        installs = 0

        def wrapped(number: int, handler: object) -> object:
            nonlocal installs
            if callable(handler):
                installs += 1
                if installs == 2:
                    raise RuntimeError("second signal failed")
            return real(number, handler)

        monkeypatch.setattr(signal, "signal", wrapped)
        try:
            with pytest.raises(RuntimeError, match="second signal failed"):
                _install_restore_handler(tmp_path / "probe.c", "int demo;\n", "utf-8")
            assert {number: signal.getsignal(number) for number in watched} == before
        finally:
            monkeypatch.undo()
            for number, handler in before.items():
                real(number, handler)

    def test_install_and_remove_off_main_thread_are_noops(self, tmp_path: Path) -> None:
        """``signal.signal`` raises off the main thread; embedding the climb
        on a worker must degrade to no handler, not crash before scoring."""
        import threading

        from rebrew.matching.climb import _install_restore_handler, _remove_restore_handler

        watched = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
        before = {number: signal.getsignal(number) for number in watched}
        from thread_util import join_all

        outcome: list[dict[int, object]] = []
        errors: list[BaseException] = []

        def work() -> None:
            try:
                previous = _install_restore_handler(tmp_path / "probe.c", "int demo;\n", "utf-8")
                outcome.append(previous)
                _remove_restore_handler(previous)
            except BaseException as exc:  # surfaced by the assertion below
                errors.append(exc)

        worker = threading.Thread(target=work)
        worker.start()
        join_all([worker], timeout=10)
        assert errors == []
        assert outcome == [{}]
        assert {number: signal.getsignal(number) for number in watched} == before

    def test_sigterm_restores_the_source(self, tmp_path: Path) -> None:
        source = tmp_path / "probe.c"
        original = "int demo(void) { return 0; }\n"
        write_source(source, original)
        script = tmp_path / "probe.py"
        script.write_text(
            "import os, signal, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {REPO_SRC!r})\n"
            "from rebrew.matching.climb import _install_restore_handler\n"
            "path = Path(sys.argv[1])\n"
            "original = path.read_text()\n"
            "_install_restore_handler(path, original, 'utf-8')\n"
            "path.write_text('int demo(void) { return 1; }\\n')\n"
            "os.kill(os.getpid(), signal.SIGTERM)\n"
        )
        proc = subprocess.run(
            [sys.executable, str(script), str(source)],
            capture_output=True,
            env={**os.environ, "PYTHONPATH": REPO_SRC},
            timeout=60,
        )
        assert proc.returncode == -signal.SIGTERM
        assert source.read_text() == original

    def test_sigkill_leaves_the_pre_run_copy_on_disk(self, tmp_path: Path) -> None:
        """SIGKILL runs no handler and no finally, so the copy of the source
        written before the sweep is the only way back to the pre-run bytes."""
        source = tmp_path / "probe.c"
        original = "int demo(void) { return 0; }\n"
        write_source(source, original)
        backup_dir = tmp_path / ".rebrew" / SOURCE_BACKUP_DIRNAME
        script = tmp_path / "probe.py"
        script.write_text(
            "import os, signal, sys\n"
            "from pathlib import Path\n"
            f"sys.path.insert(0, {REPO_SRC!r})\n"
            "from rebrew.utils import SOURCE_BACKUP_DIRNAME, source_backup\n"
            "path = Path(sys.argv[1])\n"
            "original = path.read_text()\n"
            "with source_backup(path, original, 'utf-8',\n"
            "                 path.parent / '.rebrew' / SOURCE_BACKUP_DIRNAME, label='demo'):\n"
            "    path.write_text('int demo(void) { return 1; }\\n')\n"
            "    os.kill(os.getpid(), signal.SIGKILL)\n"
        )
        proc = subprocess.run(
            [sys.executable, str(script), str(source)],
            capture_output=True,
            env={**os.environ, "PYTHONPATH": REPO_SRC},
            timeout=60,
        )
        assert proc.returncode == -signal.SIGKILL
        assert [p.read_text() for p in backup_dir.glob("*.orig")] == [original]

    def test_error_exit_paths_leave_handlers_alone(self, tmp_path: Path, monkeypatch) -> None:
        """The span/chunks error exits fire before the restore handler is
        installed, so no inverse is owed there. An install above those checks
        leaked the handler: error_exit raised out without the finally that
        removes it."""
        from types import SimpleNamespace

        from typer.testing import CliRunner

        import rebrew.matching.climb as climb_mod

        source = tmp_path / "demo.c"
        write_source(
            source,
            "/* ADDRESS: SERVER 0x1000 */\nint demo(void)\n{\n    return 0;\n}\n",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        cfg = SimpleNamespace(metadata_dir=str(tmp_path), target_binary=str(tmp_path / "t.bin"))
        ann = SimpleNamespace(symbol="demo", size=4, va=0x1000, module="SERVER", cflags=None)
        monkeypatch.setattr(climb_mod, "require_config", lambda **kw: cfg)
        monkeypatch.setattr(climb_mod, "target_module", lambda c: "SERVER")
        monkeypatch.setattr(climb_mod, "read_source_bindings", lambda *a, **k: [ann])
        monkeypatch.setattr(climb_mod, "extract_raw_bytes", lambda *a: b"\x90\x90\x90\x90")
        monkeypatch.setattr(
            climb_mod, "resolve_compile_overrides", lambda *a, **k: ("msvc-6.0", "")
        )
        monkeypatch.setattr(climb_mod, "build_name_to_va", lambda c: {})

        before = signal.getsignal(signal.SIGTERM)
        result = CliRunner().invoke(climb_mod.app, [str(source)])
        # Pin the refusal itself: any nonzero exit (an earlier crash, a usage
        # error) would satisfy ``!= 0`` while the handler check below still
        # passed, so a broken span check could hide behind this test.
        assert result.exit_code == 2, result.output  # EXIT_ERROR via error_exit
        assert "nothing to climb: fewer than two top-level statements" in result.output
        assert signal.getsignal(signal.SIGTERM) is before

    def test_resolves_per_function_toolchain(self, tmp_path: Path, monkeypatch) -> None:
        """The function's TOML TOOLCHAIN reaches resolve_compile_overrides;
        dropping it scored the climb under the project default compiler."""
        from types import SimpleNamespace

        from typer.testing import CliRunner

        import rebrew.matching.climb as climb_mod

        source = tmp_path / "demo.c"
        write_source(
            source,
            "/* ADDRESS: SERVER 0x1000 */\nint demo(void)\n{\n    return 0;\n}\n",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        cfg = SimpleNamespace(
            root=str(tmp_path), metadata_dir=str(tmp_path), target_binary=str(tmp_path / "t.bin")
        )
        ann = SimpleNamespace(
            symbol="demo", size=4, va=0x1000, module="SERVER", cflags="/O1", toolchain="msvc-4.2"
        )
        calls: list[tuple[object, ...]] = []

        def _resolve(*a: object, **_k: object) -> tuple[str, str]:
            calls.append(a)
            return "msvc-4.2", "/O1"

        monkeypatch.setattr(climb_mod, "require_config", lambda **kw: cfg)
        monkeypatch.setattr(climb_mod, "target_module", lambda c: "SERVER")
        monkeypatch.setattr(climb_mod, "read_source_bindings", lambda *a, **k: [ann])
        monkeypatch.setattr(climb_mod, "extract_raw_bytes", lambda *a: b"\x90\x90\x90\x90")
        monkeypatch.setattr(climb_mod, "resolve_compile_overrides", _resolve)
        monkeypatch.setattr(climb_mod, "build_name_to_va", lambda c: {})

        CliRunner().invoke(climb_mod.app, [str(source)])
        assert calls
        assert calls[0][2:] == ("msvc-4.2", "/O1", "SERVER")

    def test_pre_run_copy_is_on_disk_for_every_scored_candidate(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """The pre-run bytes must exist before the first destructive write, not
        only on the paths that get to restore, and must not outlive a clean run."""
        from types import SimpleNamespace

        from typer.testing import CliRunner

        import rebrew.matching.climb as climb_mod

        source = tmp_path / "demo.c"
        write_source(
            source,
            "/* ADDRESS: SERVER 0x1000 */\nint demo(int arg)\n{\n\tint a;\n\ta = arg;\n\treturn a;\n}\n",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        cfg = SimpleNamespace(
            root=str(tmp_path), metadata_dir=str(tmp_path), target_binary=str(tmp_path / "t.bin")
        )
        ann = SimpleNamespace(symbol="demo", size=4, va=0x1000, module="SERVER", cflags=None)
        backup_dir = tmp_path / ".rebrew" / SOURCE_BACKUP_DIRNAME
        seen: list[list[Path]] = []

        def _score(*args: object, **_kwargs: object) -> tuple[float, int]:
            seen.append(sorted(backup_dir.glob("*.orig")))
            return 2.0, len(args[3])  # type: ignore[arg-type]

        monkeypatch.setattr(climb_mod, "require_config", lambda **kw: cfg)
        monkeypatch.setattr(climb_mod, "target_module", lambda c: "SERVER")
        monkeypatch.setattr(climb_mod, "read_source_bindings", lambda *a, **k: [ann])
        monkeypatch.setattr(climb_mod, "extract_raw_bytes", lambda *a: b"\x90\x90\x90\x90")
        monkeypatch.setattr(
            climb_mod, "resolve_compile_overrides", lambda *a, **k: ("msvc-6.0", "")
        )
        monkeypatch.setattr(climb_mod, "build_name_to_va", lambda c: {})
        monkeypatch.setattr(climb_mod, "_score", _score)

        result = CliRunner().invoke(climb_mod.app, [str(source)])
        assert result.exit_code == 0, result.output
        assert seen and all(seen), "a candidate was scored with no pre-run copy on disk"
        assert not list(backup_dir.glob("*.orig"))

    def test_failing_restore_does_not_replace_the_climb_failure(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """A restore that raises must not become the error the user sees.

        The restore is what cannot succeed when the sweep above already failed
        (full disk, read-only tree), so letting its OSError escape replaced a
        meaningful climb failure with a bare one and hid the fact that the file
        now holds the last candidate scored.
        """
        from types import SimpleNamespace

        from typer.testing import CliRunner

        import rebrew.matching.climb as climb_mod

        source = tmp_path / "demo.c"
        original_text = SourceFixture(
            "/* ADDRESS: SERVER 0x1000 */\nint demo(int arg)\n{\n\tint a;\n\ta = arg;\n\treturn a;\n}\n",
            {"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        write_source(
            source,
            original_text,
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION"}},
        )
        cfg = SimpleNamespace(
            root=str(tmp_path), metadata_dir=str(tmp_path), target_binary=str(tmp_path / "t.bin")
        )
        ann = SimpleNamespace(symbol="demo", size=4, va=0x1000, module="SERVER", cflags=None)
        real_write = climb_mod.atomic_write_text

        def _write(path: Path, text: str, **kwargs: object) -> None:
            # The error path restores the pre-climb text; every earlier write
            # (the pre-run backup, a scored candidate) still goes through.
            if text == original_text:
                raise OSError("no space left on device")
            real_write(path, text, **kwargs)

        def _failing_climb(*_args: object, **_kwargs: object) -> tuple[None, float, None]:
            raise RuntimeError("sweep gave up")

        monkeypatch.setattr(climb_mod, "require_config", lambda **kw: cfg)
        monkeypatch.setattr(climb_mod, "target_module", lambda c: "SERVER")
        monkeypatch.setattr(climb_mod, "read_source_bindings", lambda *a, **k: [ann])
        monkeypatch.setattr(climb_mod, "extract_raw_bytes", lambda *a: b"\x90\x90\x90\x90")
        monkeypatch.setattr(
            climb_mod, "resolve_compile_overrides", lambda *a, **k: ("msvc-6.0", "")
        )
        monkeypatch.setattr(climb_mod, "build_name_to_va", lambda c: {})
        monkeypatch.setattr(climb_mod, "_score", lambda *a, **k: (2.0, 4))
        monkeypatch.setattr(climb_mod, "_climb", _failing_climb)
        monkeypatch.setattr(climb_mod, "atomic_write_text", _write)

        result = CliRunner().invoke(climb_mod.app, [str(source)])
        # The climb's own failure surfaces, not the restore's OSError, and the
        # stranded file is named.
        assert isinstance(result.exception, RuntimeError), result.exception
        assert "sweep gave up" in str(result.exception)
        assert "could not restore" in result.output, result.output


@pytest.mark.parametrize("objective", ["positional", "aligned"])
def test_preview_preserves_original_header_directory(tmp_path, monkeypatch, objective):
    """A staged preview must resolve local and parent includes as the real source does."""
    from types import SimpleNamespace

    from typer.testing import CliRunner

    source_dir = tmp_path / "src" / "game"
    source_dir.mkdir(parents=True)
    (source_dir / "local.h").write_text("#define LOCAL 1\n")
    (source_dir.parent / "shared.h").write_text("#define SHARED 2\n")
    source = source_dir / "demo.c"
    original = '#include "local.h"\n#include "../shared.h"\nint demo(int arg)\n{\n int a;\n a = arg;\n return a;\n}\n'
    write_source(source, original)
    cfg = SimpleNamespace(root=tmp_path, metadata_dir=tmp_path, target_binary="unused")
    ann = SimpleNamespace(symbol="demo", size=4, va=0x1000, module="SERVER", cflags=None)
    seen = []

    def compare(_cfg, path, *args, **kwargs):
        dirs = [Path(d) for d in kwargs.get("extra_include_dirs") or []]
        assert source_dir in dirs
        assert all(
            any((d / header).is_file() for d in dirs) for header in ("local.h", "../shared.h")
        )
        assert path != source and source.read_text() == original
        seen.append(path)
        return SimpleNamespace(
            obj_bytes=b"\x90" * 4,
            full_obj_size=4,
            full_obj_bytes=None,
            matched=True,
            match_percent=100.0,
            match_count=4,
        )

    monkeypatch.setattr(rebrew.matching.climb, "require_config", lambda **kw: cfg)
    monkeypatch.setattr(rebrew.matching.climb, "target_module", lambda c: "SERVER")
    monkeypatch.setattr(rebrew.matching.climb, "read_source_bindings", lambda *a, **kw: [ann])
    monkeypatch.setattr(rebrew.matching.climb, "extract_raw_bytes", lambda *a: b"\x90" * 4)
    monkeypatch.setattr(
        rebrew.matching.climb, "resolve_compile_overrides", lambda *a: ("msvc-6.0", "/O2")
    )
    monkeypatch.setattr(rebrew.matching.climb, "build_name_to_va", lambda c: {})
    monkeypatch.setattr(rebrew.matching.climb, "compile_and_compare", compare)
    result = CliRunner().invoke(
        rebrew.matching.climb.app, ["--dry-run", "--objective", objective, "--json", str(source)]
    )
    assert result.exit_code == 0, result.output

    payload = cli_payload(result)
    assert payload["objective"] == objective
    metric = "matched" if objective == "positional" else "score"
    assert payload[f"baseline_{metric}"] == payload[f"best_{metric}"]
    if objective == "aligned":
        assert "baseline_matched" not in payload
        assert "matched bytes" not in result.stderr
    assert seen and all(not path.exists() for path in seen)

    shown = CliRunner().invoke(
        rebrew.matching.climb.app, ["--dry-run", "--objective", objective, str(source)]
    )
    words = r"\d+ matched bytes?" if objective == "positional" else r"aligned score [\d,]+"
    assert re.search(rf"^Baseline: {words}$", shown.stderr, re.MULTILINE), shown.stderr
    assert re.search(rf"^Dry run: \S+: {words}, no move", shown.stderr, re.MULTILINE)
    assert source.read_text() == original


@pytest.mark.parametrize("marker", ["SERVER", "GOLDTL"])
def test_explicit_target_accepts_unregistered_source(tmp_path, monkeypatch, marker):
    """Complete overrides measure pure scratch C under the selected target."""
    from types import SimpleNamespace

    from typer.testing import CliRunner

    import rebrew.matching.climb as climb_mod

    source = tmp_path / "probe.c"
    original = "int probe(int arg)\n{\n int value;\n value = arg;\n return value;\n}\n"
    write_source(source, original)
    cfg = SimpleNamespace(
        root=tmp_path, metadata_dir=tmp_path, target_binary="unused", module=marker
    )
    calls = []

    def resolve(*args):
        assert args[-1] == marker
        assert args[2] is None and args[3] == "/O2 /Gd"
        return "msvc-6.0", args[3]

    def score(_cfg, path, symbol, target_bytes, flags, names, va, toolchain, **kwargs):
        assert symbol == "_probe" and va == 0x1234 and target_bytes == b"\x90" * 4
        assert path != source and source.read_text() == original
        calls.append(path)
        return 4.0, 4

    monkeypatch.setattr(climb_mod, "require_config", lambda **kw: cfg)
    monkeypatch.setattr(climb_mod, "target_module", lambda c: marker)
    monkeypatch.setattr(climb_mod, "read_source_bindings", lambda *a, **kw: [])
    monkeypatch.setattr(climb_mod, "extract_raw_bytes", lambda *a: b"\x90" * 4)
    monkeypatch.setattr(climb_mod, "resolve_compile_overrides", resolve)
    monkeypatch.setattr(climb_mod, "build_name_to_va", lambda c: {})
    monkeypatch.setattr(climb_mod, "_score", score)
    result = CliRunner().invoke(
        climb_mod.app,
        [
            "--va",
            "0x1234",
            "--symbol",
            "_probe",
            "--size",
            "4",
            "--cflags",
            "/O2 /Gd",
            "--dry-run",
            "--json",
            str(source),
        ],
    )
    assert result.exit_code == 0, result.output
    assert cli_payload(result)["va"] == "0x1234"
    assert calls and source.read_text() == original
    assert all(not p.exists() for p in calls)


@pytest.mark.parametrize("missing", ["--va", "--symbol", "--size"])
def test_unregistered_source_requires_complete_overrides(tmp_path, monkeypatch, missing):
    """An incomplete scratch target must never infer an unrelated identity."""
    from types import SimpleNamespace

    from typer.testing import CliRunner

    import rebrew.matching.climb as climb_mod

    source = tmp_path / "probe.c"
    source.write_text("int probe(void) { int value; value = 0; return value; }\n")
    cfg = SimpleNamespace(metadata_dir=tmp_path, module="SERVER")
    monkeypatch.setattr(climb_mod, "require_config", lambda **kw: cfg)
    monkeypatch.setattr(climb_mod, "target_module", lambda c: "SERVER")
    monkeypatch.setattr(climb_mod, "read_source_bindings", lambda *a, **kw: [])
    options = {"--va": "0x1234", "--symbol": "_probe", "--size": "4"}
    args = ["--json"]
    for option, value in options.items():
        if option != missing:
            args.extend([option, value])
    args.append(str(source))
    result = CliRunner().invoke(climb_mod.app, args)
    assert result.exit_code == 2
    assert "annotation" in result.output

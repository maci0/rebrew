"""Tests for rebrew.binsync.overlay: cross-target BinSync overlay.

Uses the synthetic two-PE fixture pattern from ``test_cross_import`` so
``extract_raw_bytes`` yields real x86 bytes at the target VAs.  Target A is
the source (its BinSync state carries the names); target B is the destination
(the command's default target).
"""

from __future__ import annotations

from typing import Any
lazy from pathlib import Path

import pytest
import tomlkit
from bin_util import make_pe
from cli_json import cli_payload, undocumented_members
from source_util import write_source
from typer.testing import CliRunner

from rebrew.app.main import app

runner = CliRunner()

pytest.importorskip("declib")

# Shared 32-bit x86 blob, identical in both PEs but at different VAs.
F1 = bytes.fromhex("55 8b ec 8b 05 00 00 00 00 5d c3")
A_F1 = 0x401000  # a.exe: image_base 0x400000 + .text 0x1000 + offset 0x00
B_F1 = 0x401040  # b.exe: same code at +0x40


def _place(slots: dict[int, bytes], total: int) -> bytes:
    arr = bytearray(total)
    for off, blob in slots.items():
        arr[off : off + len(blob)] = blob
    return bytes(arr)


def _pe_a() -> bytes:
    return make_pe(_place({0x00: F1}, 0x10))


def _pe_b() -> bytes:
    return make_pe(_place({0x40: F1}, 0x50))


def _make_project(tmp_path: Path) -> Path:
    (tmp_path / "rebrew-project.toml").write_text(
        "[project]\nname = 'probe'\ndefault_target = 'B'\n"
        "[compiler]\nprofile = 'msvc-6.0'\ncommand = 'CL.EXE'\n"
        "[targets.A]\nbinary = 'a.exe'\nreversed_dir = 'src/a'\n"
        "[targets.B]\nbinary = 'b.exe'\nreversed_dir = 'src/b'\n",
        encoding="utf-8",
    )
    (tmp_path / "a.exe").write_bytes(_pe_a())
    (tmp_path / "b.exe").write_bytes(_pe_b())
    (tmp_path / "src" / "a").mkdir(parents=True)
    (tmp_path / "src" / "b").mkdir(parents=True)
    import json as _json

    (tmp_path / "src" / "a" / "function_structure.json").write_text(
        _json.dumps([{"va": A_F1, "size": len(F1), "name": "f1"}]), encoding="utf-8"
    )
    (tmp_path / "src" / "b" / "function_structure.json").write_text(
        _json.dumps([{"va": B_F1, "size": len(F1), "name": "f1"}]), encoding="utf-8"
    )
    return tmp_path


def _write_dest(tmp_path: Path, local_name: str = "func_401040") -> Path:
    dest = tmp_path / "src" / "b" / "f1.c"
    write_source(
        dest,
        f"/* ADDRESS: B 0x{B_F1:08x} */\nvoid {local_name}(void) {{ }}\n",
        encoding="utf-8",
        metadata_fields={f"B.0x{B_F1:08x}": {"kind": "FUNCTION"}},
    )
    return dest


def _make_state(
    tmp_path: Path,
    *,
    name: str = "_Meaningful",
    target: str | None = "A",
    va: int = A_F1,
    prototype: str | None = None,
    note: str | None = None,
) -> Path:
    from declib.artifacts import Comment, Function, FunctionHeader

    state = tmp_path / "state"
    funcs = state / "functions"
    funcs.mkdir(parents=True)
    (state / "metadata.toml").write_text('user = "test"\nversion = "test"\n', encoding="utf-8")
    header = FunctionHeader(name=name, addr=va, type_=prototype or "")
    func = Function(addr=va, size=0, header=header)
    (funcs / f"{va:08x}.toml").write_text(func.dumps(), encoding="utf-8")
    if note is not None:
        comment = Comment(addr=va + 1, func_addr=va, comment=f"[rebrew:note] {note}")
        (state / "comments.toml").write_text(Comment.dumps_many([comment]), encoding="utf-8")
    if target is not None:
        manifest = tomlkit.document()
        manifest["target"] = target
        (state / "manifest.toml").write_text(tomlkit.dumps(manifest), encoding="utf-8")
    return state


def _invoke(tmp_path: Path, state: Path, *extra: str) -> Any:
    return runner.invoke(app, ["binsync", "overlay", str(state), *extra], catch_exceptions=False)


def _dest_text(tmp_path: Path) -> str:
    src_b = tmp_path / "src" / "b"
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted(src_b.glob("*.c")))


# A distinctive 16-byte global, placed inside .text at different offsets.
G_BLOB = bytes.fromhex("de ad be ef 01 02 03 04 05 06 07 08 09 0a 0b 0c")
G_SRC = 0x401020  # a.exe: .text offset 0x20
G_DST = 0x401060  # b.exe: .text offset 0x60


def _pe_a_global() -> bytes:
    return make_pe(_place({0x00: F1, 0x20: G_BLOB}, 0x30))


def _pe_b_global(*, duplicate: bool = False) -> bytes:
    slots: dict[int, bytes] = {0x40: F1, 0x60: G_BLOB}
    total = 0x70
    if duplicate:
        slots[0x80] = G_BLOB
        total = 0x90
    return make_pe(_place(slots, total))


def _make_global_state(tmp_path: Path) -> Path:
    """A declib BinSync state with only a global (no function entries)."""
    from declib.artifacts import GlobalVariable

    state = tmp_path / "state"
    state.mkdir(parents=True)
    (state / "metadata.toml").write_text('user = "test"\nversion = "test"\n', encoding="utf-8")
    gvar = GlobalVariable(addr=G_SRC, name="g_shared", type_="unsigned char[16]", size=len(G_BLOB))
    (state / "global_vars.toml").write_text(GlobalVariable.dumps_many([gvar]), encoding="utf-8")
    manifest = tomlkit.document()
    manifest["target"] = "A"
    (state / "manifest.toml").write_text(tomlkit.dumps(manifest), encoding="utf-8")
    return state


class TestOverlayNameTransfer:
    def test_meaningful_name_moves_to_different_va(self, tmp_path: Path, monkeypatch) -> None:
        """The same code at a different VA transfers its BinSync name."""
        _make_project(tmp_path)
        dest = _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path)
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["from_target"] == "A"
        assert payload["target"] == "B"
        assert payload["matches"] == 1
        assert payload["applied_names"] == 1
        assert undocumented_members(payload, "binsync overlay") == []
        text = dest.read_text(encoding="utf-8")
        assert "Meaningful" in text
        assert "func_401040" not in text


class TestDryRun:
    def test_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        dest = _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path)
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["dry_run"] is True
        assert payload["applied_names"] == 1
        assert dest.exists()
        assert "func_401040" in dest.read_text(encoding="utf-8")
        assert not (tmp_path / "src" / "b" / "Meaningful.c").exists()


class TestConflict:
    def _setup(self, tmp_path: Path, monkeypatch) -> tuple[Path, Path]:
        _make_project(tmp_path)
        dest = _write_dest(tmp_path, local_name="LocalName")
        state = _make_state(tmp_path, name="_RemoteName")
        monkeypatch.chdir(tmp_path)
        return dest, state

    def test_conflict_without_accept_exits_1(self, tmp_path: Path, monkeypatch) -> None:
        dest, state = self._setup(tmp_path, monkeypatch)
        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code == 1
        payload = cli_payload(result)
        assert len(payload["conflicts"]) == 1
        conflict = payload["conflicts"][0]
        assert conflict["field"] == "name"
        assert conflict["local"].lstrip("_") == "LocalName"
        assert conflict["remote"] == "_RemoteName"
        assert dest.exists()
        assert "LocalName" in dest.read_text(encoding="utf-8")

    def test_accept_binsync_renames(self, tmp_path: Path, monkeypatch) -> None:
        dest, state = self._setup(tmp_path, monkeypatch)
        result = _invoke(tmp_path, state, "--accept-binsync", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_names"] == 1
        assert "RemoteName" in _dest_text(tmp_path)

    def test_accept_binsync_dry_run_counts_rename(self, tmp_path: Path, monkeypatch) -> None:
        dest, state = self._setup(tmp_path, monkeypatch)
        result = _invoke(tmp_path, state, "--accept-binsync", "--dry-run", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_names"] == 1
        assert payload["proposed"][0]["action"] == "would rename (accept-binsync)"
        assert "LocalName" in dest.read_text(encoding="utf-8")

    def test_accept_local_keeps_and_records_provenance(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.metadata.functions import get_entry

        dest, state = self._setup(tmp_path, monkeypatch)
        result = _invoke(tmp_path, state, "--accept-local", "--json")
        assert result.exit_code == 0, result.output
        assert dest.exists()
        assert "LocalName" in dest.read_text(encoding="utf-8")
        assert get_entry(tmp_path / "src", B_F1, "B").get("ghidra") == "_RemoteName"


class TestDecoratedOverlayName:
    def test_same_c_name_is_not_a_conflict(self, tmp_path: Path, monkeypatch) -> None:
        """``hook@@12`` is ``hook``, and ``@keeps@4`` is ``keeps``.

        Overlay stripped a leading ``_`` only, so a vectorcall or
        fastcall symbol conflicted with the C name already in the
        destination.
        """
        _make_project(tmp_path)
        dest = _write_dest(tmp_path, local_name="hook")
        state = _make_state(tmp_path, name="hook@@12")
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["conflicts"] == []
        assert payload["applied_names"] == 0
        assert "void hook(void)" in dest.read_text(encoding="utf-8")

    def test_fastcall_c_name_is_not_a_conflict(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        dest = _write_dest(tmp_path, local_name="keeps")
        state = _make_state(tmp_path, name="@keeps@4")
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["conflicts"] == []
        assert "void keeps(void)" in dest.read_text(encoding="utf-8")

    def test_generic_local_takes_the_c_name(self, tmp_path: Path, monkeypatch) -> None:
        """A generic local is renamed to ``hook``, not left as ``func_<va>``.

        ``hook@@12`` is not a C identifier, so the overlay skipped the
        rename instead of writing ``hook``.
        """
        _make_project(tmp_path)
        _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path, name="hook@@12")
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_names"] == 1
        text = _dest_text(tmp_path)
        assert "void hook(void)" in text
        assert "func_401040" not in text


class TestResolutionErrors:
    def test_empty_state_dir_errors(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        _write_dest(tmp_path)
        empty = tmp_path / "empty_state"
        empty.mkdir()
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, empty, "--from", "A", "--json")
        assert result.exit_code != 0
        assert "No BinSync" in result.output

    def test_from_equal_to_destination_errors(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        _write_dest(tmp_path)
        state = _make_state(tmp_path)
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--from", "B", "--json")
        assert result.exit_code != 0
        assert "--from must name a different target" in result.output


class TestSourceResolution:
    def test_manifest_target_used_when_from_omitted(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path, target="A")
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["from_target"] == "A"

    def test_missing_target_errors(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        _write_dest(tmp_path)
        state = _make_state(tmp_path, target=None)
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code != 0
        assert "cannot determine the source target" in result.output


class TestPrototypeAndNote:
    def test_prototype_conflict_and_accept(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        dest = _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path, prototype="int Meaningful(int x)")
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--fields", "prototype", "--json")
        assert result.exit_code == 1
        payload = cli_payload(result)
        assert payload["conflicts"][0]["field"] == "prototype"
        assert "PROTOTYPE" not in dest.read_text(encoding="utf-8")

        result = _invoke(tmp_path, state, "--fields", "prototype", "--accept-binsync", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_prototypes"] == 1
        assert "int func_401040(int x)" in dest.read_text(encoding="utf-8")

    def test_note_applied(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.metadata.functions import get_entry

        _make_project(tmp_path)
        _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path, note="needs RE")
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--fields", "note", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_notes"] == 1
        assert get_entry(tmp_path / "src", B_F1, "B").get("note") == "needs RE"

    def test_a_failed_prototype_still_overlays_the_note(self, tmp_path: Path, monkeypatch) -> None:
        """A prototype that does not apply skips that field, not the function."""
        from rebrew.metadata.functions import get_entry

        _make_project(tmp_path)
        _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path, prototype="int Meaningful(int x)", note="needs RE")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("rebrew.binsync.overlay.apply_binsync_prototype", lambda *a: False)

        result = _invoke(
            tmp_path, state, "--fields", "prototype,note", "--accept-binsync", "--json"
        )
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert (payload["applied_prototypes"], payload["applied_notes"]) == (0, 1)
        assert get_entry(tmp_path / "src", B_F1, "B").get("note") == "needs RE"


class TestBatchedFieldWrites:
    def test_note_lands_in_one_store_write(self, tmp_path: Path, monkeypatch) -> None:
        """All accepted function fields share one read-modify-write."""
        from rebrew.metadata import functions as store

        _make_project(tmp_path)
        _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path, note="needs RE")
        monkeypatch.chdir(tmp_path)

        batches: list[list[dict[str, Any]]] = []
        real_batch = store.set_fields_batch

        def counting_batch(metadata_dir: Any, updates: list[dict[str, Any]], **kwargs: Any) -> int:
            batches.append(updates)
            return real_batch(metadata_dir, updates, **kwargs)

        def no_per_field_write(*args: Any, **kwargs: Any) -> None:
            raise AssertionError("accepted fields must not fall back to per-field writes")

        monkeypatch.setattr(store, "set_fields_batch", counting_batch)
        monkeypatch.setattr(store, "set_fields", no_per_field_write)

        result = _invoke(tmp_path, state, "--fields", "note", "--json")
        assert result.exit_code == 0, result.output
        assert len(batches) == 1
        assert batches[0] == [
            {
                "module": "B",
                "va": B_F1,
                "fields": {"note": "needs RE"},
                "updated_by": "binsync-import",
            }
        ]


class TestJsonShape:
    def test_json_keys_documented(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path)
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert set(payload) == {
            "state_dir",
            "from_target",
            "target",
            "dry_run",
            "matches",
            "applied_names",
            "applied_prototypes",
            "applied_notes",
            "applied_globals",
            "applied_structs",
            "applied_enums",
            "applied_typedefs",
            "applied_locals",
            "applied_comments",
            "applied_ghidra",
            "skipped",
            "touched_vas",
            "conflicts",
            "proposed",
        }
        assert payload["touched_vas"] == [f"0x{B_F1:08x}"]


class TestCompleteFieldSelection:
    def _setup(self, tmp_path: Path) -> Path:
        from declib.artifacts import Comment, Enum, Function, StackVariable, Typedef

        _make_project(tmp_path)
        _write_dest(tmp_path)
        state = _make_state(tmp_path)
        func_path = state / "functions" / f"{A_F1:08x}.toml"
        func = Function.loads(func_path.read_text(encoding="utf-8"))
        assert isinstance(func, Function)
        func.size = 0x10
        func.stack_vars[-4] = StackVariable(
            stack_offset=-4, name="ret", type_="int", size=4, addr=A_F1
        )
        func_path.write_text(func.dumps(), encoding="utf-8")
        comment = Comment(addr=A_F1 + 4, func_addr=A_F1, comment="loop")
        (state / "comments.toml").write_text(Comment.dumps_many([comment]), encoding="utf-8")
        structs = state / "structs"
        structs.mkdir()
        (structs / "Player.toml").write_text(
            'name = "Player"\nsize = 4\n[members.0x0]\nname = "x"\noffset = 0\ntype = "int"\nsize = 4\n'
        )
        (state / "enums.toml").write_text(
            Enum.dumps_many([Enum(name="E", members={"A": 0})], key_attr="name"), encoding="utf-8"
        )
        (state / "typedefs.toml").write_text(
            Typedef.dumps_many([Typedef(name="word_t", type_="unsigned int")], key_attr="name"),
            encoding="utf-8",
        )
        return state

    @pytest.mark.parametrize("fields", [None, "name", "stack_vars", "comments", "types"])
    @pytest.mark.parametrize("dry_run", [False, True])
    def test_only_selected_categories_are_applied(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fields: str | None, dry_run: bool
    ) -> None:
        from rebrew.metadata.functions import get_entry

        state = self._setup(tmp_path)
        monkeypatch.chdir(tmp_path)
        extra = [] if fields is None else ["--fields", fields]
        if dry_run:
            extra.append("--dry-run")
        result = _invoke(tmp_path, state, *extra, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        selected = {"name", "stack_vars", "comments", "types"} if fields is None else {fields}
        assert payload["applied_names"] == int("name" in selected)
        assert payload["applied_locals"] == int("stack_vars" in selected)
        assert payload["applied_comments"] == int("comments" in selected)
        for category in ("structs", "enums", "typedefs"):
            assert payload[f"applied_{category}"] == int("types" in selected)
        entry = get_entry(tmp_path / "src", B_F1, "B")
        assert bool(entry.get("locals")) == ("stack_vars" in selected and not dry_run)
        assert bool(entry.get("comments")) == ("comments" in selected and not dry_run)
        assert (tmp_path / "src" / "b" / "binsync_types.h").exists() == (
            "types" in selected and not dry_run
        )


class TestFieldsAndModule:
    def test_fields_restrict_to_name(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(
            tmp_path, name="_Meaningful", prototype="int Meaningful(void)", note="remote note"
        )
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--fields", "name", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_names"] == 1
        assert payload["applied_prototypes"] == 0
        assert payload["applied_notes"] == 0

    def test_unknown_field_errors(self, tmp_path: Path, monkeypatch) -> None:
        _make_project(tmp_path)
        _write_dest(tmp_path)
        state = _make_state(tmp_path)
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--fields", "bogus", "--json")
        assert result.exit_code != 0
        assert "unknown --fields" in result.output


class TestMatchGlobalsByContent:
    """The pure content matcher (no binaries)."""

    def test_unique_occurrence_maps(self) -> None:
        from rebrew.binsync.overlay import match_globals_by_content

        assert match_globals_by_content({0x10: b"ABCD"}, [(0x1000, b"xxABCDyy")]) == {0x10: 0x1002}

    def test_duplicate_in_one_span_not_mapped(self) -> None:
        from rebrew.binsync.overlay import match_globals_by_content

        assert match_globals_by_content({0x10: b"ABCD"}, [(0x1000, b"ABCD..ABCD")]) == {}

    @pytest.mark.parametrize(
        "needle,span", [(b"aaa", b"aaaa"), (b"aba", b"ababa"), (bytes(4), bytes(5))]
    )
    def test_overlapping_occurrences_are_not_unique(self, needle: bytes, span: bytes) -> None:
        from rebrew.binsync.overlay import match_globals_by_content

        assert match_globals_by_content({0x10: needle}, [(0x1000, span)]) == {}

    def test_duplicate_across_spans_not_mapped(self) -> None:
        from rebrew.binsync.overlay import match_globals_by_content

        spans = [(0x1000, b"AB"), (0x2000, b"..AB")]
        assert match_globals_by_content({0x10: b"AB"}, spans) == {}

    def test_absent_not_mapped(self) -> None:
        from rebrew.binsync.overlay import match_globals_by_content

        assert match_globals_by_content({0x10: b"ABCD"}, [(0x1000, b"nope")]) == {}

    def test_empty_needle_skipped(self) -> None:
        from rebrew.binsync.overlay import match_globals_by_content

        assert match_globals_by_content({0x10: b""}, [(0x1000, b"AB")]) == {}

    def test_bloom_lanes_match_scalar_on_random_spans(self) -> None:
        """At/above 32 long needles and 64 KiB of spans the match takes the
        numpy bloom lanes; below it, ``bytes.find`` per needle.

        The reference counts occurrences with ``find`` (stepping one byte
        past each hit, so overlapping copies count) on the same spans.
        Scattered unaligned plants, a duplicated plant, needles sharing a
        4-byte prefix (one bloom bucket, several candidates), and a needle
        straddling the 4 MiB chunk seam must agree exactly -- a lane drift
        here invents or drops a global mapping in the overlay.
        """
        import random

        from rebrew.binsync.overlay import match_globals_by_content

        def _scalar(src: dict[int, bytes], spans: list[tuple[int, bytes]]) -> dict[int, int]:
            out: dict[int, int] = {}
            for va, needle in src.items():
                if not needle:
                    continue
                hits: list[int] = []
                for span_va, span in spans:
                    start = 0
                    while (at := span.find(needle, start)) >= 0:
                        hits.append(span_va + at)
                        start = at + 1
                if len(hits) == 1:
                    out[va] = hits[0]
            return out

        rng = random.Random(5)
        needles: dict[int, bytes] = {}
        for k in range(40):
            needles[0x1000 + k * 0x10] = bytes(
                rng.randrange(256) for _ in range(rng.choice([4, 5, 8, 16]))
            )
        # Two needles share a 4-byte prefix: one bloom bucket, two candidates.
        shared = bytes(rng.randrange(256) for _ in range(4))
        first_va = next(iter(needles))
        needles[first_va] = shared + b"AAAAAAAA"
        needles[first_va + 0x10] = shared + b"BBBBBBBB"

        buf = bytearray(rng.randbytes(70_000))
        for idx, va in enumerate(needles):
            off = 100 + idx * 1500 + (idx % 7)
            buf[off : off + len(needles[va])] = needles[va]
        spans = [(0x2000, bytes(buf))]
        got = match_globals_by_content(needles, spans)
        want = _scalar(needles, spans)
        assert got == want
        # Planted fault: dropping the first mapped VA must fail the lane compare.
        first_mapped = next(iter(want))
        assert {va: dst for va, dst in got.items() if va != first_mapped} != want

        # A second copy of one needle makes it (and only it) unmapped.
        dup = bytearray(buf)
        dup[65_000 : 65_000 + len(needles[first_va])] = needles[first_va]
        dup_spans = [(0x2000, bytes(dup))]
        got = match_globals_by_content(needles, dup_spans)
        assert got == _scalar(needles, dup_spans)
        assert first_va not in got

        # A needle straddling the 4 MiB lane chunk seam is still found once.
        big = bytearray(rng.randbytes(4 * 1024 * 1024 + 1000))
        near_seam = needles[first_va + 0x20]
        seam_off = 4 * 1024 * 1024 - 2
        big[seam_off : seam_off + len(near_seam)] = near_seam
        seam_spans = [(0x2000, bytes(big))]
        assert match_globals_by_content(needles, seam_spans) == _scalar(needles, seam_spans)


class TestGlobalOverlay:
    def _setup(self, tmp_path: Path, monkeypatch, *, duplicate: bool = False) -> Path:
        _make_project(tmp_path)
        (tmp_path / "a.exe").write_bytes(_pe_a_global())
        (tmp_path / "b.exe").write_bytes(_pe_b_global(duplicate=duplicate))
        state = _make_global_state(tmp_path)
        monkeypatch.chdir(tmp_path)
        return state

    def test_unique_global_maps_and_applies(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.metadata.data import get_data_entry

        state = self._setup(tmp_path, monkeypatch)
        result = _invoke(tmp_path, state, "--fields", "global", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_globals"] == 1
        assert payload["touched_vas"] == [f"0x{G_DST:08x}"]
        stored = get_data_entry(tmp_path / "src", G_DST, "B")
        assert stored.get("name") == "g_shared"
        assert stored.get("section") == ".text"
        assert stored.get("size") == 16

    def test_accepted_rename_moves_the_declaration_with_the_row(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """As `binsync import` does, through the rename engine, not the row alone."""
        from rebrew.metadata.data import get_data_entry

        state = self._setup(tmp_path, monkeypatch)
        source = tmp_path / "src" / "b" / "data.c"
        source.write_text(
            f"/* ADDRESS: B 0x{G_DST:08x} */\nunsigned char g_local[16];\n", encoding="utf-8"
        )
        registered = runner.invoke(app, ["source", "register", "--json"], catch_exceptions=False)
        assert registered.exit_code == 0, registered.output
        result = _invoke(tmp_path, state, "--fields", "global", "--accept-binsync", "--json")
        assert result.exit_code == 0, result.output
        assert get_data_entry(tmp_path / "src", G_DST, "B").get("name") == "g_shared"
        assert "unsigned char g_shared[16];" in source.read_text(encoding="utf-8")

    def test_placeholder_row_without_a_declaration_is_named(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        from rebrew.metadata.data import get_data_entry, set_data_fields_batch

        state = self._setup(tmp_path, monkeypatch)
        placeholder = f"DAT_{G_DST:08x}"
        set_data_fields_batch(
            tmp_path,
            [{"module": "B", "va": G_DST, "fields": {"name": placeholder}, "updated_by": "test"}],
        )
        result = _invoke(tmp_path, state, "--fields", "global", "--json")
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["applied_globals"] == 1
        assert get_data_entry(tmp_path, G_DST, "B").get("name") == "g_shared"

    def test_duplicate_global_not_mapped(self, tmp_path: Path, monkeypatch) -> None:
        from rebrew.metadata.data import get_data_entry

        state = self._setup(tmp_path, monkeypatch, duplicate=True)
        result = _invoke(tmp_path, state, "--fields", "global", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_globals"] == 0
        assert get_data_entry(tmp_path / "src", G_DST, "B") == {}

    def test_globals_opt_in_only(self, tmp_path: Path, monkeypatch) -> None:
        """The default --fields set does not touch globals."""
        from rebrew.metadata.data import get_data_entry

        state = self._setup(tmp_path, monkeypatch)
        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_globals"] == 0
        assert get_data_entry(tmp_path / "src", G_DST, "B") == {}


class TestEnumTypedefOverlay:
    def _setup(self, tmp_path: Path, monkeypatch) -> Path:
        from declib.artifacts import Enum, Typedef

        _make_project(tmp_path)
        _write_dest(tmp_path, local_name="func_401040")
        state = _make_state(tmp_path)
        (state / "enums.toml").write_text(
            Enum.dumps_many([Enum(name="E", members={"A": 0, "B": 5})], key_attr="name"),
            encoding="utf-8",
        )
        (state / "typedefs.toml").write_text(
            Typedef.dumps_many([Typedef(name="uint32_t", type_="unsigned int")], key_attr="name"),
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)
        return state

    def test_enums_and_typedefs_import_into_destination(self, tmp_path: Path, monkeypatch) -> None:
        state = self._setup(tmp_path, monkeypatch)
        result = _invoke(tmp_path, state, "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_enums"] == 1
        assert payload["applied_typedefs"] == 1
        header = tmp_path / "src" / "b" / "binsync_types.h"
        text = header.read_text(encoding="utf-8")
        assert "typedef enum { A = 0, B = 5 } E;" in text
        assert "typedef unsigned int uint32_t;" in text


class TestLocalsCommentsOverlay:
    def test_locals_and_shifted_comments_transferred(self, tmp_path: Path, monkeypatch) -> None:
        from declib.artifacts import Comment, Function, StackVariable

        from rebrew.metadata.functions import get_entry

        _make_project(tmp_path)
        source = _write_dest(tmp_path, local_name="func_401040")
        before_source = source.read_bytes(), source.stat().st_mtime_ns
        state = _make_state(tmp_path)
        func_path = state / "functions" / f"{A_F1:08x}.toml"
        func = Function.loads(func_path.read_text(encoding="utf-8"))
        assert isinstance(func, Function)
        func.size = 0x10
        func.stack_vars[-4] = StackVariable(
            stack_offset=-4, name="ret", type_="int", size=4, addr=A_F1
        )
        func_path.write_text(func.dumps(), encoding="utf-8")
        comment = Comment(addr=A_F1 + 4, func_addr=A_F1, comment="loop")
        (state / "comments.toml").write_text(Comment.dumps_many([comment]), encoding="utf-8")
        monkeypatch.chdir(tmp_path)

        result = _invoke(tmp_path, state, "--fields", "note,stack_vars,comments", "--json")
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["applied_locals"] == 1
        assert payload["applied_comments"] == 1
        assert (source.read_bytes(), source.stat().st_mtime_ns) == before_source
        entry = get_entry(tmp_path / "src", B_F1, "B")
        assert entry.get("locals") == {"-4": {"name": "ret", "type": "int", "size": 4}}
        assert entry.get("comments") == {
            f"0x{B_F1 + 4:08x}": {"comment": "loop", "func_addr": B_F1}
        }


class TestMetadataFileContainment:
    """The annotation ``file`` field is a path, so every join is validated.

    ``rebrew.source.discovery.contained_path`` is the one validator; the overlay must not
    reintroduce a bare ``reversed_dir / filepath`` join, which would let a
    metadata value (BinSync state, hand-edited TOML, anything upstream of
    ``filepath``) name a read or a write outside the project's source roots.
    """

    def test_dest_annotation_refuses_path_outside_roots(self, tmp_path: Path) -> None:
        from rebrew.binsync.overlay import _dest_annotation
        from rebrew.config import load_config

        project = tmp_path / "project"
        project.mkdir()
        _make_project(project)
        cfg = load_config(project, "B")
        outside = tmp_path / "outside.c"
        write_source(
            outside,
            f"/* ADDRESS: B 0x{B_F1:08x} */\nint victim(void) {{ return 1; }}\n",
            encoding="utf-8",
            metadata_fields={f"B.0x{B_F1:08x}": {"kind": "FUNCTION"}},
        )
        monkeyed: list[Any] = []

        def _record(
            path: Path,
            target_name: str | None = None,
            base_dir: Path | None = None,
            metadata_dir: Path | None = None,
            *,
            project_root: Path | None = None,
            with_prototypes: bool = True,
            function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
            preloaded_data_rows: list[tuple[str, int, dict[str, Any]]] | None = None,
            data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
        ) -> list[Any]:
            monkeyed.append(path)
            return []

        import rebrew.metadata.bindings as annotation_mod

        original = annotation_mod.read_source_bindings
        annotation_mod.read_source_bindings = _record  # ty: ignore[invalid-assignment] -- recorder returns no bindings; module attr patched for the escape check
        try:
            for relative in (
                "../../../outside.c",
                str(outside),
                "../../../etc/passwd",
                "",
            ):
                assert _dest_annotation(cfg, B_F1, relative) is None
        finally:
            annotation_mod.read_source_bindings = original
        # No escaping value reached the parser, so no read outside the roots.
        assert monkeyed == []

    def test_dest_annotation_reads_a_source_inside_roots(self, tmp_path: Path) -> None:
        from rebrew.binsync.overlay import _dest_annotation
        from rebrew.config import load_config

        _make_project(tmp_path)
        _write_dest(tmp_path)
        cfg = load_config(tmp_path, "B")
        ann = _dest_annotation(cfg, B_F1, "f1.c")
        assert ann is not None
        assert ann.symbol == "_func_401040"

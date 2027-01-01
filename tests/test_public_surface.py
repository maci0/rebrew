"""Public import surface — the unfrozen half of the release contract.

CONTRIBUTING.md permits changes to public imports and requires a
``**Breaking:**`` entry for a removal, move, or signature change. These
tests compare imports and dashboard routes against the last reachable tag
and check the changelog for the differences that require a note.
"""

from __future__ import annotations

import ast
import inspect
import os
import re
import subprocess
import sys
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from package_scan import package_scan

from tools.public_surface import (
    _parse_cat_file_batch,
    _SubstituteConstants,
    dashboard_routes,
    diff_surfaces,
    public_surface,
    routes_at_ref,
    surface_at_ref,
)

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "src" / "rebrew"
CHANGELOG = ROOT / "CHANGELOG.md"
BREAKING_PREFIX = "**Breaking:**"


@cache
def _dashboard_source() -> str:
    """Shipped ``coverage/dashboard.py`` body; route gates re-read it."""
    return (PKG / "coverage" / "dashboard.py").read_text(encoding="utf-8")


@cache
def _changelog_text() -> str:
    """Full ``CHANGELOG.md`` body; ``_unreleased`` slices it per gate."""
    return CHANGELOG.read_text(encoding="utf-8")


@cache
def _python_api_guide() -> str:
    """``docs/PYTHON_API.md`` body; signature gate reads it once."""
    return (ROOT / "docs" / "PYTHON_API.md").read_text(encoding="utf-8")


#: Shortest symbol name worth matching against a note: a one-letter name
#: would match any prose.
_MIN_LEAF = 4


def _section(text: str, heading: str) -> str:
    """The body under *heading*, up to the next ``## `` heading."""
    return text.split(heading, 1)[1].split("\n## [", 1)[0]


@cache
def _unreleased() -> str:
    """The notes that have not shipped yet.

    ``[Unreleased]`` plus — on the release commit, before the tag exists — the
    dated section for the version being cut.  Notes move there when
    ``__version__`` is bumped, and the surface delta they describe is the same
    one: reading only ``[Unreleased]`` made the gate fail on every release
    commit, and a gate that must be ignored at the one moment it matters is not
    a gate.  Once ``v<version>`` is tagged the section is frozen history and
    drops out, so a later change cannot borrow an old entry.

    Cached: surface and route delta checks re-read the same changelog slice.
    """
    from rebrew import __version__

    text = _changelog_text()
    notes = _section(text, "## [Unreleased]")
    heading = f"## [{__version__}]"
    if heading in text and not _released_on_this_history(f"v{__version__}"):
        notes += _section(text, heading)
    return notes


def _released_on_this_history(tag: str) -> bool:
    """True when *tag* exists and is an ancestor of HEAD.

    The surface delta compares against the last reachable tag, so a version
    tagged on another branch is not shipped here: its changelog section still
    describes changes carried by this history and must count as pending notes.
    """
    listed = subprocess.run(
        ["git", "tag", "--list", tag],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if not listed.stdout.strip():
        return False
    ancestor = subprocess.run(
        ["git", "merge-base", "--is-ancestor", tag, "HEAD"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return ancestor.returncode == 0


@cache
def _last_tag() -> str:
    """Newest ``v*`` tag at HEAD; surface/route gates spawn one ``git describe`` per call."""
    proc = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        if os.environ.get("GITHUB_ACTIONS"):
            pytest.fail("expected a v* tag in CI (test job must fetch tags)")
        pytest.skip("no v* tags in this checkout")
    return proc.stdout.strip()


class TestSurfaceGate:
    def test_target_name_is_documented_with_its_signature(self) -> None:
        from rebrew.ops import target_name

        signature = "(display_name: str) -> str"
        assert str(inspect.signature(target_name, eval_str=True)) == signature
        guide = _python_api_guide()
        assert f"`target_name{signature}`" in guide

    def test_broken_symbols_are_flagged_and_named(
        self, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        """A removed or reshaped public name ships as ``**Breaking:**`` and by name.

        The consumer-facing half of the contract: a note that does not name the
        symbol cannot be acted on, and an unflagged move fails the import.
        """
        tag = _last_tag()
        scan = package_scan(tmp_path_factory)
        if scan.tagged_surface is None:
            pytest.skip(f"cannot read {tag} from this checkout")
        removed, changed, added = diff_surfaces(scan.tagged_surface, scan.surface)

        broken = {
            f"{module}.{name}": module for module, names in removed.items() for name in names
        } | {f"{module}.{name}": module for module, names in changed.items() for name in names}
        if not broken:
            pytest.skip("no public surface change since the last tag")

        notes = _unreleased()
        assert BREAKING_PREFIX in notes, (
            "the public import surface changed but CHANGELOG.md has no "
            f"{BREAKING_PREFIX} entry under [Unreleased]: {sorted(broken)}\n"
            "CONTRIBUTING.md requires at least a minor release for a Python API break. "
            "Name the affected symbol and describe the migration in a **Breaking:** entry."
        )
        # The bullet naming a broken symbol must carry the flag itself: a
        # removal in a plain Changed/Fixed bullet beside an unrelated
        # ``**Breaking:**`` entry passed the name check while
        # ``release_check``'s patch gate counted zero breaks, so the removal could ship in a patch. A bullet runs to the
        # next ``- `` item or heading, keeping wrapped entries together.
        breaking_notes = _breaking_bullets(notes)
        leaves: dict[str, set[str]] = {}
        for module, names in added.items():
            for name in names:
                leaves.setdefault(_leaf(name), set()).add(module)
        removed_types = {
            f"{module}.{name}"
            for module, names in removed.items()
            for name, descriptor in names.items()
            if descriptor[0].startswith("class ")
        }
        unnamed = [
            symbol
            for symbol, module in sorted(broken.items())
            if not _named(
                breaking_notes,
                symbol,
                module,
                _destination(leaves, symbol),
                module_emptied=not scan.surface.get(module),
                owner_removed=symbol.rpartition(".")[0] in removed_types,
            )
        ]
        assert unnamed == [], f"**Breaking:** entries do not name {unnamed}"


def _breaking_bullets(notes: str) -> str:
    """The ``**Breaking:**`` bullets in *notes*, continuations included."""
    kept: list[str] = []
    breaking = False
    for line in notes.splitlines():
        if line.startswith("- "):
            breaking = BREAKING_PREFIX in line
            kept.append(line if breaking else "")
        elif line.startswith("#"):
            breaking = False
            kept.append("")
        elif breaking:
            kept.append(line)
    return "\n".join(kept)


def _leaf(symbol: str) -> str:
    return symbol.rsplit(".", 1)[-1]


def _spellings(symbol: str) -> tuple[str, ...]:
    """The dotted paths a note may use for a symbol, longest first.

    A method is written ``Class.method`` far more often than ``module.Class.method``,
    so every trailing run of components counts, with or without its call suffix.
    """
    parts = symbol.split(".")
    return tuple(
        f"{'.'.join(parts[index:])}()" if callable_suffix else ".".join(parts[index:])
        for index in range(len(parts))
        for callable_suffix in (False, True)
    )


def _named(
    notes: str,
    symbol: str,
    module: str,
    moved_to: str | None = None,
    module_emptied: bool = True,
    owner_removed: bool = False,
) -> bool:
    """A note names a symbol by its qualified path or by the part readers type.

    The spellings are the ones a note actually uses: the bare name, the name
    called as it is at the call site (`` `to_dict()` ``), the qualified path
    (`` `ProjectConfig.to_dict` ``), or the module holding it.  2.14.0 removed
    ``ProjectConfig.to_dict`` and wrote `` `ProjectConfig.to_dict()` ``, which
    the bare-name test below missed, so a correctly documented break scored as
    undocumented.

    A move is named by its destination, so the new module counts too.  The
    notes must name the affected symbol and describe the migration
    (CONTRIBUTING.md). The destination tells readers where to import it.
    The matcher excludes the origin module for a move. In 2.17.0, an unrelated
    mention of ``utils`` had satisfied the gate for five symbols moved to
    ``rebrew.temp_dirs``.

    A module names a symbol that vanished from it only when nothing public is
    left in the module (``module_emptied``), which is the one note the module
    can stand in for.  While the module keeps exporting, a mention is a
    sentence about something else, and `rebrew.verify.cli` lost
    ``DEFAULT_TOOLCHAIN`` unannounced on a `verify-cache` note that happened to
    name the module.
    """
    leaf = _leaf(symbol)
    if len(leaf) >= _MIN_LEAF and any(
        spelling in notes for spelling in (f"`{leaf}`", f"`{leaf}()`", f" {leaf} ")
    ):
        return True
    if any(
        f"`{part}`" in notes
        for part in (*_spellings(symbol), f"rebrew.{symbol}", f"rebrew.{symbol}()")
    ):
        return True
    if owner_removed and moved_to is None:
        owner = symbol.rpartition(".")[0]
        if _named(notes, owner, module, module_emptied=False):
            return True
    named_module = moved_to if moved_to is not None else module
    if moved_to is None and not module_emptied:
        return False
    paths: tuple[str, ...] = (named_module, f"rebrew.{named_module}")
    return any(f"`{path}`" in notes for path in paths)


def _destination(leaves: dict[str, set[str]], symbol: str) -> str | None:
    """The one module a moved name now lives in, or ``None`` when it did not move.

    A name that vanishes here and reappears under a single other module is a
    move; the same leaf name added to two modules is a coincidence, and the
    note has to name the symbol itself.
    """
    targets = leaves.get(_leaf(symbol), set()) - {symbol.rsplit(".", 1)[0]}
    return next(iter(targets)) if len(targets) == 1 else None


class TestNoteNaming:
    """How a note spells a symbol, pinned against the spellings notes use.

    The gate fails the build on an unnamed break, so a correct note that the
    matcher cannot read is the expensive failure: 2.14.0 removed
    ``ProjectConfig.to_dict`` and wrote `` `ProjectConfig.to_dict()` ``, which
    the bare-name spelling did not match.
    """

    def test_name_written_as_a_call_names_the_symbol(self) -> None:
        assert _named("call `to_dict()` instead", "config.ProjectConfig.to_dict", "config")

    def test_breaking_bullets_keep_wrapped_continuations_only(self) -> None:
        notes = (
            "- **Breaking:** `gone_thing` is removed;\n"
            "\n"
            "  import it from `newmod` (wrapped after a blank).\n"
            "- `other_thing` is removed.\n"
            "  wrapped plain bullet names `late_thing`.\n"
        )
        kept = _breaking_bullets(notes)
        assert "`gone_thing`" in kept and "newmod" in kept
        assert "other_thing" not in kept and "late_thing" not in kept

    def test_qualified_path_names_the_symbol(self) -> None:
        assert _named("`ProjectConfig.to_dict` is gone", "config.ProjectConfig.to_dict", "config")

    @pytest.mark.parametrize("owner_removed", [True, False])
    def test_type_name_covers_members_only_when_the_type_is_removed(
        self, owner_removed: bool
    ) -> None:
        assert (
            _named(
                "removed `ProjectConfig`",
                "config.ProjectConfig.to_dict",
                "config",
                module_emptied=False,
                owner_removed=owner_removed,
            )
            is owner_removed
        )

    @pytest.mark.parametrize("suffix", ["", "()"])
    def test_package_qualified_path_names_the_symbol(self, suffix: str) -> None:
        assert _named(
            f"`rebrew.cmake_tc.tc_main{suffix}` is removed",
            "cmake_tc.tc_main",
            "cmake_tc",
            module_emptied=False,
        )

    def test_module_path_names_the_symbol(self) -> None:
        assert _named("nothing public left in `rebrew.exports`", "exports.main", "exports")

    def test_destination_module_names_a_moved_symbol(self) -> None:
        assert _named(
            "now `rebrew.verify_exports`", "exports.compare_exports", "exports", "verify_exports"
        )

    def test_origin_module_does_not_name_a_moved_symbol(self) -> None:
        """A note about another name in the old module is not a migration path.

        The `rebrew.temp_dirs` split: `utils` is named in the notes for a
        re-export that is gone, and five names left it, so counting the origin
        module let the break through undocumented.
        """
        assert not _named(
            "nothing public is re-exported through `utils` now",
            "utils.writable_temp_dir",
            "utils",
            "temp_dirs",
        )

    def test_unrelated_prose_does_not_name_the_symbol(self) -> None:
        assert not _named("the exports table grew a column", "exports.compare_exports", "exports")

    def test_a_module_still_exporting_does_not_name_one_name_it_lost(self) -> None:
        """Naming the module is only a note for a module that went private.

        `rebrew.verify.cli` still exports the rest of what `verify_hash` owns, so
        its `DEFAULT_TOOLCHAIN` re-export needed its own entry, and a sentence
        about the verify cache is not one.
        """
        assert not _named(
            "`verify` reported the entry from its cache",
            "verify.DEFAULT_TOOLCHAIN",
            "verify",
            module_emptied=False,
        )

    def test_a_module_that_went_private_still_names_what_it_lost(self) -> None:
        assert _named(
            "nothing public is left in `exports`",
            "exports.compare_exports",
            "exports",
            module_emptied=True,
        )

    def test_a_name_in_two_new_modules_is_not_a_destination(self) -> None:
        leaves = {"helper": {"toolchain", "utils"}, "main": {"toolchain"}}
        assert _destination(leaves, "renamed.helper") is None
        assert _destination(leaves, "renamed.main") == "toolchain"


class TestBreakClassification:
    """The rule the gate applies, pinned so it cannot drift into noise."""

    def _surface(self, **names: str) -> dict[str, dict[str, tuple[str, ...]]]:
        return {
            "utils": {
                name: tuple(part.strip() for part in spec.split("|"))
                for name, spec in names.items()
            }
        }

    def _classify(self, before: str, after: str) -> tuple[bool, bool]:
        old, new = self._surface(f=before), self._surface(f=after)
        removed, changed, added = diff_surfaces(old, new)
        # A break must land only on the name whose shape moved; a delta on
        # another name (or a spurious removal/addition of `f`) is a false
        # alarm or a missed break.
        if removed:
            assert set(removed) == {"utils"} and set(removed["utils"]) == {"f"}, removed
        if changed:
            assert changed == {"utils": {"f": (old["utils"]["f"], new["utils"]["f"])}}, changed
        assert not added, added
        return bool(removed), bool(changed)

    def test_appended_optional_parameter_is_not_a_break(self) -> None:
        removed, changed = self._classify("def f|a: int|-> int", "def f|a: int|b: str = 'x'|-> int")
        assert (removed, changed) == (False, False)

    def test_keyword_only_boundary_is_rendered_and_not_a_break_when_optional(self) -> None:
        """A bare ``*`` renders, and an optional keyword-only parameter is no break.

        ``_render_args`` dropped the bare ``*``, so ``def f(a, *, b=1)`` read
        as a plain positional append and a positional parameter inserted
        after it scored the same. Keyword-only parameters cannot shift a
        positional slot, so CONTRIBUTING.md needs no note for them; the
        marker is what keeps the two kinds apart.
        """
        source = {
            Path("src/rebrew/utils.py"): (
                "def f(a: int) -> int:\n    return a\n\n"
                "def g(a: int, *, b: int = 1) -> int:\n    return a + b\n"
            )
        }
        surface = public_surface(Path("src/rebrew"), source=source)["utils"]
        assert surface["g"] == ("def g", "!a: int", "*", "b: int=1", "-> int")
        _, changed, _ = diff_surfaces(
            {"utils": {"f": ("def f", "!a: int", "-> int")}},
            {"utils": {"f": ("def f", "!a: int", "*", "b: int=1", "-> int")}},
        )
        assert changed == {}
        # A required keyword-only parameter still breaks.
        _, changed, _ = diff_surfaces(
            {"utils": {"f": ("def f", "!a: int", "*", "-> int")}},
            {"utils": {"f": ("def f", "!a: int", "*", "!b: int", "-> int")}},
        )
        assert changed == {
            "utils": {
                "f": (
                    ("def f", "!a: int", "*", "-> int"),
                    ("def f", "!a: int", "*", "!b: int", "-> int"),
                )
            }
        }

    def test_option_added_mid_list_is_not_a_break(self) -> None:
        removed, changed = self._classify(
            "def f|a: int = 1|dry_run: bool = False|-> int",
            "def f|a: int = 1|json_output: bool = False|dry_run: bool = False|-> int",
        )
        assert (removed, changed) == (False, False)

    def test_dropped_parameter_is_a_break(self) -> None:
        removed, changed = self._classify("def f|a: int|b: int|-> int", "def f|a: int|-> int")
        assert (removed, changed) == (False, True)

    def test_new_required_parameter_is_a_break(self) -> None:
        removed, changed = self._classify("def f|a: int|-> int", "def f|a: int|b: int|-> int")
        assert (removed, changed) == (False, True)

    def test_changed_default_is_a_break(self) -> None:
        removed, changed = self._classify("def f|a: int = 1|-> int", "def f|a: int = 2|-> int")
        assert (removed, changed) == (False, True)

    def test_narrowed_return_is_a_break(self) -> None:
        removed, changed = self._classify("def f|a: int|-> object", "def f|a: int|-> int")
        assert (removed, changed) == (False, True)

    def test_widened_parameter_annotation_is_not_a_break(self) -> None:
        """``typer.Option(None, ...)`` passed ``None`` whatever the annotation said.

        ``_classify`` splits its spec on ``|``, which a union annotation spells,
        so the descriptor is built here instead.
        """
        old = {"utils": {"f": ("def f", "!va: str=typer(None, '--va')", "-> None")}}
        new = {"utils": {"f": ("def f", "!va: str | None=typer(None, '--va')", "-> None")}}
        removed, changed, added = diff_surfaces(old, new)
        assert (removed, changed, added) == ({}, {}, {})

    def test_union_input_can_add_members_but_cannot_drop_them(self) -> None:
        plain = {"utils": {"f": ("def f", "!a: bytes", "-> int")}}
        union = {"utils": {"f": ("def f", "!a: bytes | memoryview", "-> int")}}
        assert diff_surfaces(plain, union) == ({}, {}, {})
        assert diff_surfaces(union, plain) == (
            {},
            {"utils": {"f": (union["utils"]["f"], plain["utils"]["f"])}},
            {},
        )

    def test_widened_return_annotation_is_a_break(self) -> None:
        """A caller reading the result gets a value it did not get before."""
        old = {"utils": {"f": ("def f", "a: int", "-> int")}}
        new = {"utils": {"f": ("def f", "a: int", "-> int | None")}}
        removed, changed, added = diff_surfaces(old, new)
        assert (removed, added) == ({}, {})
        assert changed == {"utils": {"f": (old["utils"]["f"], new["utils"]["f"])}}

    def test_renamed_parameter_is_a_break(self) -> None:
        removed, changed = self._classify("def f|old: int|-> int", "def f|new: int|-> int")
        assert (removed, changed) == (False, True)

    def test_changed_constant_is_a_break(self) -> None:
        removed, changed = self._classify("PAGE_SIZE = 100", "PAGE_SIZE = 50")
        assert (removed, changed) == (False, True)

    def test_registry_entry_appended_is_not_a_break(self) -> None:
        """A command appended to its ``DOMAIN_COMPONENTS`` family keeps every old entry."""
        old = {"builtins": {"T": ("{'source': (C(name='a'),), 'types': (C(name='b'),)}",)}}
        new = {
            "builtins": {
                "T": ("{'source': (C(name='a'), C(name='z')), 'types': (C(name='b'),), 'x': ()}",)
            }
        }
        removed, changed, added = diff_surfaces(old, new)
        assert (removed, changed, added) == ({}, {}, {})

    def test_registry_entry_inserted_dropped_or_edited_is_a_break(self) -> None:
        old = "{'source': (C(name='a'), C(name='b'))}"
        for after in (
            "{'source': (C(name='z'), C(name='a'), C(name='b'))}",
            "{'source': (C(name='a'),)}",
            "{'source': (C(name='a'), C(name='c'))}",
            "{'other': (C(name='a'), C(name='b'))}",
        ):
            removed, changed, added = diff_surfaces({"m": {"T": (old,)}}, {"m": {"T": (after,)}})
            assert (removed, added) == ({}, {}), after
            assert changed == {"m": {"T": (((old,), (after,)))}}, after

    def test_move_reads_as_removal_plus_addition(self) -> None:
        """A moved helper is the case the gate exists for: gone here, there now."""
        old = {"utils": {"helper": ("def helper", "!a: int", "")}}
        new = {"toolchain": {"helper": ("def helper", "!a: int", "")}}
        removed, changed, added = diff_surfaces(old, new)
        assert list(removed["utils"]) == ["helper"]
        assert list(added["toolchain"]) == ["helper"]
        assert changed == {}

    def test_module_constants_classes_and_methods_are_in_the_surface(self) -> None:
        source = {
            Path("src/rebrew/utils.py"): (
                "PAGE_SIZE = 100\n"
                "_private = 1\n"
                "class Pair(tuple[str, str]):\n"
                "    def render(self, width: int = 0) -> str:\n"
                "        return ''\n"
                "    def _hidden(self) -> None:\n"
                "        return None\n"
            )
        }
        surface = public_surface(Path("src/rebrew"), source=source)["utils"]
        assert surface["PAGE_SIZE"] == ("100",)
        assert surface["Pair"][0] == "class Pair"
        assert surface["Pair"][1] == "tuple[str, str]"
        assert surface["Pair.render"][0] == "def render"
        assert "_private" not in surface
        assert "Pair._hidden" not in surface

    def test_type_alias_is_in_the_surface(self) -> None:
        """``type X = Y`` is importable like a class, so removal/reshaping must read."""
        source = {
            Path("src/rebrew/utils.py"): (
                "from typing import Literal\n"
                "Outcome = Literal['a']\n"
                "type RemoteOutcome = Literal['a', 'b']\n"
                "type _Hidden = int\n"
            )
        }
        surface = public_surface(Path("src/rebrew"), source=source)["utils"]
        assert surface["RemoteOutcome"] == (
            "type RemoteOutcome",
            "Literal['a', 'b']",
        )
        assert "_Hidden" not in surface
        old = public_surface(
            Path("src/rebrew"),
            source={Path("src/rebrew/utils.py"): "type RemoteOutcome = int\n"},
        )
        new = public_surface(
            Path("src/rebrew"),
            source={Path("src/rebrew/utils.py"): "type RemoteOutcome = str\n"},
        )
        _, changed, _ = diff_surfaces(old, new)
        assert list(changed["utils"]) == ["RemoteOutcome"]

    def test_intra_package_reexport_is_in_the_surface(self) -> None:
        """A name re-exported is importable, so it is public whether or not it is local."""
        source = {
            Path("src/rebrew/utils.py"): "from .text import fold_ident\nfrom . import toolchain\n",
            Path("src/rebrew/text.py"): "def fold_ident(name: str) -> str:\n    return name\n",
            Path("src/rebrew/__init__.py"): "from rebrew.config import load_config\n",
            Path(
                "src/rebrew/config.py"
            ): "def load_config(path: str) -> dict[str, str]:\n    return {}\n",
        }
        surface = public_surface(Path("src/rebrew"), source=source)
        assert surface["utils"]["fold_ident"] == surface["text"]["fold_ident"]
        assert "toolchain" in surface["utils"]
        assert surface[""]["load_config"] == surface["config"]["load_config"]

    def test_absolute_intra_package_import_is_a_reexport(self) -> None:
        """The spelling this tree writes everywhere, not only the relative one.

        ``from rebrew.utils import untrusted_text`` is as importable as
        ``from .utils import untrusted_text``; scoring only the relative form
        made every such alias invisible, and the sibling it stopped importing
        then read as a removal.
        """
        source = {
            Path(
                "src/rebrew/utils.py"
            ): "def helper(value: object) -> str:\n    return str(value)\n",
            Path("src/rebrew/cli.py"): "from rebrew.utils import helper\n",
        }
        surface = public_surface(Path("src/rebrew"), source=source)
        assert surface["cli"]["helper"] == surface["utils"]["helper"]

    def test_a_move_into_a_sibling_that_keeps_importing_it_is_not_a_break(self) -> None:
        """``from rebrew.cli import name`` keeps working, so no import path changed."""
        root = Path("src/rebrew")
        old = public_surface(
            root,
            source={
                Path(
                    "src/rebrew/cli.py"
                ): "def helper(value: object) -> str:\n    return str(value)\n"
            },
        )
        new = public_surface(
            root,
            source={
                Path(
                    "src/rebrew/utils.py"
                ): "def helper(value: object) -> str:\n    return str(value)\n",
                Path("src/rebrew/cli.py"): "from rebrew.utils import helper\n",
            },
        )
        removed, changed, added = diff_surfaces(old, new)
        assert removed == {} and changed == {}
        assert list(added["utils"]) == ["helper"]

    def test_a_reshaped_definition_still_breaks_at_the_importing_module(self) -> None:
        """The alias carries the origin's shape, so a changed signature shows up."""
        root = Path("src/rebrew")
        old = public_surface(
            root,
            source={
                Path(
                    "src/rebrew/utils.py"
                ): "def helper(value: object) -> str:\n    return str(value)\n",
                Path("src/rebrew/cli.py"): "from rebrew.utils import helper\n",
            },
        )
        new = public_surface(
            root,
            source={
                Path("src/rebrew/utils.py"): "def helper(value: object, strict: bool) -> str:\n"
                "    return str(value)\n",
                Path("src/rebrew/cli.py"): "from rebrew.utils import helper\n",
            },
        )
        removed, changed, _ = diff_surfaces(old, new)
        assert removed == {}
        assert list(changed["utils"]) == ["helper"]
        assert list(changed["cli"]) == ["helper"]

    def test_a_third_party_import_is_not_a_reexport(self) -> None:
        """That name is not rebrew's to move or reshape, and no sibling defines it."""
        source = {
            Path("src/rebrew/cli.py"): "from rich.console import Console\nfrom os import environ\n"
        }
        surface = public_surface(Path("src/rebrew"), source=source)
        assert surface["cli"] == {}

    def test_default_named_by_a_module_constant_is_compared_by_value(self) -> None:
        """Naming a constant is not a signature change; moving its value is.

        ``max_size: int = 9999`` written as ``max_size: int = NO_MAX_SIZE``
        accepts the same calls, so the gate must not demand a ``**Breaking:**``
        note for it.  A constant whose value moved is a real break and still
        reads as one.
        """
        root = Path("src/rebrew")

        def _signature(skeleton: str) -> tuple[str, ...]:
            source = {
                Path("src/rebrew/skeleton.py"): f"NO_MAX_SIZE = 9999\n\n{skeleton}\n",
                Path("src/rebrew/match.py"): (
                    "from rebrew.skeleton import NO_MAX_SIZE\n\n"
                    "def main(max_size: int = NO_MAX_SIZE) -> None:\n    return None\n"
                ),
            }
            surface = public_surface(root, source=source)
            return surface["skeleton"]["filter_by_size"] + surface["match"]["main"]

        literal = _signature("def filter_by_size(max_size: int = 9999) -> None:\n    return None\n")
        named = _signature(
            "def filter_by_size(max_size: int = NO_MAX_SIZE) -> None:\n    return None\n"
        )
        assert named == literal

        lowered = public_surface(
            root,
            source={
                Path("src/rebrew/skeleton.py"): (
                    "NO_MAX_SIZE = 4096\n\ndef filter_by_size(max_size: int = NO_MAX_SIZE) -> None:\n"
                    "    return None\n"
                )
            },
        )["skeleton"]["filter_by_size"]
        _, changed, _ = diff_surfaces(
            {"skeleton": {"filter_by_size": literal[:3]}},
            {"skeleton": {"filter_by_size": lowered[:3]}},
        )
        assert changed

    def test_unresolvable_default_keeps_its_name(self) -> None:
        """A computed binding has no value to read, so the name is what compares."""
        source = {
            Path("src/rebrew/utils.py"): (
                "from os import environ\n"
                "PAGE_SIZE = int(environ.get('PAGE_SIZE', '100'))\n"
                "\n"
                "def page(size: int = PAGE_SIZE) -> int:\n    return size\n"
            )
        }
        surface = public_surface(Path("src/rebrew"), source=source)["utils"]
        assert surface["page"] == ("def page", "size: int=PAGE_SIZE", "-> int")

    def test_redundant_keyword_in_a_constant_is_not_a_break(self) -> None:
        """``is_group=False`` repeated in the table is the field's own default.

        A component table is a tuple of constructor calls compared as text, so
        deleting the redundant keyword read as a changed value and demanded a
        ``**Breaking:**`` note for a spelling nobody can observe.  A keyword
        carrying a *different* value is what a consumer sees, and still reads as
        a change.
        """
        root = Path("src/rebrew")
        plugin = (
            "from dataclasses import dataclass\n\n"
            "@dataclass(frozen=True)\n"
            "class CliComponent:\n"
            "    name: str\n"
            "    panel: str = 'dev'\n"
            "    is_group: bool = False\n"
        )

        def _table(is_group: str, panel: str) -> tuple[str, ...]:
            source = {
                Path("src/rebrew/app/plugin.py"): plugin,
                Path("src/rebrew/app/builtins.py"): (
                    "from rebrew.app.plugin import CliComponent\n\n"
                    "BUILTIN_COMPONENTS = (\n"
                    f"    CliComponent(name='diff', panel={panel}{is_group}),\n"
                    ")\n"
                ),
            }
            return public_surface(root, source=source)["app.builtins"]["BUILTIN_COMPONENTS"]

        spelled = _table(", is_group=False", "'dev'")
        dropped = _table("", "'dev'")
        assert spelled == dropped
        assert "is_group" not in dropped[0]

        _, changed, _ = diff_surfaces(
            {"builtins": {"BUILTIN_COMPONENTS": spelled}},
            {"builtins": {"BUILTIN_COMPONENTS": _table("", "'sync'")}},
        )
        assert changed
        _, changed, _ = diff_surfaces(
            {"builtins": {"BUILTIN_COMPONENTS": spelled}},
            {"builtins": {"BUILTIN_COMPONENTS": _table(", is_group=True", "'dev'")}},
        )
        assert changed


class TestDashboardRoutes:
    """Reading the dashboard's route table, and the gate over its delta.

    CONTRIBUTING.md holds the ``/api/*`` JSON unfrozen but requires a
    ``**Breaking:**`` entry for a removed route, and nothing read the table:
    only the Python import surface was checked, so a route the browser's
    ``get()`` still called could go out unflagged.
    """

    def test_union_of_frozensets_and_a_named_path_reads(self) -> None:
        source = (
            '_FAVICON = "/favicon.svg"\n'
            '_API = frozenset({"/api/targets"})\n'
            '_EXTRA = frozenset({"/api/health"})\n'
            '_KNOWN_ROUTES = (frozenset({"/", _FAVICON}) | _API) | _EXTRA\n'
        )
        assert dashboard_routes(source) == frozenset(
            {"/", "/favicon.svg", "/api/targets", "/api/health"}
        )

    def test_a_computed_table_reads_as_nothing(self) -> None:
        """An unreadable table must not score as a table with no routes."""
        assert dashboard_routes("_KNOWN_ROUTES = frozenset(_PATHS)\n") is None
        assert dashboard_routes("_PATHS = ['/api/targets']\n") is None

    def test_the_shipped_table_reads(self) -> None:
        source = _dashboard_source()
        routes = dashboard_routes(source)
        assert routes is not None
        # The removal gate above skips when nothing was dropped, so check the
        # table against the handler's dispatch: a route gone from the literal
        # table but still dispatched is a silent drop.
        dispatched = set(re.findall(r'path == "(/[^"]*)"', source))
        assert dispatched, "no literal route dispatch found in dashboard.py"
        assert dispatched <= routes, sorted(dispatched - routes)

    def test_removed_route_ships_as_breaking_and_by_path(self) -> None:
        old = routes_at_ref(_last_tag(), cwd=ROOT)
        if old is None:
            pytest.skip(f"cannot read {_last_tag()} from this checkout")
        current = dashboard_routes(_dashboard_source())
        if current is None:
            pytest.fail("the route table is no longer spelled as literals")
        removed = sorted(old - current)
        if not removed:
            pytest.skip("no dashboard route removed since the last tag")

        notes = _unreleased()
        assert BREAKING_PREFIX in notes, (
            f"the dashboard dropped {removed} but CHANGELOG.md has no "
            f"{BREAKING_PREFIX} entry under [Unreleased]"
        )
        unnamed = [path for path in removed if path not in notes]
        assert unnamed == [], f"**Breaking:** entries do not name {unnamed}"


class TestSurfaceWork:
    """Load-independent cost of reading a surface.

    Wall time moves with the scheduler. The gates are git processes and
    ``ast.parse`` calls.
    """

    def test_batch_parser_skips_missing_and_keeps_empty_blobs(self) -> None:
        payload = (
            b"aaa blob 5\nhello\nHEAD:missing.py missing\nbbb blob 0\n\nccc blob 2\n\xff\xfe\n"
        )
        found = _parse_cat_file_batch(["a.py", "missing.py", "empty.py", "bad.py"], payload)
        assert found == {"a.py": "hello", "empty.py": "", "bad.py": "\ufffd\ufffd"}

    def test_ref_is_one_cat_file_batch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        repo = tmp_path / "repo"
        pkg = repo / "pkg"
        pkg.mkdir(parents=True)
        (pkg / "__init__.py").write_text("", encoding="utf-8")
        (pkg / "a.py").write_text(
            "VALUE = 1\n\ndef public(n: int = VALUE) -> int:\n    return n\n",
            encoding="utf-8",
        )
        (pkg / "b.py").write_text("OTHER = 2\n", encoding="utf-8")
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "--", "pkg"], check=True)
        subprocess.run(
            [
                "git",
                "-C",
                str(repo),
                "-c",
                "user.email=t@t",
                "-c",
                "user.name=t",
                "commit",
                "-qm",
                "init",
            ],
            check=True,
        )
        calls: list[list[str]] = []
        real_run = subprocess.run

        def _count(*args: Any, **kwargs: Any) -> Any:
            command = args[0] if args else kwargs.get("args")
            if isinstance(command, (list, tuple)) and command and command[0] == "git":
                calls.append([str(part) for part in command])
            return real_run(*args, **kwargs)

        monkeypatch.setattr("tools.public_surface.subprocess.run", _count)
        monkeypatch.chdir(repo)
        got = surface_at_ref("HEAD", pkg, cwd=repo)
        assert [command[1] for command in calls] == ["ls-tree", "cat-file"]
        assert got == public_surface(pkg)

    def test_each_module_is_parsed_once_and_bodies_are_released(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pkg = tmp_path / "pkg"
        pkg.mkdir()
        (pkg / "a.py").write_text(
            "VALUE = 1\n\ndef public(n: int = VALUE) -> int:\n    return n\n"
            "class Box:\n    async def get(self):\n        return 1\n",
            encoding="utf-8",
        )
        (pkg / "b.py").write_text("OTHER = 2\n", encoding="utf-8")
        parsed: list[str] = []
        functions: list[ast.FunctionDef | ast.AsyncFunctionDef] = []
        real_parse = ast.parse

        def _count(source: str, filename: str = "<unknown>", *args: Any, **kwargs: Any) -> ast.AST:
            if filename == str(pkg / "b.py"):
                assert len(functions) == 2
                assert sum(len(fn.body) for fn in functions) == 0
            parsed.append(filename)
            tree = real_parse(source, filename, *args, **kwargs)
            if not isinstance(tree, ast.AST):
                raise TypeError("ast.parse must return a tree")
            functions.extend(
                node
                for node in ast.walk(tree)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            )
            return tree

        monkeypatch.setattr("tools.public_surface.ast.parse", _count)
        surface = public_surface(pkg)
        assert "VALUE" not in " ".join(surface["a"]["public"])
        assert "1" in " ".join(surface["a"]["public"])
        assert sorted(parsed) == sorted(str(path) for path in pkg.glob("*.py"))

    def test_scoring_leaves_a_shared_tree_unchanged(self) -> None:
        text = (
            "from .b import N\ntype T = list[N]\nLIMITS = (N, 2)\n"
            "def public(n: int = N) -> N: ...\n"
            "class Box(Base[N]):\n    size: int = -N\n    def get(self, n=N): ...\n"
        )
        tree = ast.parse(text)
        before = ast.dump(tree)

        def _score(value: int) -> dict[str, tuple[str, ...]]:
            source = {Path("pkg/a.py"): text, Path("pkg/b.py"): f"N = {value}\n"}
            return public_surface(
                Path("pkg"),
                source=source,
                parse=lambda body, path: tree if path.name == "a.py" else ast.parse(body),
            )["a"]

        first = _score(1)
        assert ast.dump(tree) == before
        assert (
            first
            == public_surface(
                Path("pkg"), source={Path("pkg/a.py"): text, Path("pkg/b.py"): "N = 1\n"}
            )["a"]
        )
        assert first["public"] == ("def public", "n: int=1", "-> 1")
        assert _score(2)["public"] == ("def public", "n: int=2", "-> 2")

    def test_substitution_ignores_function_body_size(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """A longer function body adds no constant-name visits.

        Surface descriptors are signatures, bases, and literal values. Walking
        the body would make the name-visit count grow with statements that the
        gate never reads.
        """
        seen: list[str] = []
        original = _SubstituteConstants.visit_Name

        def _count(self: _SubstituteConstants, node: ast.Name) -> ast.expr:
            seen.append(node.id)
            return original(self, node)

        monkeypatch.setattr(_SubstituteConstants, "visit_Name", _count)

        def _source(lines: int) -> str:
            fn_body = "\n".join(f"    name_{i} = VALUE" for i in range(lines))
            method_body = "\n".join(f"        name_{i} = VALUE" for i in range(lines))
            return (
                "VALUE = 1\n\n"
                "def public(n: int = VALUE) -> int:\n"
                f"{fn_body}\n"
                "    return n\n"
                "class Box:\n"
                "    def method(self, n: int = VALUE) -> int:\n"
                f"{method_body}\n"
                "        return n\n"
            )

        root = Path("pkg")
        path = Path("pkg/a.py")

        def _once(lines: int) -> tuple[int, dict[str, tuple[str, ...]]]:
            start = len(seen)
            surface = public_surface(root, source={path: _source(lines)})
            return len(seen) - start, surface["a"]

        small_visits, small = _once(1)
        large_visits, large = _once(400)
        assert small_visits > 0
        assert small_visits == large_visits
        assert small == large
        assert "VALUE" not in " ".join(small["public"])
        assert "1" in " ".join(small["public"])


if __name__ == "__main__":
    sys.exit(pytest.main([__file__]))

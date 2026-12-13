"""test_skills_sync.py – .agents/skills must mirror src/rebrew/agent-skills.

``src/rebrew/agent-skills/`` is the canonical, packaged skill tree (served by
``rebrew skills``); ``rebrew init`` renders it into a project's
``.agents/skills/`` directory with ``<target>`` replaced by the target name.
This repo checks the rendered copy in ``.agents/skills/`` using ``bench``
as the target name.

Fix on failure (from repo root)::

    make gen-skills
    cp src/rebrew/PRINCIPLES.md PRINCIPLES.md   # only if the principles drift
"""

import re
from functools import cache
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SRC = _REPO_ROOT / "src" / "rebrew" / "agent-skills"
_RENDERED = _REPO_ROOT / ".agents" / "skills"
_PRINCIPLES_SRC = _REPO_ROOT / "src" / "rebrew" / "PRINCIPLES.md"

#: Target name this repo's .agents/skills/ copy was rendered with.
RENDER_TARGET = "bench"

#: PRD 08 success metric: a SKILL.md must load in one agent fetch.
MAX_SKILL_LINES = 250

#: Hosts index a skill's description in full; past this the trigger tail is
#: invisible at selection time, which is the only time a description is read.
MAX_DESCRIPTION_CHARS = 1024

_SKILL_NAME_RE = re.compile(r"^name:\s*(\S+)", re.MULTILINE)
_SKILL_NAME_PRESENT_RE = re.compile(r"^name:\s*\S", re.MULTILINE)
_SKILL_DESCRIPTION_PRESENT_RE = re.compile(r"^description:\s*\S", re.MULTILINE)
_FOLDED_LINE_RE = re.compile(r"^\s+\S")
_WHITESPACE_RE = re.compile(r"\s+")
_REFERENCE_PATH_RE = re.compile(r"((?:rebrew-[a-z-]+/)?)references/([a-z0-9-]+\.md)")
_FLAG_SWEEP_TIER_RE = re.compile(r"^\| `(\w+)` \| ([\d,]+) \|", re.MULTILINE)


def _render(text: str) -> str:
    """Mirror the placeholder substitution in rebrew.init._copy_agent_skills."""
    return text.replace("<target>", RENDER_TARGET)


@cache
def _files(root: Path) -> dict[str, Path]:
    """File map for one skill tree; cached because several tests re-walk it."""
    return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()}


@cache
def _texts(root: Path) -> dict[str, str]:
    """File contents for one skill tree; several tests re-read the same paths."""
    return {rel: path.read_text(encoding="utf-8") for rel, path in _files(root).items()}


@cache
def _skills() -> dict[str, str]:
    """Every packaged SKILL.md, keyed by its skill name (its directory)."""
    return {
        rel.split("/")[0]: text for rel, text in _texts(_SRC).items() if rel.endswith("/SKILL.md")
    }


@cache
def _frontmatter() -> dict[str, str]:
    """Frontmatter block of every packaged SKILL.md, keyed by skill name."""
    return {name: text.split("---", 2)[1] for name, text in _skills().items()}


def _name(frontmatter: str) -> str:
    match = _SKILL_NAME_RE.search(frontmatter)
    return match.group(1) if match else ""


def _flattened_description(frontmatter: str) -> str:
    """Collapse a folded (``>-``) or plain description to the string a host sees."""
    lines: list[str] = []
    capture = False
    for line in frontmatter.splitlines():
        if line.startswith("description:"):
            capture = True
            lines.append(line.split(":", 1)[1])
        elif capture and _FOLDED_LINE_RE.match(line):
            lines.append(line)
        else:
            capture = False
    return _WHITESPACE_RE.sub(" ", " ".join(lines)).strip()


def _referenced(skill: str, text: str) -> set[str]:
    """Reference paths a SKILL.md body points an agent at.

    A bare ``references/x.md`` belongs to the referring skill; an explicit
    ``<other-skill>/references/x.md`` is a cross-skill pointer, and is what
    makes a handoff to a sibling's reference unambiguous.
    """
    return {
        f"{prefix.rstrip('/') or skill}/references/{m}"
        for prefix, m in _REFERENCE_PATH_RE.findall(text)
    }


_LINK_RE = re.compile(r"\]\(([^)]+)\)")
_HEADING_RE = re.compile(r"^#{1,6} (.+)$", re.MULTILINE)


def _slug(heading: str) -> str:
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def _headings(text: str) -> set[str]:
    seen: dict[str, int] = {}
    slugs: set[str] = set()
    for match in _HEADING_RE.finditer(text):
        slug = _slug(match.group(1))
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        slugs.add(slug if n == 0 else f"{slug}-{n}")
    return slugs


class TestSkillsSync:
    def test_canonical_tree_exists(self) -> None:
        assert (_SRC / "rebrew-workflow" / "SKILL.md").is_file()

    def test_rendered_tree_exists(self) -> None:
        assert (_RENDERED / "rebrew-workflow" / "SKILL.md").is_file()

    def test_file_sets_match(self) -> None:
        assert set(_files(_SRC)) == set(_files(_RENDERED))

    def test_contents_match_after_substitution(self) -> None:
        stale = []
        rendered = _texts(_RENDERED)
        source_texts = _texts(_SRC)
        for rel, want_src in sorted(source_texts.items()):
            want = _render(want_src)
            got = rendered[rel]
            if want != got:
                stale.append(rel)
        assert stale == [], (
            f"{stale} drifted from src/rebrew/agent-skills/; run 'make gen-skills' to re-render"
        )

    def test_skill_files_stay_under_the_fetch_budget(self) -> None:
        """PRD 08: SKILL.md stays under 250 lines so an agent loads it whole."""
        oversized: dict[str, int] = {}
        source_texts = _texts(_SRC)
        for rel, text in sorted(source_texts.items()):
            if not rel.endswith(".md"):
                continue
            lines = len(text.splitlines())
            if lines > MAX_SKILL_LINES:
                oversized[rel] = lines
        assert oversized == {}, (
            f"{oversized} exceed the {MAX_SKILL_LINES}-line budget from docs/prd/08-agent-skills.md"
        )


class TestSkillFrontmatter:
    """Frontmatter is what the host indexes, so its shape is load-bearing.

    A missing ``name``/``description`` silently drops a skill from discovery,
    a ``name`` that disagrees with its directory splits one skill across two
    identities, and a description past the index cap is a trigger list whose
    tail the host never sees.
    """

    def test_every_skill_declares_name_and_description(self) -> None:
        incomplete = {
            rel: text.split("---", 2)[1]
            for rel, text in _frontmatter().items()
            if not _SKILL_NAME_PRESENT_RE.search(text)
            or not _SKILL_DESCRIPTION_PRESENT_RE.search(text)
        }
        assert incomplete == {}, f"{sorted(incomplete)} lack a frontmatter name or description"

    def test_name_matches_its_directory(self) -> None:
        mismatched = {
            rel: _name(text)
            for rel, text in _frontmatter().items()
            if _name(text) != rel.split("/")[0]
        }
        assert mismatched == {}, f"{mismatched} declare a name that differs from their directory"

    def test_descriptions_fit_the_index(self) -> None:
        oversized = {rel: len(_flattened_description(text)) for rel, text in _frontmatter().items()}
        oversized = {rel: n for rel, n in oversized.items() if n > MAX_DESCRIPTION_CHARS}
        assert oversized == {}, (
            f"{oversized} exceed the {MAX_DESCRIPTION_CHARS}-char description budget; "
            "the trigger vocabulary past the cap is never indexed"
        )


class TestSkillLinks:
    """Progressive disclosure is a promise: a dangling reference file is a
    section the agent is told to read and cannot."""

    def test_referenced_files_exist(self) -> None:
        dangling = {
            rel: sorted(_referenced(rel, text) - set(_files(_SRC)))
            for rel, text in _skills().items()
        }
        dangling = {rel: missing for rel, missing in dangling.items() if missing}
        assert dangling == {}, f"{dangling} point at reference files the package does not ship"

    def test_reference_files_are_referenced(self) -> None:
        skills = _skills()
        all_refs = set().union(*(_referenced(name, text) for name, text in skills.items()))
        orphaned = sorted(
            rel for rel in _files(_SRC) if "/references/" in rel and rel not in all_refs
        )
        assert orphaned == [], f"{orphaned} are shipped but no SKILL.md points at them"

    def test_anchor_links_resolve(self) -> None:
        texts = _texts(_SRC)
        headings = {rel: _headings(text) for rel, text in texts.items()}
        broken: list[str] = []
        for rel, text in texts.items():
            for target in _LINK_RE.findall(text):
                if target.startswith(("http://", "https://")):
                    continue
                path_part, _, frag = target.partition("#")
                if path_part:
                    dest = (_SRC / rel).parent / path_part
                    try:
                        dest_rel = dest.resolve().relative_to(_SRC.resolve()).as_posix()
                    except ValueError:
                        continue
                    if not dest.is_file():
                        broken.append(f"{rel}: {target} (missing file)")
                        continue
                else:
                    dest_rel = rel
                if frag and frag not in headings.get(dest_rel, set()):
                    broken.append(f"{rel}: {target} (no such heading in {dest_rel})")
        assert broken == [], f"broken skill links: {broken}"


class TestPrinciplesSync:
    """The checked-in root PRINCIPLES.md is a copy of the packaged one.

    ``rebrew init --check`` compares a project's PRINCIPLES.md byte for
    byte against ``src/rebrew/PRINCIPLES.md``, so this repo is drifted the
    moment the packaged copy moves without the root.  ``docs/PRINCIPLES.md``
    is a symlink and must stay one, or it drifts silently instead.
    """

    def test_root_copy_matches_packaged(self) -> None:
        stale = (_REPO_ROOT / "PRINCIPLES.md").read_bytes()
        assert stale == _PRINCIPLES_SRC.read_bytes(), (
            "PRINCIPLES.md drifted from src/rebrew/PRINCIPLES.md; copy the packaged file over it"
        )

    def test_docs_entry_is_a_symlink(self) -> None:
        docs_copy = _REPO_ROOT / "docs" / "PRINCIPLES.md"
        assert docs_copy.is_symlink(), "docs/PRINCIPLES.md must symlink src/rebrew/PRINCIPLES.md"
        assert docs_copy.resolve() == _PRINCIPLES_SRC.resolve()


class TestSkillFacts:
    """A skill that quotes a closed value set is stale the moment the code moves.

    ``validate_skill_commands.py`` proves every documented *flag* still
    resolves, but a flag's accepted values are invisible to a ``--help``
    probe: renamed a tier or a decompiler backend, every flag still checks
    out and the skill sends the agent a value the CLI rejects. These pin the
    sets the skills spell out.
    """

    def test_workflow_lists_every_metadata_field(self) -> None:
        from rebrew.metadata.functions import METADATA_FIELDS

        text = _texts(_SRC)["rebrew-workflow/references/annotation-format.md"]
        missing = sorted(f for f in METADATA_FIELDS if f not in text)
        assert missing == [], (
            f"rebrew-workflow annotation-format.md metadata key list lacks {missing}"
        )

    def test_workflow_lists_every_todo_category(self) -> None:
        from rebrew.todo import CATEGORY_COLORS

        text = _skills()["rebrew-workflow"]
        missing = sorted(c for c in CATEGORY_COLORS if c not in text)
        assert missing == [], f"rebrew-workflow SKILL.md 'todo -c' list lacks {missing}"

    def test_intake_lists_every_decompiler_backend(self) -> None:
        from rebrew.decompiler import BACKENDS

        text = _skills()["rebrew-intake"]
        missing = sorted(b for b in (*BACKENDS, "ghidra", "auto") if b not in text)
        assert missing == [], f"rebrew-intake SKILL.md --decomp-backend list lacks {missing}"

    def test_ghidra_sync_names_endpoint_env(self) -> None:
        """Decompiler paths honor REBREW_GHIDRA_MCP_ENDPOINT; sync --endpoint does not.

        ``configured_ghidra_endpoint`` reads the env var, but the ``sync``
        commands take a literal ``--endpoint`` default. A skill that only
        documents ``--endpoint`` sends the agent to the wrong knob for
        ``skeleton --decomp`` / ``decompile``.
        """
        from rebrew.config import GHIDRA_MCP_ENDPOINT_ENV

        text = _skills()["rebrew-ghidra-sync"]
        assert GHIDRA_MCP_ENDPOINT_ENV in text, (
            f"rebrew-ghidra-sync SKILL.md lacks {GHIDRA_MCP_ENDPOINT_ENV}"
        )

    def test_flag_sweep_table_matches_the_engine(self) -> None:
        """The reference quotes a combination count per tier; recompute them.

        A tier's count is the product of the flag axes it selects, so a flag
        added to or dropped from an axis silently changes the cost the skill
        tells the agent it is about to pay.
        """
        import math

        import rebrew.matcher.compiler as compiler
        from rebrew.matcher import MSVC_SWEEP_TIERS

        text = _texts(_SRC)["rebrew-matching/references/flag-sweep.md"]
        documented = {
            tier: int(count.replace(",", "")) for tier, count in _FLAG_SWEEP_TIER_RE.findall(text)
        }

        profile = "msvc-6.0"
        flags, tiers = compiler.refresh_flag_sets()
        # A profile without a plugin sweep set takes the packaged default,
        # the same fallback generate_flag_combinations applies.
        actual = {
            tier: math.prod(len(axis) for axis in compiler._flags_to_axes(flags[profile], ids))
            for tier, ids in tiers.get(profile, MSVC_SWEEP_TIERS).items()
        }

        assert documented == actual, (
            f"flag-sweep.md tier table {documented} no longer matches the engine {actual}"
        )

    def test_data_annotations_list_every_storage_kind_and_kind(self) -> None:
        from rebrew.metadata.bindings import DATA_KINDS
        from rebrew.metadata.data import DATA_STORAGE_KINDS

        text = _texts(_SRC)["rebrew-data-analysis/references/data-annotations.md"]
        missing_storage = sorted(k for k in DATA_STORAGE_KINDS if f"`{k}`" not in text)
        missing_kind = sorted(k for k in DATA_KINDS if f"`{k}`" not in text)
        assert missing_storage == [], (
            f"data-annotations.md storage_kind list lacks {missing_storage}"
        )
        assert missing_kind == [], f"data-annotations.md kind list lacks {missing_kind}"

    def test_codegen_hints_ga_weights_match_the_engine(self) -> None:
        from rebrew.matcher.core import (
            WEIGHT_BYTE,
            WEIGHT_LEN_DIFF,
            WEIGHT_MNEMONIC,
            WEIGHT_RELOC,
        )
        from rebrew.matcher.scoring import _PROLOGUE_BONUS

        text = _texts(_SRC)["rebrew-matching/references/codegen-hints.md"]
        for weight in (
            WEIGHT_LEN_DIFF,
            WEIGHT_BYTE,
            WEIGHT_RELOC,
            WEIGHT_MNEMONIC,
            _PROLOGUE_BONUS,
        ):
            rendered = f"{weight:g}" if weight == int(weight) else str(weight)
            assert rendered in text, f"codegen-hints.md GA table lacks weight {rendered}"

    def test_matching_lists_every_mutation_focus_algorithm_and_tier(self) -> None:
        """``--help`` pins flag names, not accepted values.

        ``validate_skill_commands.py`` proves the flags exist, but a renamed
        ``--mutation-focus``, ``--algorithm``, or ``--tier`` value still
        resolves as a flag and only fails at invocation. Pin the closed
        sets the matching skill spells out, derived from the CLI Literal
        annotations (``run`` takes ``auto``; ``batch`` does not).
        """
        import typing

        from rebrew.matching import cli as matching_cli

        texts = _texts(_SRC)
        text = texts["rebrew-matching/SKILL.md"] + texts["rebrew-matching/references/flag-sweep.md"]
        for func_name, param in (
            ("run", "mutation_focus"),
            ("batch", "mutation_focus"),
            ("batch", "algorithm"),
            ("batch", "tier"),
        ):
            hint = typing.get_type_hints(getattr(matching_cli, func_name))[param]
            args = typing.get_args(hint)
            literal = args[0] if args and args[0] is not type(None) else args[1]
            values = [v for v in typing.get_args(literal) if v is not None]
            missing = [v for v in values if v not in text]
            assert missing == [], f"{func_name} {param} values {missing} absent from matching skill"

    def test_data_annotations_list_every_verdict(self) -> None:
        from rebrew.metadata.data import DATA_STATUSES

        text = _texts(_SRC)["rebrew-data-analysis/references/data-annotations.md"]
        missing = sorted(s for s in DATA_STATUSES if f"`{s}`" not in text)
        assert missing == [], f"data-annotations.md status list lacks {missing}"

    def test_ghidra_sync_lists_every_backend(self) -> None:
        text = _skills()["rebrew-ghidra-sync"]
        for backend in ("reva", "cli"):
            assert f"`{backend}`" in text, f"rebrew-ghidra-sync SKILL.md lacks backend {backend}"

    def test_data_analysis_dispatch_defaults_match(self) -> None:
        import inspect
        import typing

        from rebrew.data import cli as data_cli

        text = _skills()["rebrew-data-analysis"]
        hints = typing.get_type_hints(data_cli.dispatch)
        sig = inspect.signature(data_cli.dispatch)
        for param, flag in (
            ("min_table_len", "--min-table-len"),
            ("max_pointer_stride", "--max-pointer-stride"),
        ):
            assert param in hints, param
            default = sig.parameters[param].default
            value = getattr(default, "default", default)
            assert flag in text, f"rebrew-data-analysis SKILL.md lacks {flag}"
            assert f"(default {value})" in text, (
                f"rebrew-data-analysis SKILL.md dispatch default for {flag} is not {value}"
            )

    def test_workflow_seed_cap_matches(self) -> None:
        from rebrew.matching.llm_seed import MAX_SEED_CHARS

        text = _skills()["rebrew-workflow"]
        assert f"{MAX_SEED_CHARS:,}" in text, (
            "rebrew-workflow SKILL.md seed-character budget drifted from MAX_SEED_CHARS"
        )

    def test_intake_coverage_port_matches(self) -> None:
        import inspect
        import typing

        from rebrew.coverage import dashboard

        hints = typing.get_type_hints(dashboard.main)
        assert "port" in hints
        sig = inspect.signature(dashboard.main)
        default = sig.parameters["port"].default
        value = getattr(default, "default", default)
        host_default = sig.parameters["host"].default
        host_value = getattr(host_default, "default", host_default)
        text = _skills()["rebrew-intake"]
        assert f"http://{host_value}:{value}" in text, (
            "rebrew-intake SKILL.md coverage serve default URL drifted from the CLI default"
        )

    def test_descriptions_route_doctor_and_status_to_workflow(self) -> None:
        """Descriptions are the trigger; sibling ownership must be explicit.

        ``rebrew doctor``/``status`` on an already-onboarded target are
        workflow work (its body carries the doctor step), while init/intake
        keep only the scaffold/onboarded qualifiers. A reword that drops
        the routing sends "doctor fails" to a skill that never mentions it.
        """
        descriptions = {
            name: _flattened_description(text) for name, text in _frontmatter().items()
        }
        workflow = descriptions["rebrew-workflow"]
        for trigger in ('"rebrew doctor"', '"doctor fails"', '"rebrew todo/status"'):
            assert trigger in workflow, f"rebrew-workflow description lacks {trigger}"
        assert '"rebrew doctor after' in descriptions["rebrew-init"]
        assert "doctor fails on" in descriptions["rebrew-intake"]
        matching = descriptions["rebrew-matching"]
        for trigger in ('"structural diff"', '"GA not converging"'):
            assert trigger in matching, f"rebrew-matching description lacks {trigger}"
        data = descriptions["rebrew-data-analysis"]
        for trigger in ('"who owns this global"', '"where is this global defined"'):
            assert trigger in data, f"rebrew-data-analysis description lacks {trigger}"

    def test_skills_carry_no_em_dash(self) -> None:
        """Packaged skills carry no em dashes (CHANGELOG 2.17.1).

        Prose dashes drifted back in three times before this pin; the
        rendered copy under ``.agents/skills/`` is covered by the sync
        test above.
        """
        dashed = {
            rel: n
            for rel, text in sorted(_texts(_SRC).items())
            if rel.endswith(".md") and (n := text.count("\u2014"))
        }
        assert dashed == {}, f"{dashed} carry em dashes; reword with a colon, comma, or hyphen"

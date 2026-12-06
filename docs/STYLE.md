# Documentation style

Give each contract one reference. Guides show workflows and link to flags,
schemas and edge cases. See the [documentation index](README.md).

## One home per fact

| Document | Purpose |
| --- | --- |
| [README](../README.md) | Explain Rebrew, install it, and start a project |
| [Getting started](GETTING_STARTED.md), [onboarding](ONBOARDING.md), [workflow](WORKFLOW.md) | First match, setup and troubleshooting, day-to-day reversing |
| [CLI](CLI.md), [configuration](CONFIG.md), and topical references | Current commands, defaults, formats, and integration contracts |
| [ADRs](adr/README.md) and [changelog](../CHANGELOG.md) | Record decisions and release changes |
| [PRDs](prd/README.md), [roadmap](ROADMAP.md), and [archive](archive/README.md) | Record requirements, proposals, and dated evidence with their status |
| [Packaged skills](../src/rebrew/agent-skills/) and [project rules template](../src/rebrew/AGENTS.md.template) | Guide project work using the same commands and contracts |

## Writing rules

- Lead with the task or contract and its command, file, field, or result.
- Use exact spellings for command names, options, fields, and paths. Mark
  placeholders and show the prerequisites for runnable examples.
- Link to flag and lint-code tables. Explain only what the next step requires.
- Keep published changelog entries and historical ADRs as dated records.
  Label proposed commands and historical examples where readers might try
  them against the current CLI.

## Maintain the generated surfaces

- Edit `src/rebrew/agent-skills/`. Run `make gen-skills` to update `.agents/skills/`.
- Edit `src/rebrew/AGENTS.md.template` for downstream rules. Edit the
  [repository's AGENTS.md](../AGENTS.md) by hand.
- Edit `src/rebrew/PRINCIPLES.md` and copy it to root `PRINCIPLES.md`.
  `docs/PRINCIPLES.md` is a symlink to the packaged file.

In downstream projects, `rebrew init --check` reports scaffold drift and
`rebrew init --refresh-agents` updates the scaffold.

Validate references:

```bash
make gen-skills-check
uv run --frozen python tools/validate_skill_commands.py --docs
uv run --frozen pytest -q tests/test_docs_hygiene.py tests/test_docs_links.py tests/test_env_docs.py tests/test_render_skills.py tests/test_init.py
```

The validator probes command paths with `--help` and checks documented long
options. Verify argument values, writes and results against code or focused tests.
When editing the validator, also run `tests/test_validate_skill_commands.py`
and `tests/test_skill_commands_validate.py`.

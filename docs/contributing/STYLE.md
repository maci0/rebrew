# Documentation style

Each fact has one home; other pages link to it. Guides follow an ordered path to
a result and link to references for flags, schemas, and edge cases. References
describe current behavior for lookup.

## One home per fact

| Location | Purpose | Does not belong there |
| --- | --- | --- |
| [README](../../README.md) | Explain Rebrew, install it, and start a project | Reference detail |
| [Getting started](../GETTING_STARTED.md), [onboarding](../ONBOARDING.md), [workflow](../WORKFLOW.md) | Guides: first match, setup and troubleshooting, day-to-day reversing | Flag tables and schemas |
| Other pages directly in [`docs/`](../README.md) | References: commands, defaults, formats, and integration contracts | Measurements, proposals, review history, contributor procedures |
| [`codegen/`](../codegen/README.md) | Per-compiler code generation rules and their evidence | Command usage |
| [`contributing/`](README.md) | Guides and conventions for changing Rebrew | Rules every session needs (root [AGENTS.md](../../AGENTS.md)); rules for one package (its `AGENTS.md`) |
| [`adr/`](../adr/README.md), [`rfc/`](../rfc/README.md), [`prd/`](../prd/README.md) | Decisions, undecided proposals, and requirements | Current command reference |
| [Performance log](../PERFORMANCE.md) and [`performance/`](../performance/README.md) | Dated measurements, their raw data, and rejected experiments | Behavior contracts |
| [`research/`](../research/README.md) | Roadmap, campaign evidence, and surveys | Shipped behavior without a link to its reference |
| [Threat model](../THREAT_MODEL.md) and its [review log](../THREAT_MODEL_REVIEWS.md) | Current boundaries and mitigations; dated review passes | Dated passes in the threat model |
| [Changelog](../../CHANGELOG.md) | Release changes | Usage instructions |
| [Packaged skills](../../src/rebrew/agent-skills/) and [project rules template](../../src/rebrew/AGENTS.md.template) | Guide project work using the same commands and contracts | Rules for this repository |

Link every page from `docs/README.md` or the `README.md` of its directory.
Released packages and skills link to reference pages on `main`: keep the paths of
pages directly in `docs/`, and prefer a directory above for a new page that is not
a reference.

## Writing rules

- Apply the [prose and comment rules](../../AGENTS.md) to documentation edits.
- Lead with the task or contract and its command, file, field, or result.
  Use exact spellings for command names, options, fields, and paths; mark
  placeholders and show prerequisites for runnable examples.
- Link to flag and lint-code tables. Explain only what the next step needs.
- Keep published changelog entries and historical ADRs as dated records.
  Label proposed commands and historical examples where readers might try
  them against the current CLI.

## Maintain the generated surfaces

- Edit `src/rebrew/agent-skills/`, then update `.agents/skills/` with `make gen-skills`.
- Edit `src/rebrew/AGENTS.md.template` for downstream rules. Edit the
  [repository's AGENTS.md](../../AGENTS.md) by hand.
- Edit `src/rebrew/PRINCIPLES.md` and copy it to root `PRINCIPLES.md`.
  `docs/PRINCIPLES.md` is a symlink to the packaged file.

In downstream projects, `rebrew init --check` reports scaffold drift and
`rebrew init --refresh-agents` updates the scaffold.

Validate references:

```bash
make gen-skills-check
uv run --frozen --managed-python --python 3.15.3 --no-default-groups python tools/validate_skill_commands.py --docs
uv run --frozen --managed-python --python 3.15.3 --no-default-groups --group dev pytest -q tests/test_docs_hygiene.py tests/test_docs_links.py tests/test_env_docs.py tests/test_render_skills.py tests/test_init.py
```

The validator checks command paths and documented long options via `--help`;
check argument values, writes, and results against code or focused tests.
Validator edits also update `tests/test_validate_skill_commands.py` and
`tests/test_skill_commands_validate.py`.

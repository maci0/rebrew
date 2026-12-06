# ADR-020: Init scaffolding skill

- **Status**: Accepted
- **Date**: 2026-09

## Context

The intake skill assumes an existing project (`rebrew init` appears inside
it as one step among many). Agents starting from a bare binary + empty
directory hand-roll the scaffold: `rebrew init` flags, `--guess-compiler`
vs explicit profile, skill rendering into `.agents/skills/`, first `doctor`
gate, then handoff to intake. The decisions (which profile, what target
name, when the scaffold is "done") are project-setup knowledge with no
dedicated skill.

## Decision

- New `rebrew-init` packaged skill: bare directory → working scaffold.
  Covers `rebrew init` flag selection (including `--guess-compiler` and
  when to override it), target naming, `.agents/skills/` rendering check,
  `doctor` as the done-gate, and handoff to `rebrew-intake`.
- Like the other five, the skill contains only prose and commands.
  `tools/validate_skill_commands.py` validates all six.

## Consequences

- Six packaged skills; `rebrew skills list` picks it up mechanically.
- The skills originally handed off at the end of scaffolding.
  Today `rebrew-init` covers scaffolding alone, while `rebrew-intake`
  can also initialize an empty directory during one-shot onboarding.
  See [PRD 08](../prd/08-agent-skills.md#rebrew-intake-binary-onboarding).

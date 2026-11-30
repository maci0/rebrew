# AGENTS.md: workspace/

`rebrew-project.toml` lookup, the STATUS / VA vocabulary the coverage consumers share, and the placeholder-name rule.

## Modules

| Module | Role |
|--------|------|
| `config.py` | `find_root`, `read_config`, `targets_table`, `WorkspaceNotFound`, `WorkspaceConfigError` |
| `names.py` | `PLACEHOLDER_NAME_PATTERN`, `is_placeholder_name`: the one placeholder-name rule (published by the `rebrew.vocabulary` worker op) |
| `status.py` | `KNOWN_STATUSES`, `EARNED_STATUSES`, `MATCHED_STATUSES`, `NEAR_MATCH_CANDIDATE_STATUSES`, `FUZZY_STATUSES`, `COVERAGE_DB_STATUSES`, `comparison_verdict_valid` |
| `va.py` | `VA_MAX`, `parse_va_candidates` |

Externals (the only packages this one may import): `errors`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`; this line follows it.

## Contracts

- **This package resolves projects, it does not store coverage.** `find_root` /
  `targets_table` own workspace lookup. Live coverage belongs to
  `rebrew.coverage.project.load_project_coverage`; portable export directories are explicit caller inputs.
- **An absent config is a default; a broken one is an error.** `read_config` returns `{}` when there is no `rebrew-project.toml` and raises `WorkspaceConfigError` when the file is present but is not readable UTF-8 TOML. The defaults it would otherwise fall back to (the first target, `src/<name>`) name a different workspace, so a parse failure has to stop the command rather than read as an empty one.

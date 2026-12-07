# AGENTS.md: workspace/

`rebrew-project.toml` lookup, the STATUS / VA vocabulary the coverage consumers share, and the placeholder-name rule.

## Modules

| Module | Role |
|--------|------|
| `config.py` | `find_root`, `read_config`, `targets_table`, `WorkspaceNotFound`, `WorkspaceConfigError` |
| `names.py` | `PLACEHOLDER_NAME_PATTERN`, `is_placeholder_name`: the one placeholder-name rule (published by the `rebrew.vocabulary` worker op) |
| `status.py` | `KNOWN_STATUSES`, `EARNED_STATUSES`, `MATCHED_STATUSES`, `NEAR_MATCH_CANDIDATE_STATUSES`, `FUZZY_STATUSES`, `COVERAGE_DB_STATUSES`, `comparison_verdict_valid`, `effective_status` |
| `va.py` | `VA_MAX`, `parse_va_candidates` |

Externals (the only allowed imports from other Rebrew packages): `errors`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- `find_root` / `targets_table` own workspace lookup. Live coverage belongs to
  `rebrew.coverage.project.load_project_coverage`. Callers supply portable
  export directories explicitly.
- `read_config` returns `{}` for missing `rebrew-project.toml` and raises
  `WorkspaceConfigError` for unreadable or invalid UTF-8 TOML. Parse failures
  must stop the command because defaults (the first target, `src/<name>`)
  name a different workspace.

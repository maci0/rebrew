# AGENTS.md: workspace/

`rebrew-project.toml` lookup, the STATUS / VA vocabulary the coverage consumers share, and the placeholder-name rule.

Modules: see `ls`; roles in module docstrings. No table — it drifts and agents can list files.

Externals (the only allowed imports from other Rebrew packages): `errors`, `utils`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- `find_root` / `targets_table` own workspace lookup. Live coverage belongs to
  `rebrew.coverage.project.load_project_coverage`. Callers supply portable
  export directories explicitly.
- `read_config` returns `{}` for missing `rebrew-project.toml` and raises
  `WorkspaceConfigError` for unreadable or invalid UTF-8 TOML. Parse failures
  must stop the command because defaults (the first target, `src/<name>`)
  name a different workspace.

# AGENTS.md: coverage/

Live project coverage views, portable `coverage-*.toml` documents, HTML coverage reports, and the read-only coverage dashboard server.

## Modules

| Module | Role |
|--------|------|
| `project.py` | Live `load_project_coverage` reuses a cached view for 250 ms. `refresh=True` forces an input check. |
| `toml.py` | Portable `coverage-*.toml` reader/writer and singleflight cache |
| `db.py` | Coverage snapshot normalizers and `write_coverage` |
| `build_db.py` | `rebrew coverage export` CLI command |
| `history.py` | Portable status-history import/export helpers |
| `input_contract.py` | Verified coverage-input contract for remote/retained reports |
| `progress_svg.py` | `rebrew coverage progress-svg` renders SVG from status JSON |
| `report.py` | Static HTML report generator backed by Jinja2 templates in `rebrew/templates/report/` |
| `site_data.py` | Closed `SiteDataKind`/`SITE_DATA_KINDS` vocabulary for report publication policies; library module the `report` command and `ops.replies` share |
| `dashboard_assets.py` | Embedded HTML, JavaScript, SVG, and precompressed payloads |
| `dashboard.py` | Read-only local HTTP dashboard UI (part of `COMPOSITION_LAYER` in `tools/check_layering.py`) |

Externals (the only allowed imports from other Rebrew packages): `binary.analysis`, `binary.sections`, `catalog.loaders`, `catalog.pipeline`, `cli`, `compression`, `config`, `data.ownership`, `data.scan`, `depgraph`, `errors`, `formats.binary_loader`, `formats.import_table`, `formats.ne_loader`, `metadata.bindings`, `metadata.data`, `metadata.document`, `metadata.functions`, `metadata.storage`, `naming`, `source.discovery`, `source.rename_ops`, `status.collect`, `status_style`, `status`, `telemetry`, `theme`, `utils`, `verify.cache`, `verify.hash`, `workspace`. `tools/check_layering.py` enforces `PACKAGE_EXTERNALS`.

## Contracts

- `toml.py`, `db.py`, `project.py`, `history.py`, `input_contract.py`, and `site_data.py` are library modules and must not import CLI commands. (`dashboard.py` is in `COMPOSITION_LAYER`; see Modules.)

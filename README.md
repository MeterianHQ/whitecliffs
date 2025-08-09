# meterian-reports (uv, single-module)

## Quick start
```bash
# Install uv (https://docs.astral.sh/uv/)
# Create venv + install deps
uv venv
uv sync

# Auth
export METERIAN_API_TOKEN=...

# Using a prefix (recommended)
uv run meterian-reports --since-days-ago 90 --limit 50 --out-prefix js_projects
# => js_projects_cves.csv and js_projects_components.csv

# Or explicit paths
uv run meterian-reports --out-cves cves.csv --out-components components.csv

# Back-compat: --out becomes the prefix (".csv" stripped if present)
uv run meterian-reports --out js_projects.csv
# => js_projects_cves.csv and js_projects_components.csv

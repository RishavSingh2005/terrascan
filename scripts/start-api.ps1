$ErrorActionPreference = "Stop"
if (!(Test-Path ".venv")) { python -m venv .venv }
. .\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
if (!(Test-Path ".env")) { Copy-Item ".env.example" ".env" }
$env:PYTHONPATH = "$PWD\src"
python -m terrascan.cli init-db
uvicorn terrascan.api:app --reload

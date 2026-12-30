. .\.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "$PWD\src"
pytest -q

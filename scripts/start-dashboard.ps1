$ErrorActionPreference = "Stop"
. .\.venv\Scripts\Activate.ps1
$env:PYTHONPATH = "$PWD\src"
streamlit run src/terrascan/dashboard.py

from pathlib import Path
import os
from dotenv import load_dotenv

load_dotenv()

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
for folder in (RAW_DIR, PROCESSED_DIR):
    folder.mkdir(parents=True, exist_ok=True)

DATABASE_URL = os.getenv("TERRASCAN_DATABASE_URL", "sqlite:///./terrascan.db")
API_KEY = os.getenv("TERRASCAN_API_KEY", "change-this-before-exposing-the-api")
REQUEST_TIMEOUT = int(os.getenv("TERRASCAN_REQUEST_TIMEOUT", "30"))
CISA_KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"

# Commercial deployment identity configuration. Production must use an external OIDC provider.
APP_ENV = os.getenv("TERRASCAN_ENV", "development").lower()
OIDC_ISSUER = os.getenv("TERRASCAN_OIDC_ISSUER", "").rstrip("/")
OIDC_AUDIENCE = os.getenv("TERRASCAN_OIDC_AUDIENCE", "")
OIDC_JWKS_URL = os.getenv("TERRASCAN_OIDC_JWKS_URL", "")
OIDC_ALGORITHMS = ["RS256"]

# Phase 3 & 4 security controls (safe defaults; configure explicitly in production).
MAX_REQUEST_BYTES = int(os.getenv("TERRASCAN_MAX_REQUEST_BYTES", str(1024 * 1024)))
CORS_ORIGINS = [
    origin.strip()
    for origin in os.getenv("TERRASCAN_CORS_ORIGINS", "").split(",")
    if origin.strip() and origin.strip() != "*"
]
REDIS_URL = os.getenv("TERRASCAN_REDIS_URL", "").strip()
REDIS_FAIL_CLOSED = os.getenv("TERRASCAN_REDIS_FAIL_CLOSED", "true").lower() in {"1", "true", "yes"}
AUDIT_SIGNING_KEY = os.getenv("TERRASCAN_AUDIT_SIGNING_KEY", "").strip()
RATE_LIMIT_REQUESTS = int(os.getenv("TERRASCAN_RATE_LIMIT_REQUESTS", "120"))
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("TERRASCAN_RATE_LIMIT_WINDOW_SECONDS", "60"))

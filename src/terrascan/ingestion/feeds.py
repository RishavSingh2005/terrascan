import json
import requests
from datetime import datetime, timezone
from ..config import CISA_KEV_URL, EPSS_URL, RAW_DIR, REQUEST_TIMEOUT

def _get_json(url, params=None):
    response = requests.get(url, params=params, timeout=REQUEST_TIMEOUT,
                            headers={"User-Agent": "TERRASCAN/0.2 defensive-research"})
    response.raise_for_status()
    return response.json()

def fetch_kev():
    payload = _get_json(CISA_KEV_URL)
    if not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("Unexpected CISA KEV response schema")
    (RAW_DIR / "kev_latest.json").write_text(
        json.dumps(payload, indent=2), encoding="utf-8")
    return payload["vulnerabilities"]

def fetch_epss(cve_ids):
    results = []
    # FIRST API supports comma-separated CVEs; batch conservatively.
    for start in range(0, len(cve_ids), 50):
        batch = cve_ids[start:start + 50]
        payload = _get_json(EPSS_URL, {"cve": ",".join(batch)})
        results.extend(payload.get("data", []))
    (RAW_DIR / "epss_latest.json").write_text(
        json.dumps(results, indent=2), encoding="utf-8")
    return results

def sync_vulnerability_intelligence(db):
    from ..models import Vulnerability
    kev_rows = fetch_kev()
    ids = [row.get("cveID") for row in kev_rows if row.get("cveID")]
    epss_rows = fetch_epss(ids)
    epss_map = {r.get("cve"): r for r in epss_rows}
    count = 0
    for row in kev_rows:
        cve = row.get("cveID")
        if not cve:
            continue
        ep = epss_map.get(cve, {})
        item = db.get(Vulnerability, cve) or Vulnerability(cve_id=cve)
        item.vendor = row.get("vendorProject", "") or ""
        item.product = row.get("product", "") or ""
        item.description = row.get("shortDescription", "") or ""
        item.date_added = row.get("dateAdded", "") or ""
        item.due_date = row.get("dueDate", "") or ""
        item.kev = True
        item.epss = float(ep["epss"]) if ep.get("epss") is not None else None
        item.percentile = float(ep["percentile"]) if ep.get("percentile") is not None else None
        item.updated_at = datetime.now(timezone.utc)
        db.add(item)
        count += 1
    db.commit()
    return {"kev_records": count, "epss_records": len(epss_rows)}

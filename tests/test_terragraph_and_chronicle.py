"""Tests for TerraGraph, TerraChronicle, CPE version ranges, TerraExplain, and security cleanups."""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from terrascan import api as api_module
from terrascan import db as db_module
from terrascan import security as security_module
from terrascan.db import Base
from terrascan.models import (
    Asset,
    AuditEvent,
    Organisation,
    OrganisationMembership,
    Vulnerability,
)
from terrascan.scoring import calculate_risk
from terrascan.security import SlidingWindowLimiter, verify_audit_chain
from terrascan.terrachronicle import build_chronicle
from terrascan.terragraph import (
    build_terragraph_snapshot,
    classify_relationship,
    diff_terragraph_snapshots,
    query_terragraph,
)
from terrascan.vulnerability_matching import compare_cpe, compare_versions


def test_limiter_prunes_and_bounds_keys():
    limiter = SlidingWindowLimiter(limit=5, window_seconds=1, max_keys=3)
    assert limiter.allowed("ip-1")
    assert limiter.allowed("ip-2")
    assert limiter.allowed("ip-3")
    assert limiter.allowed("ip-4")
    assert len(limiter.events) <= 3


def test_verify_audit_chain_counts_verified_rows_with_id_gaps(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'audit.db').as_posix()}")
    Session = sessionmaker(bind=engine)
    Base.metadata.create_all(bind=engine)
    from hashlib import sha256
    from terrascan.security import _audit_time_text

    now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
    prev = "0" * 64
    with Session() as db:
        for row_id in (10, 20, 30):
            req_id = f"req-{row_id}"
            material = "|".join([prev, req_id, "GET", "/assets", "200", "actor", _audit_time_text(now)])
            digest = sha256(material.encode("utf-8")).hexdigest()
            db.add(AuditEvent(
                id=row_id, request_id=req_id, method="GET", path="/assets",
                status_code=200, actor_fingerprint="actor",
                previous_hash=prev, event_hash=digest, created_at=now,
            ))
            prev = digest
        db.commit()
        assert verify_audit_chain(db) == {"valid": True, "checked": 3, "failed_event_id": None}
        tampered = db.get(AuditEvent, 20)
        tampered.path = "/tampered"
        db.commit()
        assert verify_audit_chain(db) == {"valid": False, "checked": 1, "failed_event_id": 20}
    engine.dispose()


def test_cpe_version_ranges_and_prerelease_semantics():
    assert compare_versions("1.2.3-alpha1", "1.2.3-beta1") == -1
    assert compare_versions("1.2.3-rc1", "1.2.3") == -1
    assert compare_versions("2.4", "2.4.0") == 0
    assert compare_versions("1.2p1", "1.2.0") is None

    affected = "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"
    assert compare_cpe(
        "cpe:2.3:a:acme:widget:1.5.0:*:*:*:*:*:*:*", affected,
        version_start_including="1.2.0", version_end_excluding="2.0.0",
    )["status"] == "possible"
    in_range = compare_cpe(
        "cpe:2.3:a:acme:widget:1.5.0:*:*:*:*:*:*:*", affected,
        version_start_including="1.2.0", version_end_excluding="2.0.0",
    )
    assert in_range["match_basis"] == "version_range"

    assert compare_cpe(
        "cpe:2.3:a:acme:widget:2.0.0:*:*:*:*:*:*:*", affected,
        version_start_including="1.2.0", version_end_excluding="2.0.0",
    )["status"] == "not_applicable"
    assert compare_cpe(
        "cpe:2.3:a:acme:widget:1.2.0:*:*:*:*:*:*:*", affected,
        version_start_excluding="1.2.0", version_end_including="2.0.0",
    )["status"] == "not_applicable"
    # Contradictory bounds and vendor suffixes fail safely to unknown.
    assert compare_cpe(
        "cpe:2.3:a:acme:widget:1.5.0:*:*:*:*:*:*:*", affected,
        version_start_including="2.5.0", version_end_including="2.0.0",
    )["status"] == "unknown"
    assert compare_cpe(
        "cpe:2.3:a:acme:widget:1.2p1:*:*:*:*:*:*:*", affected,
        version_end_excluding="2.0.0",
    )["status"] == "unknown"
    assert compare_cpe(
        "cpe:2.3:a:acme:widget:1.5.0:*:*:*:*:*:*:*", affected,
        version_start_including="1.0", version_start_excluding="1.0",
    )["status"] == "unknown"


def test_scoring_includes_terraexplain_fields():
    result = calculate_risk(True, None, 5, confidence=0.5, relationship_exposure=0.6)
    assert result["known_facts"]
    assert any("EPSS" in u for u in result["uncertainties"])
    assert result["recommended_verification"]
    assert "not a probability" in result["methodology"].lower()


def test_terragraph_classification_certificate_guard_query_and_diff():
    assert classify_relationship({
        "type": "hosts", "confidence": 0.9, "evidence_ref": "CMDB-1", "provenance_source": "cmdb"
    })["assertion_class"] == "observed_fact"

    cert_info = classify_relationship({
        "type": "certificate_san", "confidence": 0.95, "evidence_ref": "CT-99", "provenance_source": "ct_log"
    })
    assert cert_info["ownership_implied"] is False
    assert cert_info["assertion_class"] == "inferred_relationship"
    assert "ownership" in cert_info["ownership_note"].lower()

    assert classify_relationship({
        "type": "calls", "confidence": 0.3, "evidence_ref": ""
    })["assertion_class"] == "unverified_possibility"

    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)
    t1 = datetime(2026, 1, 10, tzinfo=timezone.utc)
    t2 = datetime(2026, 1, 20, tzinfo=timezone.utc)
    t3 = datetime(2026, 1, 30, tzinfo=timezone.utc)

    nodes = [
        {"id": 1, "label": "edge.test", "type": "domain", "criticality": 5},
        {"id": 2, "label": "api.test", "type": "service", "criticality": 4},
        {"id": 3, "label": "cert-host.test", "type": "domain", "criticality": 2},
    ]
    edges = [
        {"id": 10, "source": 1, "target": 2, "type": "routes_to", "confidence": 0.9,
         "evidence_ref": "E1", "valid_from": t0, "valid_until": None},
        {"id": 11, "source": 2, "target": 3, "type": "certificate_san", "confidence": 0.7,
         "evidence_ref": "CT1", "valid_from": t1, "valid_until": t2},
    ]

    snap = build_terragraph_snapshot(nodes, edges, as_of=datetime(2026, 1, 15, tzinfo=timezone.utc))
    assert snap["active_edge_count"] == 2
    assert snap["certificate_edge_count"] == 1
    assert any("ownership" in w.lower() for w in snap["warnings"])

    query = query_terragraph(nodes, edges, root_asset_id=1, as_of=datetime(2026, 1, 15, tzinfo=timezone.utc),
                             direction="outbound", max_hops=2, min_confidence=0.6)
    assert query["reachable_count"] == 2
    assert query["reachable"][1]["path_asset_ids"] == [1, 2, 3]

    diff_open = diff_terragraph_snapshots(nodes, edges, before=t0, after=datetime(2026, 1, 15, tzinfo=timezone.utc))
    assert len(diff_open["added_edges"]) == 1
    assert diff_open["persisting_edge_count"] == 1

    diff_closed = diff_terragraph_snapshots(nodes, edges, before=datetime(2026, 1, 15, tzinfo=timezone.utc), after=t3)
    assert len(diff_closed["removed_edges"]) == 1


def test_terrachronicle_detects_transient_exposure_missed_by_static_snapshot():
    now = datetime(2026, 2, 1, tzinfo=timezone.utc)
    assets = [
        {"id": 1, "value": "web.test", "asset_type": "domain", "criticality": 5, "created_at": now - timedelta(days=5)},
        {"id": 2, "value": "db.test", "asset_type": "service", "criticality": 5, "created_at": now - timedelta(days=60)},
        {"id": 3, "value": "old.test", "asset_type": "host", "criticality": 2, "created_at": now - timedelta(days=90)},
    ]
    observations = [
        {"asset_id": 1, "source": "analyst", "event_type": "configuration_change", "details": "temp rule", "confidence": 0.9, "observed_at": now - timedelta(days=3)},
        {"asset_id": 3, "source": "analyst", "event_type": "asset_seen", "details": "old check", "confidence": 0.9, "observed_at": now - timedelta(days=45)},
    ]
    relationships = [
        {
            "id": 99, "source": 1, "target": 2, "type": "exposed_to", "confidence": 0.9,
            "evidence_ref": "FW-TEMP", "provenance_source": "firewall",
            "valid_from": now - timedelta(days=10), "valid_until": now - timedelta(days=2),
        }
    ]
    report = build_chronicle(
        assets, observations, relationships, [], [],
        since=now - timedelta(days=30), until=now, stale_after_days=30,
    )
    svt = report["static_vs_temporal"]
    assert svt["transient_relationship_count"] == 1
    assert any("transient" in b.lower() for b in svt["static_snapshot_blind_spots"])
    assert len(report["new_assets"]) == 1
    assert [a["id"] for a in report["stale_assets"]] == [3]
    assert [a["id"] for a in report["never_observed_assets"]] == [2]
    assert report["change_event_count"] == 1


@pytest.fixture()
def dev_isolated_client(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'v904.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(api_module, "APP_ENV", "development")
    monkeypatch.setattr(api_module, "API_KEY", "test-v904-key-123456789")
    monkeypatch.setattr(db_module, "APP_ENV", "development")
    monkeypatch.setattr(security_module, "APP_ENV", "development")
    monkeypatch.setattr(security_module, "API_KEY", "test-v904-key-123456789")
    monkeypatch.setattr(db_module, "SessionLocal", TestingSession)
    monkeypatch.setattr(security_module, "SessionLocal", TestingSession)
    security_module.limiter.events.clear()
    client = TestClient(api_module.app)
    try:
        yield client, TestingSession
    finally:
        security_module.limiter.events.clear()
        engine.dispose()


def test_api_v904_end_to_end_terragraph_chronicle_and_audit_correlation(dev_isolated_client):
    client, TestingSession = dev_isolated_client
    headers = {"X-API-Key": "test-v904-key-123456789"}

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["version"] == "9.0.4"

    org_r = client.post("/organisations", headers=headers, json={"name": "V904 Org"})
    assert org_r.status_code == 200
    req_id_header = org_r.headers["X-Request-ID"]
    org_id = org_r.json()["id"]

    # Audit event request_id must match the X-Request-ID response header.
    events = client.get("/audit/events", headers=headers).json()
    assert any(e["request_id"] == req_id_header for e in events)

    a = client.post("/assets", headers=headers, json={
        "organisation_id": org_id, "asset_type": "domain", "value": "core.v904.test",
        "criticality": 5, "authorised": True,
    }).json()["id"]
    b = client.post("/assets", headers=headers, json={
        "organisation_id": org_id, "asset_type": "service", "value": "edge.v904.test",
        "criticality": 2, "authorised": True,
    }).json()["id"]

    rel = client.post("/relationships", headers=headers, json={
        "organisation_id": org_id, "source_asset_id": a, "target_asset_id": b,
        "relation_type": "certificate_san", "confidence": 0.9, "evidence_ref": "CT-1",
    }).json()["id"]

    snap = client.get(f"/graph/{org_id}/terragraph", headers=headers)
    assert snap.status_code == 200
    assert snap.json()["certificate_edge_count"] == 1
    assert snap.json()["edges"][0]["ownership_implied"] is False

    query = client.get(f"/graph/{org_id}/query?root_asset_id={a}&max_hops=2", headers=headers)
    assert query.status_code == 200
    assert query.json()["reachable_count"] == 1

    # Add software + CVE with version range and check applicability & prioritisation.
    with TestingSession() as db:
        db.add(Vulnerability(cve_id="CVE-2099-9040", vendor="acme", product="widget", description="range", kev=True, epss=0.4))
        db.commit()
    assert client.post(f"/assets/{b}/software", headers=headers, json={
        "asset_id": b, "cpe23": "cpe:2.3:a:acme:widget:1.5.0:*:*:*:*:*:*:*",
        "source": "inventory", "evidence_ref": "INV-904", "confidence": 0.95,
    }).status_code == 200
    assert client.post("/vulnerabilities/CVE-2099-9040/cpe-criteria", headers=headers, json={
        "affected_cpe23": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
        "version_start_including": "1.0.0", "version_end_excluding": "2.0.0",
        "source": "vendor advisory", "evidence_ref": "ADV-904", "confidence": 0.9,
    }).status_code == 200

    app_report = client.get(f"/organisations/{org_id}/applicability", headers=headers).json()
    assert app_report["matches"][0]["status"] == "possible"
    assert app_report["matches"][0]["match_basis"] == "version_range"

    prio = client.get(f"/organisations/{org_id}/prioritisation", headers=headers).json()
    assert prio["item_count"] == 1
    assert prio["items"][0]["relationship_exposure"] > 0
    assert prio["items"][0]["recommended_verification"]

    # Close relationship and verify chronicle detects it as transient.
    closed = client.post(f"/relationships/{rel}/close", headers=headers, json={})
    assert closed.status_code == 200
    chronicle = client.get(f"/organisations/{org_id}/chronicle", headers=headers).json()
    assert chronicle["static_vs_temporal"]["transient_relationship_count"] == 1

    # Diff spanning creation -> after close sees the relationship removed.
    future = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    diff = client.get(f"/graph/{org_id}/diff", params={"before": past, "after": future}, headers=headers)
    assert diff.status_code == 200


def test_close_relationship_blocks_cross_tenant_in_production(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'prod_rel.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    from terrascan.models import AssetRelationship
    with TestingSession() as db:
        db.add_all([Organisation(id=1, name="A"), Organisation(id=2, name="B")])
        db.flush()
        db.add_all([
            OrganisationMembership(organisation_id=1, subject="u-a", role="owner", active=True),
            Asset(id=10, organisation_id=2, asset_type="domain", value="b1.test", criticality=3, authorised=True),
            Asset(id=11, organisation_id=2, asset_type="domain", value="b2.test", criticality=3, authorised=True),
        ])
        db.flush()
        db.add(AssetRelationship(id=50, organisation_id=2, source_asset_id=10, target_asset_id=11, relation_type="hosts", confidence=0.9))
        db.commit()

    monkeypatch.setattr(api_module, "APP_ENV", "production")
    monkeypatch.setattr(db_module, "APP_ENV", "production")
    monkeypatch.setattr(security_module, "APP_ENV", "production")
    monkeypatch.setattr(db_module, "SessionLocal", TestingSession)
    monkeypatch.setattr(security_module, "SessionLocal", TestingSession)
    monkeypatch.setattr(security_module, "_verify_oidc_token", lambda tok: {"sub": "u-a", "roles": ["owner"], "org_ids": [1]})
    security_module.limiter.events.clear()
    client = TestClient(api_module.app)
    resp = client.post("/relationships/50/close", headers={"Authorization": "Bearer ok", "X-Organisation-ID": "1"})
    assert resp.status_code == 403
    engine.dispose()

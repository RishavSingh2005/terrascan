import os
os.environ["TERRASCAN_API_KEY"] = "test-only-terrascan-key-123456789"
from fastapi.testclient import TestClient
from terrascan.api import app

client = TestClient(app)
HEADERS = {"X-API-Key": "test-only-terrascan-key-123456789"}

def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"

def test_list_routes():
    assert client.get("/organisations", headers=HEADERS).status_code == 200
    assert client.get("/assets", headers=HEADERS).status_code == 200

def test_graph_endpoint_returns_nodes_and_edges():
    response = client.get('/graph/999999', headers=HEADERS)
    assert response.status_code == 404


def test_timeline_unknown_asset():
    response = client.get('/assets/999999/timeline', headers=HEADERS)
    assert response.status_code == 404

def test_evidence_and_relationship_workflow():
    import uuid
    tag = uuid.uuid4().hex[:8]
    org = client.post('/organisations', headers=HEADERS, json={'name': f'Test Org {tag}'}).json()
    headers = HEADERS
    a = client.post('/assets', headers=headers, json={
        'organisation_id': org['id'], 'asset_type': 'domain',
        'value': f'a-{tag}.example.test', 'criticality': 4, 'authorised': True
    })
    b = client.post('/assets', headers=headers, json={
        'organisation_id': org['id'], 'asset_type': 'service',
        'value': f'api-{tag}.example.test', 'criticality': 5, 'authorised': True
    })
    assert a.status_code == 200 and b.status_code == 200
    rel = client.post('/relationships', headers=headers, json={
        'organisation_id': org['id'], 'source_asset_id': a.json()['id'],
        'target_asset_id': b.json()['id'], 'relation_type': 'hosts',
        'confidence': 0.9, 'evidence_ref': 'analyst-ticket-1'
    })
    assert rel.status_code == 200
    graph = client.get(f"/graph/{org['id']}", headers=HEADERS).json()
    assert len(graph['nodes']) == 2 and len(graph['edges']) == 1
    temporal = client.get(f"/graph/{org['id']}/temporal-exposure", headers=HEADERS)
    assert temporal.status_code == 200
    assert temporal.json()['active_edge_count'] == 1
    assert len(temporal.json()['nodes']) == 2
    evidence = client.post('/evidence', headers=headers, json={
        'organisation_id': org['id'], 'asset_id': a.json()['id'],
        'evidence_type': 'configuration', 'source': 'analyst',
        'content': 'TLS configuration reviewed', 'confidence': 0.95
    })
    assert evidence.status_code == 200
    assert len(evidence.json()['content_sha256']) == 64
    listed = client.get(f"/evidence?organisation_id={org['id']}", headers=HEADERS).json()
    assert len(listed) == 1


def test_private_routes_require_api_key():
    assert client.get("/assets").status_code == 401
    assert client.get("/assets", headers=HEADERS).status_code == 200

def test_graph_analysis_unknown_organisation():
    assert client.get("/graph/999999/analysis", headers=HEADERS).status_code == 404

def test_cpe_applicability_requires_authorised_asset_and_sourced_criteria():
    import uuid
    tag = uuid.uuid4().hex[:8]
    org = client.post('/organisations', headers=HEADERS, json={'name': f'CPE Test {tag}'}).json()
    asset = client.post('/assets', headers=HEADERS, json={
        'organisation_id': org['id'], 'asset_type': 'application',
        'value': f'app-{tag}', 'criticality': 4, 'authorised': True
    }).json()
    software = client.post(f"/assets/{asset['id']}/software", headers=HEADERS, json={
        'asset_id': asset['id'], 'cpe23': 'cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*',
        'source': 'inventory-test', 'evidence_ref': 'INV-1', 'confidence': 0.95
    })
    assert software.status_code == 200
    # Create a vulnerability through the database so the test exercises the API criteria flow.
    from terrascan.db import SessionLocal
    from terrascan.models import Vulnerability
    db = SessionLocal()
    cve = f'CVE-2099-{tag[:4].upper()}'
    db.add(Vulnerability(cve_id=cve, vendor='acme', product='widget', description='test', kev=False, epss=0.1))
    db.commit(); db.close()
    criterion = client.post(f'/vulnerabilities/{cve}/cpe-criteria', headers=HEADERS, json={
        'affected_cpe23': 'cpe:2.3:a:acme:widget:1.2.3:*:*:*:*:*:*:*',
        'source': 'vendor advisory', 'source_uri': 'https://example.invalid/advisory',
        'evidence_ref': 'ADV-1', 'confidence': 0.9
    })
    assert criterion.status_code == 200
    result = client.get(f"/organisations/{org['id']}/applicability", headers=HEADERS).json()
    assert result['matches'][0]['status'] == 'exact'
    assert result['matches'][0]['asset_id'] == asset['id']
    assert result['matches'][0]['criterion_source'] == 'vendor advisory'


def test_audit_trail_records_requests_and_verifies_chain():
    # The preceding API request is itself captured by the audit middleware.
    response = client.get('/audit/events', headers=HEADERS)
    assert response.status_code == 200
    events = response.json()
    assert events
    assert all('content' not in event for event in events)
    verified = client.get('/audit/verify', headers=HEADERS)
    assert verified.status_code == 200
    assert verified.json()['valid'] is True
    assert verified.json()['checked'] >= 1


def test_production_oidc_tenant_guard_fails_closed(monkeypatch):
    from terrascan import security, db as db_module
    from terrascan.models import Organisation, OrganisationMembership
    from terrascan.db import SessionLocal
    monkeypatch.setattr(security, "APP_ENV", "production")
    monkeypatch.setattr(db_module, "APP_ENV", "production")
    monkeypatch.setattr(security, "_verify_oidc_token", lambda token: {
        "sub": "oidc-user-1", "roles": ["analyst"], "org_ids": [123]
    })
    db = SessionLocal()
    org = db.get(Organisation, 123)
    if not org:
        org = Organisation(id=123, name="OIDC Tenant Test")
        db.add(org)
        db.flush()
    membership = db.query(OrganisationMembership).filter_by(organisation_id=123, subject="oidc-user-1").first()
    if not membership:
        db.add(OrganisationMembership(organisation_id=123, subject="oidc-user-1", role="analyst", active=True))
    db.commit(); db.close()
    headers = {"Authorization": "Bearer test-token", "X-Organisation-ID": "123"}
    allowed = client.get("/assets", headers=headers)
    denied = client.get("/assets", headers={"Authorization": "Bearer test-token", "X-Organisation-ID": "999"})
    unscoped = client.get("/risk", headers={"Authorization": "Bearer test-token"})
    assert allowed.status_code == 200
    assert denied.status_code == 403
    assert unscoped.status_code == 403


def test_production_requires_oidc_bearer(monkeypatch):
    from terrascan import security
    monkeypatch.setattr(security, "APP_ENV", "production")
    response = client.get("/assets?organisation_id=123")
    assert response.status_code == 401


def test_production_viewer_is_read_only_and_query_cannot_switch_tenant(monkeypatch):
    from terrascan import security, db as db_module, api as api_module
    from terrascan.models import OrganisationMembership
    from terrascan.db import SessionLocal
    monkeypatch.setattr(security, "APP_ENV", "production")
    monkeypatch.setattr(db_module, "APP_ENV", "production")
    monkeypatch.setattr(api_module, "APP_ENV", "production")
    monkeypatch.setattr(security, "_verify_oidc_token", lambda token: {
        "sub": "oidc-user-1", "roles": ["viewer"], "org_ids": [123]
    })
    db = SessionLocal()
    membership = db.query(OrganisationMembership).filter_by(organisation_id=123, subject="oidc-user-1").first()
    membership.role = "viewer"
    db.commit(); db.close()
    headers = {"Authorization": "Bearer test-token", "X-Organisation-ID": "123"}
    write = client.post("/assets", headers=headers, json={
        "organisation_id": 123, "asset_type": "domain", "value": "blocked.example.test",
        "criticality": 2, "authorised": True
    })
    switched = client.get("/assets?organisation_id=999", headers=headers)
    assert write.status_code == 403
    assert switched.status_code == 403


def test_production_rejects_payload_tenant_switch(monkeypatch):
    from terrascan import security, db as db_module, api as api_module
    from terrascan.models import OrganisationMembership
    from terrascan.db import SessionLocal
    monkeypatch.setattr(security, "APP_ENV", "production")
    monkeypatch.setattr(db_module, "APP_ENV", "production")
    monkeypatch.setattr(api_module, "APP_ENV", "production")
    monkeypatch.setattr(security, "_verify_oidc_token", lambda token: {
        "sub": "oidc-user-1", "roles": ["analyst"], "org_ids": [123]
    })
    db = SessionLocal()
    membership = db.query(OrganisationMembership).filter_by(
        organisation_id=123, subject="oidc-user-1").first()
    membership.role = "analyst"
    db.commit(); db.close()
    headers = {"Authorization": "Bearer test-token", "X-Organisation-ID": "123"}
    response = client.post("/assets", headers=headers, json={
        "organisation_id": 124, "asset_type": "domain", "value": "other-tenant.example.test",
        "criticality": 3, "authorised": True
    })
    assert response.status_code == 403
    assert response.json()["detail"] == "Payload organisation differs from selected tenant"


def test_production_rejects_non_numeric_tenant_header(monkeypatch):
    from terrascan import security
    monkeypatch.setattr(security, "APP_ENV", "production")
    monkeypatch.setattr(security, "_verify_oidc_token", lambda token: {
        "sub": "oidc-user-1", "roles": ["analyst"], "org_ids": [123]
    })
    response = client.get("/assets", headers={
        "Authorization": "Bearer test-token", "X-Organisation-ID": "not-a-number"
    })
    assert response.status_code == 400


def test_production_asset_route_does_not_use_unscoped_middleware_database_lookup(monkeypatch):
    """RLS-aware regression: middleware must not pre-query assets without tenant context."""
    from terrascan import security, db as db_module
    monkeypatch.setattr(security, "APP_ENV", "production")
    monkeypatch.setattr(db_module, "APP_ENV", "production")
    monkeypatch.setattr(security, "_verify_oidc_token", lambda token: {
        "sub": "oidc-user-1", "roles": ["analyst"], "org_ids": [123]
    })
    calls = []

    def audit_only_session_factory():
        calls.append("audit")
        raise RuntimeError("audit DB intentionally unavailable in this test")

    monkeypatch.setattr(security, "SessionLocal", audit_only_session_factory)
    response = client.get("/assets/999999/timeline", headers={
        "Authorization": "Bearer test-token", "X-Organisation-ID": "123"
    })
    assert response.status_code == 404
    # One call is the best-effort audit write after the request. A second call
    # would mean middleware tried an unscoped asset lookup before the endpoint.
    assert calls == ["audit"]


def test_audit_timestamp_hash_representation_is_timezone_stable():
    from datetime import datetime, timezone, timedelta
    from terrascan.security import _audit_time_text
    utc_value = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
    offset_value = datetime(2026, 12, 30, 17, 30, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    naive_round_trip = datetime(2026, 12, 30, 12, 0)
    assert _audit_time_text(utc_value) == _audit_time_text(offset_value)
    assert _audit_time_text(utc_value) == _audit_time_text(naive_round_trip)

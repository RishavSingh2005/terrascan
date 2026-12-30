"""Offline end-to-end OIDC JWT, JWKS key-rotation, and tenant-isolation tests.

These tests run against a temporary SQLite database and a local loopback JWKS
HTTP server using real RSA-2048 keys. They verify application-layer OIDC,
authorisation, and defence-in-depth tenant checks. They do NOT replace live
PostgreSQL RLS integration testing or an independent identity-provider test.
"""
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import hmac
import json
from threading import Thread
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from jwt.algorithms import RSAAlgorithm
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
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
    Evidence,
    Organisation,
    OrganisationMembership,
    Vulnerability,
)

ISSUER = "https://idp.terrascan.test"
AUDIENCE = "terrascan-api-test"


def _make_rsa_keypair(kid: str):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": kid, "use": "sig", "alg": "RS256"})
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_key, public_jwk, public_pem


def _sign_token(private_key, kid: str, overrides: dict | None = None, remove: set[str] | None = None):
    now = datetime.now(timezone.utc)
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user-a",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=10)).timestamp()),
        "roles": ["analyst"],
        "org_ids": [101],
    }
    if overrides:
        claims.update(overrides)
    if remove:
        for key in remove:
            claims.pop(key, None)
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": kid})


@pytest.fixture()
def jwks_env():
    key1, jwk1, pub1_pem = _make_rsa_keypair("kid-1")
    key2, jwk2, _ = _make_rsa_keypair("kid-2")
    attacker_key, _, _ = _make_rsa_keypair("kid-1")
    state = {"keys": [jwk1]}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path != "/.well-known/jwks.json":
                self.send_response(404)
                self.end_headers()
                return
            body = json.dumps({"keys": state["keys"]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield {
            "url": f"http://127.0.0.1:{port}/.well-known/jwks.json",
            "state": state,
            "key1": key1,
            "jwk1": jwk1,
            "pub1_pem": pub1_pem,
            "key2": key2,
            "jwk2": jwk2,
            "attacker_key": attacker_key,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.fixture()
def prod_env(tmp_path, monkeypatch, jwks_env):
    db_file = tmp_path / "oidc_isolation.db"
    test_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        pool_pre_ping=True,
    )
    TestingSession = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=test_engine)

    with TestingSession() as db:
        db.add_all([
            Organisation(id=101, name="Tenant Alpha"),
            Organisation(id=202, name="Tenant Beta"),
        ])
        db.flush()
        db.add_all([
            OrganisationMembership(organisation_id=101, subject="user-a", role="analyst", active=True),
            OrganisationMembership(organisation_id=202, subject="user-b", role="owner", active=True),
            Asset(id=1, organisation_id=101, asset_type="domain", value="alpha.test", criticality=4, authorised=True),
            Asset(id=2, organisation_id=202, asset_type="domain", value="beta.test", criticality=5, authorised=True),
            Vulnerability(cve_id="CVE-2099-0001", vendor="acme", product="widget", description="test", kev=False, epss=0.2),
        ])
        db.flush()
        db.add(Evidence(
            organisation_id=202,
            asset_id=2,
            evidence_type="config",
            source="analyst",
            content="beta-secret-evidence",
            content_sha256="a" * 64,
            confidence=0.9,
        ))
        db.commit()

    monkeypatch.setattr(api_module, "APP_ENV", "production")
    monkeypatch.setattr(db_module, "APP_ENV", "production")
    monkeypatch.setattr(security_module, "APP_ENV", "production")
    monkeypatch.setattr(db_module, "SessionLocal", TestingSession)
    monkeypatch.setattr(security_module, "SessionLocal", TestingSession)
    monkeypatch.setattr(security_module, "OIDC_ISSUER", ISSUER)
    monkeypatch.setattr(security_module, "OIDC_AUDIENCE", AUDIENCE)
    monkeypatch.setattr(security_module, "OIDC_JWKS_URL", jwks_env["url"])
    monkeypatch.setattr(security_module, "_jwks_client", None)
    security_module.limiter.events.clear()

    client = TestClient(api_module.app)
    try:
        yield client, TestingSession, jwks_env
    finally:
        security_module._jwks_client = None
        security_module.limiter.events.clear()
        test_engine.dispose()


def _headers(token: str, org_id: str | None = "101") -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if org_id is not None:
        headers["X-Organisation-ID"] = org_id
    return headers


def test_health_is_public_in_production(prod_env):
    client, _, _ = prod_env
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_oidc_rejects_missing_and_non_bearer_auth(prod_env):
    client, _, _ = prod_env
    assert client.get("/assets", headers={"X-Organisation-ID": "101"}).status_code == 401
    assert client.get("/assets", headers={"Authorization": "Basic abc", "X-Organisation-ID": "101"}).status_code == 401


def test_oidc_valid_rs256_token_and_key_rotation(prod_env):
    client, _, jwks = prod_env
    tok1 = _sign_token(jwks["key1"], "kid-1")
    assert client.get("/assets", headers=_headers(tok1, "101")).status_code == 200

    # Rotate JWKS to replace kid-1 with kid-2.
    jwks["state"]["keys"] = [jwks["jwk2"]]
    tok2 = _sign_token(jwks["key2"], "kid-2")
    # During PyJWT's refresh cooldown, forced refreshes for unknown kids are suppressed.
    assert client.get("/assets", headers=_headers(tok2, "101")).status_code == 401

    # Once cooldown elapses, the rotated key is fetched and accepted, and the
    # removed kid-1 is no longer trusted (no unbounded per-key LRU cache).
    security_module._jwks_client._last_successful_fetch -= 31
    assert client.get("/assets", headers=_headers(tok2, "101")).status_code == 200
    assert client.get("/assets", headers=_headers(tok1, "101")).status_code == 401

    # Unknown signing key ID must fail closed.
    tok_unknown = _sign_token(jwks["key2"], "kid-unknown")
    assert client.get("/assets", headers=_headers(tok_unknown, "101")).status_code == 401


@pytest.mark.parametrize(
    "case",
    [
        "expired",
        "wrong_issuer",
        "wrong_audience",
        "missing_sub",
        "missing_iat",
        "missing_exp",
        "missing_iss",
        "missing_aud",
        "empty_sub",
        "invalid_signature",
        "hs256_confusion",
        "bad_org_ids_bool",
        "bad_org_ids_zero",
        "bad_org_ids_negative",
        "bad_org_ids_alpha",
        "bad_org_ids_unicode_digit",
        "bad_org_ids_string",
        "bad_roles_string",
        "bad_roles_int_item",
    ],
)
def test_oidc_rejects_invalid_tokens(prod_env, case):
    client, _, jwks = prod_env
    now = datetime.now(timezone.utc)
    if case == "expired":
        token = _sign_token(jwks["key1"], "kid-1", {"exp": int((now - timedelta(seconds=10)).timestamp())})
    elif case == "wrong_issuer":
        token = _sign_token(jwks["key1"], "kid-1", {"iss": "https://evil.example"})
    elif case == "wrong_audience":
        token = _sign_token(jwks["key1"], "kid-1", {"aud": "other-api"})
    elif case.startswith("missing_"):
        token = _sign_token(jwks["key1"], "kid-1", remove={case.removeprefix("missing_")})
    elif case == "empty_sub":
        token = _sign_token(jwks["key1"], "kid-1", {"sub": ""})
    elif case == "invalid_signature":
        token = _sign_token(jwks["attacker_key"], "kid-1")
    elif case == "hs256_confusion":
        # Construct manually because PyJWT itself refuses to sign HS256 with a PEM public key.
        def _b64u(raw: bytes) -> str:
            return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

        header_b64 = _b64u(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "kid-1"}).encode("utf-8"))
        payload_b64 = _b64u(json.dumps({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "user-a",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=10)).timestamp()),
            "roles": ["analyst"],
            "org_ids": [101],
        }).encode("utf-8"))
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        sig = hmac.new(jwks["pub1_pem"], signing_input, hashlib.sha256).digest()
        token = f"{header_b64}.{payload_b64}.{_b64u(sig)}"
    elif case == "bad_org_ids_bool":
        token = _sign_token(jwks["key1"], "kid-1", {"org_ids": [True]})
    elif case == "bad_org_ids_zero":
        token = _sign_token(jwks["key1"], "kid-1", {"org_ids": [0]})
    elif case == "bad_org_ids_negative":
        token = _sign_token(jwks["key1"], "kid-1", {"org_ids": [-101]})
    elif case == "bad_org_ids_alpha":
        token = _sign_token(jwks["key1"], "kid-1", {"org_ids": ["abc"]})
    elif case == "bad_org_ids_unicode_digit":
        token = _sign_token(jwks["key1"], "kid-1", {"org_ids": ["\u00b2"]})
    elif case == "bad_org_ids_string":
        token = _sign_token(jwks["key1"], "kid-1", {"org_ids": "101"})
    elif case == "bad_roles_string":
        token = _sign_token(jwks["key1"], "kid-1", {"roles": "analyst"})
    elif case == "bad_roles_int_item":
        token = _sign_token(jwks["key1"], "kid-1", {"roles": [123]})
    else:
        raise AssertionError(f"Unhandled case: {case}")

    response = client.get("/assets", headers=_headers(token, "101"))
    assert response.status_code == 401


def test_oidc_unconfigured_fails_closed(prod_env, monkeypatch):
    client, _, jwks = prod_env
    monkeypatch.setattr(security_module, "OIDC_ISSUER", "")
    token = _sign_token(jwks["key1"], "kid-1")
    assert client.get("/assets", headers=_headers(token, "101")).status_code == 401


@pytest.mark.parametrize("bad_header", ["0", "-1", "abc", "1.5"])
def test_malformed_organisation_header_returns_400(prod_env, bad_header):
    client, _, jwks = prod_env
    token = _sign_token(jwks["key1"], "kid-1")
    response = client.get("/assets", headers=_headers(token, bad_header))
    assert response.status_code == 400


def test_unicode_digit_organisation_header_returns_400_not_500(prod_env):
    import asyncio
    _, _, jwks = prod_env
    token = _sign_token(jwks["key1"], "kid-1")
    messages = []

    async def run_asgi():
        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/assets",
            "raw_path": b"/assets",
            "query_string": b"",
            "headers": [
                (b"authorization", f"Bearer {token}".encode("ascii")),
                (b"x-organisation-id", b"\xb2"),  # Latin-1 superscript '²'
            ],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 80),
        }

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            messages.append(message)

        await api_module.app(scope, receive, send)

    asyncio.run(run_asgi())
    start = next(m for m in messages if m["type"] == "http.response.start")
    assert start["status"] == 400


def test_missing_and_revoked_membership_are_denied(prod_env):
    client, TestingSession, jwks = prod_env
    # Valid JWT claiming org 101, but no membership row exists for user-ghost.
    ghost_token = _sign_token(jwks["key1"], "kid-1", {"sub": "user-ghost", "org_ids": [101]})
    assert client.get("/assets", headers=_headers(ghost_token, "101")).status_code == 403

    # Revoke active membership for user-a and verify access is immediately denied.
    with TestingSession() as db:
        member = db.query(OrganisationMembership).filter_by(organisation_id=101, subject="user-a").one()
        member.active = False
        db.commit()
    token_a = _sign_token(jwks["key1"], "kid-1", {"sub": "user-a", "org_ids": [101]})
    assert client.get("/assets", headers=_headers(token_a, "101")).status_code == 403


def test_role_downgrade_blocks_all_tenant_writes(prod_env):
    client, TestingSession, jwks = prod_env
    with TestingSession() as db:
        member = db.query(OrganisationMembership).filter_by(organisation_id=101, subject="user-a").one()
        member.role = "viewer"
        db.commit()
    # Even if token still carries analyst role claim, DB membership role wins.
    token = _sign_token(jwks["key1"], "kid-1", {"sub": "user-a", "roles": ["analyst"], "org_ids": [101]})
    hdr = _headers(token, "101")
    assert client.get("/assets", headers=hdr).status_code == 200
    assert client.post("/assets", headers=hdr, json={
        "organisation_id": 101, "asset_type": "domain", "value": "blocked.alpha.test",
        "criticality": 2, "authorised": True,
    }).status_code == 403
    assert client.post("/observations", headers=hdr, json={
        "asset_id": 1, "source": "analyst", "event_type": "note", "details": "x", "confidence": 0.5,
    }).status_code == 403
    assert client.post("/relationships", headers=hdr, json={
        "organisation_id": 101, "source_asset_id": 1, "target_asset_id": 1,
        "relation_type": "self", "confidence": 0.5,
    }).status_code == 403
    assert client.post("/evidence", headers=hdr, json={
        "organisation_id": 101, "asset_id": 1, "evidence_type": "note",
        "source": "analyst", "content": "x", "confidence": 0.5,
    }).status_code == 403
    assert client.post("/assets/1/software", headers=hdr, json={
        "asset_id": 1, "cpe23": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
        "source": "inv", "evidence_ref": "E1", "confidence": 0.9,
    }).status_code == 403


def test_cross_tenant_read_and_write_isolation(prod_env):
    client, _, jwks = prod_env
    token_a = _sign_token(jwks["key1"], "kid-1", {"sub": "user-a", "roles": ["owner"], "org_ids": [101]})
    hdr = _headers(token_a, "101")

    # Tenant A cannot read tenant B routes or object IDs.
    assert client.get("/assets?organisation_id=202", headers=hdr).status_code == 403
    assert client.get("/evidence?organisation_id=202", headers=hdr).status_code == 403
    assert client.get("/graph/202", headers=hdr).status_code == 403
    assert client.get("/graph/202/analysis", headers=hdr).status_code == 403
    assert client.get("/graph/202/temporal-exposure", headers=hdr).status_code == 403
    assert client.get("/organisations/202/applicability", headers=hdr).status_code == 403
    assert client.get("/assets/2/timeline", headers=hdr).status_code == 403
    # Leading-zero route org cannot bypass exact match check.
    assert client.get("/graph/0101", headers=hdr).status_code == 403
    # Observations list only returns tenant A rows (none for asset 2).
    assert client.get("/observations?asset_id=2", headers=hdr).json() == []
    # Organisations list only exposes tenant A.
    assert [o["id"] for o in client.get("/organisations", headers=hdr).json()] == [101]

    # Tenant A cannot mutate tenant B resources via payload or path IDs.
    assert client.post("/observations", headers=hdr, json={
        "asset_id": 2, "source": "analyst", "event_type": "note", "details": "idor", "confidence": 0.5,
    }).status_code == 403
    assert client.post("/assets/2/software", headers=hdr, json={
        "asset_id": 2, "cpe23": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
        "source": "inv", "evidence_ref": "E1", "confidence": 0.9,
    }).status_code == 403
    assert client.post("/relationships", headers=hdr, json={
        "organisation_id": 101, "source_asset_id": 1, "target_asset_id": 2,
        "relation_type": "cross", "confidence": 0.5,
    }).status_code == 403
    assert client.post("/evidence", headers=hdr, json={
        "organisation_id": 101, "asset_id": 2, "evidence_type": "note",
        "source": "analyst", "content": "idor", "confidence": 0.5,
    }).status_code == 403
    assert client.post("/assets", headers=hdr, json={
        "organisation_id": 202, "asset_type": "domain", "value": "evil.beta.test",
        "criticality": 1, "authorised": True,
    }).status_code == 403


def test_global_admin_and_shared_catalog_guards(prod_env):
    client, _, jwks = prod_env
    tenant_token = _sign_token(jwks["key1"], "kid-1", {"sub": "user-a", "roles": ["owner"], "org_ids": [101]})
    tenant_hdr = _headers(tenant_token, "101")
    for method, path, kwargs in [
        ("POST", "/organisations", {"json": {"name": "Unauthorized Org"}}),
        ("GET", "/audit/events", {}),
        ("GET", "/audit/verify", {}),
        ("POST", "/intelligence/sync", {}),
        ("POST", "/vulnerabilities/CVE-2099-0001/cpe-criteria", {"json": {
            "affected_cpe23": "cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*",
            "source": "test", "confidence": 0.9,
        }}),
    ]:
        assert client.request(method, path, headers=tenant_hdr, **kwargs).status_code == 403

    # Shared read catalogue is accessible to authenticated users without X-Organisation-ID.
    assert client.get("/vulnerabilities", headers=_headers(tenant_token, None)).status_code == 200

    # Platform admin can call global routes without X-Organisation-ID,
    # and cannot select an organisation missing from org_ids.
    admin_token = _sign_token(jwks["key1"], "kid-1", {"sub": "platform-op", "roles": ["platform_admin"], "org_ids": []})
    assert client.post("/organisations", headers=_headers(admin_token, None), json={"name": "Admin Org"}).status_code == 200
    assert client.get("/audit/verify", headers=_headers(admin_token, None)).status_code == 200
    assert client.get("/audit/verify", headers=_headers(admin_token, "202")).status_code == 403


def test_docker_compose_dashboard_networking_policy():
    from pathlib import Path
    import yaml

    compose_path = Path(__file__).resolve().parents[1] / "docker-compose.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    dashboard = data["services"]["dashboard"]
    assert "--server.address 0.0.0.0" in dashboard["command"]
    assert dashboard["ports"] == ["127.0.0.1:8501:8501"]
    assert dashboard["environment"]["TERRASCAN_API_URL"] == "http://api:8000"
    api = data["services"]["api"]
    assert api["ports"] == ["127.0.0.1:8000:8000"]

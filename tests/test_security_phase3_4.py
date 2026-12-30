"""Tests for Phase 3 & 4 security controls: payload limits, Redis limiter, audit checkpoints."""
import hashlib
import hmac
import json

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from terrascan import api as api_module
from terrascan import db as db_module
from terrascan import security as security_module
from terrascan.audit_checkpoint import build_audit_checkpoint
from terrascan.db import Base
from terrascan.models import AuditEvent
from terrascan.rate_limit import RedisSlidingWindowLimiter


class _FakeRedisScript:
    def __init__(self, client):
        self.client = client

    def __call__(self, keys, args):
        if self.client.fail:
            raise ConnectionError("Redis unavailable")
        key = keys[0]
        limit = int(args[2])
        count = self.client.counts.get(key, 0)
        if count >= limit:
            return 0
        self.client.counts[key] = count + 1
        return 1


class _FakeRedis:
    def __init__(self, *, fail: bool = False):
        self.fail = fail
        self.counts: dict[str, int] = {}

    def register_script(self, script: str):
        assert "ZREMRANGEBYSCORE" in script and "ZCARD" in script
        return _FakeRedisScript(self)


def test_redis_sliding_window_limiter_enforces_limit_and_outage_policy():
    fake = _FakeRedis()
    limiter = RedisSlidingWindowLimiter(fake, limit=2, window_seconds=60, fail_closed=True)
    assert limiter.allowed("org:1:user:a") is True
    assert limiter.allowed("org:1:user:a") is True
    assert limiter.allowed("org:1:user:a") is False
    # Outage fail-closed denies requests.
    fake.fail = True
    assert limiter.allowed("org:1:user:a") is False
    # Outage fail-open permits requests.
    open_limiter = RedisSlidingWindowLimiter(fake, limit=2, window_seconds=60, fail_closed=False)
    assert open_limiter.allowed("org:1:user:a") is True


def test_request_body_limit_returns_413(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{(tmp_path / 'lim.db').as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(api_module, "APP_ENV", "development")
    monkeypatch.setattr(api_module, "API_KEY", "test-p34-key-123456789")
    monkeypatch.setattr(db_module, "APP_ENV", "development")
    monkeypatch.setattr(security_module, "APP_ENV", "development")
    monkeypatch.setattr(security_module, "API_KEY", "test-p34-key-123456789")
    monkeypatch.setattr(security_module, "MAX_REQUEST_BYTES", 64)
    monkeypatch.setattr(db_module, "SessionLocal", TestingSession)
    monkeypatch.setattr(security_module, "SessionLocal", TestingSession)
    security_module.limiter.events.clear()
    client = TestClient(api_module.app)
    try:
        headers = {"X-API-Key": "test-p34-key-123456789"}
        oversized = client.post("/organisations", headers=headers, json={"name": "A" * 200})
        assert oversized.status_code == 413
        assert oversized.headers.get("X-Request-ID")
        # Small body still passes middleware and parses JSON normally.
        ok = client.post("/organisations", headers=headers, json={"name": "Small Org"})
        assert ok.status_code == 200
        # Invalid Content-Length header returns 400.
        bad_len = client.post(
            "/organisations",
            headers={**headers, "Content-Length": "not-an-int"},
            content=b'{"name":"x"}',
        )
        assert bad_len.status_code == 400
    finally:
        security_module.limiter.events.clear()
        engine.dispose()


def test_audit_checkpoint_hmac_signature_and_admin_guard(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{(tmp_path / 'cp.db').as_posix()}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    Base.metadata.create_all(bind=engine)
    monkeypatch.setattr(api_module, "APP_ENV", "development")
    monkeypatch.setattr(api_module, "API_KEY", "test-cp-key-123456789")
    monkeypatch.setattr(api_module, "AUDIT_SIGNING_KEY", "test-signing-secret-xyz")
    monkeypatch.setattr(db_module, "APP_ENV", "development")
    monkeypatch.setattr(security_module, "APP_ENV", "development")
    monkeypatch.setattr(security_module, "API_KEY", "test-cp-key-123456789")
    monkeypatch.setattr(db_module, "SessionLocal", TestingSession)
    monkeypatch.setattr(security_module, "SessionLocal", TestingSession)
    security_module.limiter.events.clear()
    client = TestClient(api_module.app)
    try:
        headers = {"X-API-Key": "test-cp-key-123456789"}
        assert client.post("/organisations", headers=headers, json={"name": "CP Org"}).status_code == 200
        res = client.get("/audit/checkpoint", headers=headers)
        assert res.status_code == 200
        cp = res.json()
        assert cp["chain_valid"] is True
        assert cp["event_count"] >= 1
        assert cp["signature_algorithm"] == "HMAC-SHA256"
        # Recompute canonical HMAC over signed fields.
        signed_subset = {
            k: cp[k]
            for k in (
                "generated_at", "event_count", "first_event_id", "last_event_id",
                "head_hash", "chain_valid", "verified_count", "failed_event_id",
            )
        }
        canonical = json.dumps(signed_subset, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_sig = hmac.new(b"test-signing-secret-xyz", canonical, hashlib.sha256).hexdigest()
        assert cp["signature"] == expected_sig

        # Non-platform-admin tenant user is denied in production.
        monkeypatch.setattr(security_module, "APP_ENV", "production")
        monkeypatch.setattr(db_module, "APP_ENV", "production")
        monkeypatch.setattr(api_module, "APP_ENV", "production")
        monkeypatch.setattr(security_module, "_verify_oidc_token", lambda tok: {
            "sub": "tenant-owner", "roles": ["owner"], "org_ids": [1]
        })
        denied = client.get("/audit/checkpoint", headers={"Authorization": "Bearer ok", "X-Organisation-ID": "1"})
        assert denied.status_code == 403

        # Direct call without signing key leaves signature empty.
        with TestingSession() as db:
            unsigned = build_audit_checkpoint(db, signing_key=None)
            assert unsigned["signature"] is None
            assert unsigned["event_count"] == db.query(AuditEvent).count()
    finally:
        security_module.limiter.events.clear()
        engine.dispose()

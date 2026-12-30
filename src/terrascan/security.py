"""Deployment security middleware; use a gateway/WAF + Redis for distributed rate limiting."""
from datetime import datetime, timezone
from hashlib import sha256
from uuid import uuid4

from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy import desc, select, text

from .config import (
    API_KEY,
    APP_ENV,
    MAX_REQUEST_BYTES,
    OIDC_AUDIENCE,
    OIDC_ISSUER,
    OIDC_JWKS_URL,
)
from .db import SessionLocal
from .models import AuditEvent
from .rate_limit import SlidingWindowLimiter, build_rate_limiter

try:
    import jwt
except ImportError:  # pragma: no cover - dependency is declared for installed builds
    jwt = None

_jwks_client = None
def _verify_oidc_token(token: str):
    global _jwks_client
    if jwt is None or not (OIDC_ISSUER and OIDC_AUDIENCE and OIDC_JWKS_URL):
        raise ValueError("OIDC is not configured")
    if _jwks_client is None:
        # Use PyJWT's TTL-bounded JWK Set cache rather than the unbounded-TTL
        # per-key LRU cache (`cache_keys=True`) so revoked keys stop being
        # trusted after the JWK Set refreshes, while `cooldown_duration` limits
        # forced refreshes triggered by unknown `kid` values.
        _jwks_client = jwt.PyJWKClient(
            OIDC_JWKS_URL,
            cache_keys=False,
            cache_jwk_set=True,
            lifespan=300,
            cooldown_duration=30,
        )
    signing_key = _jwks_client.get_signing_key_from_jwt(token)
    claims = jwt.decode(token, signing_key.key, algorithms=["RS256"],
                        issuer=OIDC_ISSUER, audience=OIDC_AUDIENCE,
                        options={"require": ["exp", "iat", "sub", "iss", "aud"]})
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise ValueError("Token subject is missing")
    roles = claims.get("roles", [])
    org_ids = claims.get("org_ids", [])
    if not isinstance(roles, list) or not all(isinstance(x, str) for x in roles):
        raise ValueError("Invalid roles claim")
    if not isinstance(org_ids, list) or not all(
        (isinstance(x, int) and not isinstance(x, bool) and x > 0)
        or (isinstance(x, str) and x.isascii() and x.isdigit() and int(x) > 0)
        for x in org_ids
    ):
        raise ValueError("Invalid org_ids claim")
    return claims


limiter = build_rate_limiter()


def _rate_limit_key(request: Request, actor: str | None = None) -> str:
    client = request.client.host if request.client else "unknown"
    tenant = request.headers.get("x-organisation-id", "").strip()
    scope = f"{request.method}:{request.url.path}"
    if actor:
        return f"actor:{actor[:16]}:org:{tenant or 'global'}:{scope}"
    return f"ip:{client}:{scope}"


def _audit_time_text(value: datetime) -> str:
    """Canonical UTC-naive representation stable across SQLite/PostgreSQL drivers."""
    if value.tzinfo is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)
    return value.isoformat()


PUBLIC_PATHS = {"/health", "/openapi.json", "/docs", "/docs/oauth2-redirect", "/redoc"}

async def security_middleware(request: Request, call_next):
    request_id = uuid4().hex
    path = request.url.path
    protected = path not in PUBLIC_PATHS and not path.startswith("/static/")
    actor = "anonymous"
    if protected:
        # Reject oversized request payloads before authentication/DB work.
        if request.method in {"POST", "PUT", "PATCH"}:
            content_length = request.headers.get("content-length")
            if content_length:
                try:
                    if int(content_length) > MAX_REQUEST_BYTES:
                        return JSONResponse(
                            {"detail": f"Request body exceeds limit of {MAX_REQUEST_BYTES} bytes"},
                            status_code=413,
                            headers={"X-Request-ID": request_id},
                        )
                except ValueError:
                    return JSONResponse(
                        {"detail": "Invalid Content-Length header"},
                        status_code=400,
                        headers={"X-Request-ID": request_id},
                    )
            body = await request.body()
            if len(body) > MAX_REQUEST_BYTES:
                return JSONResponse(
                    {"detail": f"Request body exceeds limit of {MAX_REQUEST_BYTES} bytes"},
                    status_code=413,
                    headers={"X-Request-ID": request_id},
                )
        retry_after = str(getattr(limiter, "window", 60))
        if not limiter.allowed(_rate_limit_key(request)):
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429,
                                headers={"Retry-After": retry_after, "X-Request-ID": request_id})
        if APP_ENV == "production":
            auth = request.headers.get("authorization", "")
            if not auth.startswith("Bearer "):
                return JSONResponse({"detail": "Bearer OIDC access token required"}, status_code=401)
            try:
                claims = _verify_oidc_token(auth[7:].strip())
            except Exception:
                return JSONResponse({"detail": "Invalid or expired OIDC access token"}, status_code=401)
            request.state.principal = claims
            actor = sha256(claims["sub"].encode("utf-8")).hexdigest()
            # Every tenant operation is bound to one signed-token tenant selection.
            tenant_id = request.headers.get("x-organisation-id", "").strip()
            if tenant_id and (not tenant_id.isascii() or not tenant_id.isdigit() or int(tenant_id) <= 0):
                return JSONResponse({"detail": "X-Organisation-ID must be a positive integer"}, status_code=400)
            org_ids = {str(x) for x in claims.get("org_ids", [])}
            global_admin_paths = {"/audit/events", "/audit/verify", "/audit/checkpoint", "/intelligence/sync"}
            if (path in global_admin_paths or path == "/organisations" and request.method == "POST"
                    or path.startswith("/vulnerabilities/") and path.endswith("/cpe-criteria")):
                permitted = "platform_admin" in claims.get("roles", [])
            elif path == "/vulnerabilities" and request.method == "GET":
                permitted = True
            else:
                permitted = bool(tenant_id and tenant_id in org_ids)
                if path.startswith("/graph/") or path.startswith("/organisations/"):
                    parts = path.strip("/").split("/")
                    route_org = parts[1] if len(parts) > 1 else ""
                    permitted = permitted and route_org == tenant_id
                # Do not query assets in middleware: FORCE RLS hides rows from a
                # session without tenant context. get_db() establishes the verified
                # tenant context and endpoint queries enforce asset ownership.
            if not permitted:
                return JSONResponse({"detail": "Access denied: select an organisation you are authorised to access"}, status_code=403)
        else:
            supplied = request.headers.get("x-api-key", "")
            if not API_KEY or API_KEY == "change-this-before-exposing-the-api" or supplied != API_KEY:
                return JSONResponse({"detail": "A configured X-API-Key is required"}, status_code=401)
            actor = sha256(supplied.encode("utf-8")).hexdigest()
    response = await call_next(request)
    # Metadata only: no headers, query values, tokens, or request bodies are persisted.
    if protected:
        db = None
        try:
            # Audit persistence is best-effort and must never turn an otherwise
            # successful API response into a 500 when the audit store is unavailable.
            db = SessionLocal()
            if db.bind.dialect.name == "postgresql":
                # Serialize append operations so concurrent requests cannot fork the
                # predecessor chain. The transaction-scoped lock releases on commit.
                db.execute(text("SELECT pg_advisory_xact_lock(741852963)"))
            previous = db.scalar(select(AuditEvent.event_hash).order_by(desc(AuditEvent.id)).limit(1)) or ("0" * 64)
            created = datetime.now(timezone.utc)
            material = "|".join([previous, request_id, request.method, path, str(response.status_code), actor, _audit_time_text(created)])
            digest = sha256(material.encode("utf-8")).hexdigest()
            db.add(AuditEvent(request_id=request_id, method=request.method, path=path[:500],
                              status_code=response.status_code, actor_fingerprint=actor,
                              previous_hash=previous, event_hash=digest, created_at=created))
            db.commit()
        except Exception:
            if db is not None:
                db.rollback()
        finally:
            if db is not None:
                db.close()
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-Request-ID"] = request_id
    return response


def verify_audit_chain(db):
    """Verify event hashes and predecessor links in insertion order."""
    rows = db.scalars(select(AuditEvent).order_by(AuditEvent.id)).all()
    previous = "0" * 64
    for checked, row in enumerate(rows):
        material = "|".join([previous, row.request_id, row.method, row.path, str(row.status_code), row.actor_fingerprint, _audit_time_text(row.created_at)])
        expected = sha256(material.encode("utf-8")).hexdigest()
        if row.previous_hash != previous or row.event_hash != expected:
            return {"valid": False, "checked": checked, "failed_event_id": row.id}
        previous = row.event_hash
    return {"valid": True, "checked": len(rows), "failed_event_id": None}

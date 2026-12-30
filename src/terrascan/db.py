from fastapi import Request, HTTPException
from sqlalchemy import create_engine, text, select
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from .config import DATABASE_URL, APP_ENV

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase):
    pass


def get_db(request: Request):
    """Bind each production DB transaction to one verified tenant context."""
    db = SessionLocal()
    tenant_context_set = False
    try:
        if APP_ENV == "production":
            principal = getattr(request.state, "principal", None)
            tenant_id = request.headers.get("x-organisation-id", "").strip()
            if not principal:
                raise HTTPException(401, "Authenticated identity required")
            if not tenant_id:
                # Shared vulnerability catalogue and platform-admin operations are global.
                if "platform_admin" in principal.get("roles", []):
                    yield db
                    return
                if request.url.path == "/vulnerabilities" and request.method == "GET":
                    yield db
                    return
                raise HTTPException(400, "X-Organisation-ID header is required")
            if not tenant_id.isascii() or not tenant_id.isdigit() or int(tenant_id) <= 0:
                raise HTTPException(400, "X-Organisation-ID must be a positive integer")
            if tenant_id not in {str(x) for x in principal.get("org_ids", [])}:
                raise HTTPException(403, "Tenant is not present in the verified identity token")
            # Set the verified tenant context before reading membership. This allows
            # organisation_memberships itself to be protected by FORCE RLS.
            if db.bind.dialect.name == "postgresql":
                db.execute(text("SELECT set_config('terrascan.organisation_id', :tenant, false)"), {"tenant": tenant_id})
                tenant_context_set = True
            from .models import OrganisationMembership
            membership = db.scalar(select(OrganisationMembership).where(
                OrganisationMembership.organisation_id == int(tenant_id),
                OrganisationMembership.subject == principal["sub"],
                OrganisationMembership.active.is_(True)))
            if not membership:
                raise HTTPException(403, "No active organisation membership")
            if request.method not in {"GET", "HEAD", "OPTIONS"} and membership.role not in {"owner", "admin", "analyst"}:
                raise HTTPException(403, "This role cannot modify tenant data")
        yield db
    finally:
        if tenant_context_set and db.bind.dialect.name == "postgresql":
            try:
                db.rollback()
                db.execute(text("SELECT set_config('terrascan.organisation_id', '', false)"))
                db.commit()
            except Exception:
                db.rollback()
        db.close()

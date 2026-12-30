from fastapi import FastAPI, Depends, HTTPException, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import select, desc
from hashlib import sha256
from datetime import datetime, timezone
from .db import Base, engine, get_db
from .models import Organisation, Asset, Observation, Vulnerability, AssetRelationship, Evidence, SoftwareComponent, VulnerabilityCPECriterion, AuditEvent
from .schemas import OrganisationCreate, AssetCreate, ObservationCreate, RelationshipCreate, RelationshipClose, EvidenceCreate, SoftwareComponentCreate, VulnerabilityCPECriterionCreate
from .config import API_KEY, APP_ENV, AUDIT_SIGNING_KEY, CORS_ORIGINS
from .scoring import calculate_risk
from .ingestion.feeds import sync_vulnerability_intelligence
from .security import security_middleware
from .audit_checkpoint import build_audit_checkpoint
from .graph_intelligence import analyse_graph
from .temporal_exposure import analyse_temporal_exposure, _dt
from .terragraph import build_terragraph_snapshot, query_terragraph, diff_terragraph_snapshots
from .terrachronicle import build_chronicle
from .vulnerability_matching import parse_cpe23, compare_cpe
from .security import verify_audit_chain

# Production schema is migration-managed. Never let the runtime process create tables.
if APP_ENV != "production":
    Base.metadata.create_all(bind=engine)

def enforce_selected_tenant(request: Request, organisation_id: int) -> None:
    """Defence in depth: payload tenant must equal the verified request tenant."""
    if APP_ENV == "production":
        selected = request.headers.get("x-organisation-id", "").strip()
        if not selected or not selected.isascii() or not selected.isdigit() or int(selected) != organisation_id:
            raise HTTPException(403, "Payload organisation differs from selected tenant")
app = FastAPI(title="TERRASCAN Intelligence API", version="9.0.4",
              description="Evidence-backed defensive cyber exposure intelligence")
if CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Organisation-ID"],
    )
app.middleware("http")(security_middleware)

def require_api_key(x_api_key: str | None = Header(default=None)):
    # Local development convenience. Set a strong key before any shared deployment.
    if APP_ENV == "production":
        return
    if API_KEY != "change-this-before-exposing-the-api" and x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API key")

@app.get("/health")
def health():
    return {"status": "ok", "service": "terrascan-api", "version": "9.0.4"}

@app.post("/organisations", dependencies=[Depends(require_api_key)])
def create_organisation(payload: OrganisationCreate, db: Session = Depends(get_db)):
    existing = db.scalar(select(Organisation).where(Organisation.name == payload.name))
    if existing:
        raise HTTPException(409, "Organisation already exists")
    item = Organisation(name=payload.name)
    db.add(item); db.commit(); db.refresh(item)
    return {"id": item.id, "name": item.name}

@app.get("/organisations")
def list_organisations(request: Request, db: Session = Depends(get_db)):
    stmt = select(Organisation)
    if APP_ENV == "production" and "platform_admin" not in getattr(request.state, "principal", {}).get("roles", []):
        stmt = stmt.where(Organisation.id == int(request.headers["x-organisation-id"]))
    return [{"id": x.id, "name": x.name} for x in db.scalars(stmt).all()]

@app.post("/assets", dependencies=[Depends(require_api_key)])
def create_asset(payload: AssetCreate, request: Request, db: Session = Depends(get_db)):
    enforce_selected_tenant(request, payload.organisation_id)
    if not db.get(Organisation, payload.organisation_id):
        raise HTTPException(404, "Organisation not found")
    if not payload.authorised:
        raise HTTPException(400, "Asset must be explicitly marked authorised")
    item = Asset(**payload.model_dump())
    db.add(item)
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(409, "Asset already exists or violates a constraint")
    db.refresh(item)
    return {"id": item.id, "value": item.value, "authorised": item.authorised}

@app.get("/assets")
def list_assets(request: Request, organisation_id: int | None = None, db: Session = Depends(get_db)):
    stmt = select(Asset).order_by(Asset.id.desc())
    if APP_ENV == "production":
        selected = int(request.headers["x-organisation-id"])
        if organisation_id is not None and organisation_id != selected:
            raise HTTPException(403, "Requested organisation differs from selected tenant")
        stmt = stmt.where(Asset.organisation_id == selected)
    elif organisation_id:
        stmt = stmt.where(Asset.organisation_id == organisation_id)
    return [{"id": a.id, "organisation_id": a.organisation_id,
             "type": a.asset_type, "value": a.value, "criticality": a.criticality,
             "authorised": a.authorised, "notes": a.notes} for a in db.scalars(stmt).all()]

@app.post("/observations", dependencies=[Depends(require_api_key)])
def create_observation(payload: ObservationCreate, request: Request, db: Session = Depends(get_db)):
    asset = db.get(Asset, payload.asset_id)
    if not asset:
        raise HTTPException(404, "Asset not found")
    enforce_selected_tenant(request, asset.organisation_id)
    if not asset.authorised:
        raise HTTPException(403, "Observation requires an authorised asset")
    item = Observation(**payload.model_dump())
    db.add(item); db.commit(); db.refresh(item)
    return {"id": item.id, "asset_id": item.asset_id, "observed_at": item.observed_at}

@app.get("/observations")
def list_observations(request: Request, asset_id: int | None = None, db: Session = Depends(get_db)):
    stmt = select(Observation).order_by(desc(Observation.observed_at)).limit(500)
    if APP_ENV == "production":
        tenant_id = int(request.headers["x-organisation-id"])
        stmt = stmt.join(Asset, Observation.asset_id == Asset.id).where(Asset.organisation_id == tenant_id)
    if asset_id:
        stmt = stmt.where(Observation.asset_id == asset_id)
    return [{"id": o.id, "asset_id": o.asset_id, "source": o.source,
             "event_type": o.event_type, "details": o.details,
             "confidence": o.confidence, "observed_at": o.observed_at.isoformat()}
            for o in db.scalars(stmt).all()]

@app.post("/intelligence/sync", dependencies=[Depends(require_api_key)])
def sync_intelligence(db: Session = Depends(get_db)):
    try:
        return sync_vulnerability_intelligence(db)
    except Exception as exc:
        raise HTTPException(502, f"Feed synchronisation failed: {type(exc).__name__}: {exc}")

@app.get("/vulnerabilities")
def list_vulnerabilities(limit: int = 100, db: Session = Depends(get_db)):
    limit = min(max(limit, 1), 1000)
    rows = db.scalars(select(Vulnerability).order_by(desc(Vulnerability.epss)).limit(limit)).all()
    return [{"cve_id": v.cve_id, "vendor": v.vendor, "product": v.product,
             "description": v.description, "kev": v.kev, "epss": v.epss,
             "percentile": v.percentile, "date_added": v.date_added}
            for v in rows]

@app.get("/risk")
def risk_overview(db: Session = Depends(get_db)):
    vulns = db.scalars(select(Vulnerability)).all()
    result = []
    for v in vulns:
        risk = calculate_risk(v.kev, v.epss, 3)
        result.append({"cve_id": v.cve_id, **risk, "vendor": v.vendor, "product": v.product})
    return sorted(result, key=lambda x: x["score"], reverse=True)[:200]


@app.post("/relationships", dependencies=[Depends(require_api_key)])
def create_relationship(payload: RelationshipCreate, request: Request, db: Session = Depends(get_db)):
    enforce_selected_tenant(request, payload.organisation_id)
    if payload.source_asset_id == payload.target_asset_id:
        raise HTTPException(400, "Self-relationships are not allowed")
    source = db.get(Asset, payload.source_asset_id)
    target = db.get(Asset, payload.target_asset_id)
    if not source or not target:
        raise HTTPException(404, "Both assets must exist")
    if source.organisation_id != payload.organisation_id or target.organisation_id != payload.organisation_id:
        raise HTTPException(403, "Cross-organisation relationships are not allowed")
    if not source.authorised or not target.authorised:
        raise HTTPException(403, "Both assets must be authorised")
    item = AssetRelationship(**payload.model_dump())
    db.add(item)
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(409, "Relationship already exists or violates a constraint")
    db.refresh(item)
    return {"id": item.id, "source_asset_id": item.source_asset_id, "target_asset_id": item.target_asset_id, "relation_type": item.relation_type, "confidence": item.confidence}

@app.post("/relationships/{relationship_id}/close", dependencies=[Depends(require_api_key)])
def close_relationship(relationship_id: int, request: Request, payload: RelationshipClose | None = None, db: Session = Depends(get_db)):
    """Close an active relationship by recording valid_until for temporal history."""
    rel = db.get(AssetRelationship, relationship_id)
    if not rel:
        raise HTTPException(404, "Relationship not found")
    enforce_selected_tenant(request, rel.organisation_id)
    closed_at = _dt(payload.valid_until) if (payload and payload.valid_until) else datetime.now(timezone.utc)
    started_at = _dt(rel.valid_from)
    if started_at and closed_at < started_at:
        raise HTTPException(422, "valid_until cannot be earlier than valid_from")
    rel.valid_until = closed_at
    db.commit()
    db.refresh(rel)
    return {
        "id": rel.id,
        "organisation_id": rel.organisation_id,
        "valid_from": started_at.isoformat() if started_at else None,
        "valid_until": closed_at.isoformat(),
    }

@app.get("/graph/{organisation_id}")
def organisation_graph(organisation_id: int, db: Session = Depends(get_db)):
    org = db.get(Organisation, organisation_id)
    if not org:
        raise HTTPException(404, "Organisation not found")
    assets = db.scalars(select(Asset).where(Asset.organisation_id == organisation_id, Asset.authorised == True)).all()
    relationships = db.scalars(select(AssetRelationship).where(AssetRelationship.organisation_id == organisation_id, AssetRelationship.valid_until.is_(None))).all()
    allowed = {a.id for a in assets}
    edges = [{"id": r.id, "source": r.source_asset_id, "target": r.target_asset_id, "type": r.relation_type, "confidence": r.confidence, "evidence_ref": r.evidence_ref} for r in relationships if r.source_asset_id in allowed and r.target_asset_id in allowed]
    return {"organisation_id": organisation_id, "nodes": [{"id": a.id, "label": a.value, "type": a.asset_type, "criticality": a.criticality} for a in assets], "edges": edges}

@app.post("/evidence", dependencies=[Depends(require_api_key)])
def create_evidence(payload: EvidenceCreate, request: Request, db: Session = Depends(get_db)):
    enforce_selected_tenant(request, payload.organisation_id)
    org = db.get(Organisation, payload.organisation_id)
    if not org:
        raise HTTPException(404, "Organisation not found")
    if payload.asset_id is not None:
        asset = db.get(Asset, payload.asset_id)
        if not asset or asset.organisation_id != payload.organisation_id:
            raise HTTPException(403, "Evidence asset must belong to this organisation")
        if not asset.authorised:
            raise HTTPException(403, "Evidence requires an authorised asset")
    digest = sha256(payload.content.encode("utf-8")).hexdigest()
    item = Evidence(**payload.model_dump(), content_sha256=digest)
    db.add(item); db.commit(); db.refresh(item)
    return {"id": item.id, "content_sha256": item.content_sha256, "observed_at": item.observed_at.isoformat(), "ingested_at": item.ingested_at.isoformat()}

@app.get("/evidence")
def list_evidence(organisation_id: int, request: Request, db: Session = Depends(get_db)):
    if APP_ENV == "production" and organisation_id != int(request.headers["x-organisation-id"]):
        raise HTTPException(403, "Requested organisation differs from selected tenant")
    rows = db.scalars(select(Evidence).where(Evidence.organisation_id == organisation_id).order_by(desc(Evidence.ingested_at)).limit(500)).all()
    return [{"id": e.id, "asset_id": e.asset_id, "evidence_type": e.evidence_type, "source": e.source, "source_uri": e.source_uri, "content_sha256": e.content_sha256, "confidence": e.confidence, "observed_at": e.observed_at.isoformat(), "ingested_at": e.ingested_at.isoformat()} for e in rows]

@app.get("/assets/{asset_id}/timeline")
def asset_timeline(asset_id: int, request: Request, db: Session = Depends(get_db)):
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, "Asset not found")
    enforce_selected_tenant(request, asset.organisation_id)
    rows = db.scalars(select(Observation).where(Observation.asset_id == asset_id).order_by(Observation.observed_at)).all()
    return {"asset_id": asset_id, "asset": asset.value, "events": [{"id": o.id, "type": o.event_type, "source": o.source, "details": o.details, "confidence": o.confidence, "observed_at": o.observed_at.isoformat(), "ingested_at": o.ingested_at.isoformat()} for o in rows]}


@app.get("/graph/{organisation_id}/analysis")
def graph_analysis(organisation_id: int, db: Session = Depends(get_db)):
    """Return explainable structural graph indicators for an organisation."""
    org = db.get(Organisation, organisation_id)
    if not org:
        raise HTTPException(404, "Organisation not found")
    assets = db.scalars(select(Asset).where(Asset.organisation_id == organisation_id, Asset.authorised.is_(True))).all()
    relationships = db.scalars(select(AssetRelationship).where(
        AssetRelationship.organisation_id == organisation_id, AssetRelationship.valid_until.is_(None))).all()
    nodes = [{"id": a.id, "label": a.value, "type": a.asset_type, "criticality": a.criticality} for a in assets]
    allowed = {a.id for a in assets}
    edges = [{"source": r.source_asset_id, "target": r.target_asset_id, "type": r.relation_type,
              "confidence": r.confidence} for r in relationships
             if r.source_asset_id in allowed and r.target_asset_id in allowed]
    return analyse_graph(nodes, edges)


@app.get("/graph/{organisation_id}/temporal-exposure")
def temporal_graph_exposure(organisation_id: int, as_of: datetime | None = None,
                           min_confidence: float = 0.5, max_hops: int = 5,
                           hop_decay: float = 0.7, db: Session = Depends(get_db)):
    """Return time-valid, confidence-weighted relationship context for authorised assets."""
    if not 0 <= min_confidence <= 1 or not 0 <= hop_decay <= 1 or not 1 <= max_hops <= 20:
        raise HTTPException(422, "Invalid analysis parameters")
    org = db.get(Organisation, organisation_id)
    if not org:
        raise HTTPException(404, "Organisation not found")
    assets = db.scalars(select(Asset).where(
        Asset.organisation_id == organisation_id, Asset.authorised.is_(True))).all()
    relationships = db.scalars(select(AssetRelationship).where(
        AssetRelationship.organisation_id == organisation_id)).all()
    allowed = {a.id for a in assets}
    nodes = [{"id": a.id, "label": a.value, "criticality": a.criticality} for a in assets]
    edges = [{"source": r.source_asset_id, "target": r.target_asset_id,
              "type": r.relation_type, "confidence": r.confidence,
              "valid_from": r.valid_from, "valid_until": r.valid_until}
             for r in relationships if r.source_asset_id in allowed and r.target_asset_id in allowed]
    try:
        return analyse_temporal_exposure(nodes, edges, as_of=as_of,
            min_confidence=min_confidence, max_hops=max_hops, hop_decay=hop_decay)
    except (TypeError, ValueError) as exc:
        raise HTTPException(422, str(exc))


def _load_org_graph_data(organisation_id: int, db: Session):
    org = db.get(Organisation, organisation_id)
    if not org:
        raise HTTPException(404, "Organisation not found")
    assets = db.scalars(select(Asset).where(
        Asset.organisation_id == organisation_id, Asset.authorised.is_(True))).all()
    relationships = db.scalars(select(AssetRelationship).where(
        AssetRelationship.organisation_id == organisation_id)).all()
    allowed = {a.id for a in assets}
    nodes = [{
        "id": a.id, "label": a.value, "type": a.asset_type,
        "criticality": a.criticality, "authorised": a.authorised,
        "created_at": a.created_at,
    } for a in assets]
    edges = [{
        "id": r.id, "source": r.source_asset_id, "target": r.target_asset_id,
        "type": r.relation_type, "confidence": r.confidence,
        "provenance_source": r.source, "evidence_ref": r.evidence_ref,
        "valid_from": r.valid_from, "valid_until": r.valid_until,
    } for r in relationships if r.source_asset_id in allowed and r.target_asset_id in allowed]
    return assets, nodes, edges


@app.get("/graph/{organisation_id}/terragraph")
def terragraph_snapshot(organisation_id: int, as_of: datetime | None = None,
                        min_confidence: float = 0.0, db: Session = Depends(get_db)):
    """Return full TerraGraph snapshot with epistemic classes, ownership flags, and layout."""
    _, nodes, edges = _load_org_graph_data(organisation_id, db)
    try:
        return build_terragraph_snapshot(nodes, edges, as_of=as_of, min_confidence=min_confidence)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.get("/graph/{organisation_id}/query")
def terragraph_query(organisation_id: int, root_asset_id: int,
                     as_of: datetime | None = None, min_confidence: float = 0.5,
                     max_hops: int = 3, relation_types: str | None = None,
                     direction: str = "both", db: Session = Depends(get_db)):
    """Query TerraGraph paths from a root authorised asset."""
    _, nodes, edges = _load_org_graph_data(organisation_id, db)
    rel_filter = [x for x in (relation_types or "").split(",") if x.strip()] or None
    try:
        return query_terragraph(
            nodes, edges, root_asset_id=root_asset_id, as_of=as_of,
            min_confidence=min_confidence, max_hops=max_hops,
            relation_types=rel_filter, direction=direction,
        )
    except KeyError as exc:
        raise HTTPException(404, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.get("/graph/{organisation_id}/diff")
def terragraph_diff(organisation_id: int, before: datetime, after: datetime,
                    min_confidence: float = 0.0, db: Session = Depends(get_db)):
    """Diff active TerraGraph relationships between two timestamps."""
    _, nodes, edges = _load_org_graph_data(organisation_id, db)
    try:
        return diff_terragraph_snapshots(nodes, edges, before=before, after=after,
                                         min_confidence=min_confidence)
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.get("/organisations/{organisation_id}/chronicle")
def organisation_chronicle(organisation_id: int, since: datetime | None = None,
                           until: datetime | None = None, stale_after_days: int = 30,
                           db: Session = Depends(get_db)):
    """Return TerraChronicle timeline and static-vs-temporal exposure evolution."""
    assets, _, edges = _load_org_graph_data(organisation_id, db)
    asset_ids = [a.id for a in assets]
    observations = db.scalars(select(Observation).where(Observation.asset_id.in_(asset_ids))).all() if asset_ids else []
    software = db.scalars(select(SoftwareComponent).where(SoftwareComponent.asset_id.in_(asset_ids))).all() if asset_ids else []
    evidence = db.scalars(select(Evidence).where(Evidence.organisation_id == organisation_id)).all()
    asset_dicts = [{
        "id": a.id, "value": a.value, "asset_type": a.asset_type,
        "criticality": a.criticality, "created_at": a.created_at,
    } for a in assets]
    obs_dicts = [{
        "id": o.id, "asset_id": o.asset_id, "source": o.source,
        "event_type": o.event_type, "details": o.details,
        "confidence": o.confidence, "observed_at": o.observed_at,
    } for o in observations]
    sw_dicts = [{
        "id": s.id, "asset_id": s.asset_id, "cpe23": s.cpe23,
        "source": s.source, "evidence_ref": s.evidence_ref,
        "confidence": s.confidence, "observed_at": s.observed_at,
    } for s in software]
    ev_dicts = [{
        "id": e.id, "asset_id": e.asset_id, "evidence_type": e.evidence_type,
        "source": e.source, "content_sha256": e.content_sha256,
        "confidence": e.confidence, "observed_at": e.observed_at,
    } for e in evidence]
    try:
        return build_chronicle(
            asset_dicts, obs_dicts, edges, sw_dicts, ev_dicts,
            since=since, until=until, stale_after_days=stale_after_days,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc))


@app.post("/assets/{asset_id}/software", dependencies=[Depends(require_api_key)])
def register_software_component(asset_id: int, payload: SoftwareComponentCreate, request: Request, db: Session = Depends(get_db)):
    """Register observed software only against an explicitly authorised asset."""
    if payload.asset_id != asset_id:
        raise HTTPException(400, "Path asset_id and payload asset_id must match")
    asset = db.get(Asset, asset_id)
    if not asset:
        raise HTTPException(404, "Asset not found")
    enforce_selected_tenant(request, asset.organisation_id)
    if not asset.authorised:
        raise HTTPException(403, "Software inventory requires an authorised asset")
    try:
        parse_cpe23(payload.cpe23)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    item = SoftwareComponent(**payload.model_dump())
    db.add(item)
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(409, "Software component already exists for this source")
    db.refresh(item)
    return {"id": item.id, "asset_id": item.asset_id, "cpe23": item.cpe23,
            "source": item.source, "confidence": item.confidence, "observed_at": item.observed_at.isoformat()}


@app.post("/vulnerabilities/{cve_id}/cpe-criteria", dependencies=[Depends(require_api_key)])
def add_vulnerability_cpe_criterion(cve_id: str, payload: VulnerabilityCPECriterionCreate, db: Session = Depends(get_db)):
    """Attach a sourced affected CPE; never infer applicability from a CVE description."""
    if not db.get(Vulnerability, cve_id.upper()):
        raise HTTPException(404, "Vulnerability not found; synchronise intelligence first")
    try:
        parse_cpe23(payload.affected_cpe23)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    item = VulnerabilityCPECriterion(cve_id=cve_id.upper(), **payload.model_dump())
    db.add(item)
    db.commit()
    db.refresh(item)
    return {"id": item.id, "cve_id": item.cve_id, "affected_cpe23": item.affected_cpe23,
            "version_start_including": item.version_start_including,
            "version_start_excluding": item.version_start_excluding,
            "version_end_including": item.version_end_including,
            "version_end_excluding": item.version_end_excluding,
            "source": item.source, "confidence": item.confidence}


@app.get("/organisations/{organisation_id}/applicability")
def vulnerability_applicability(organisation_id: int, db: Session = Depends(get_db)):
    """Conservative, evidence-backed CVE/software matching for authorised assets only."""
    org = db.get(Organisation, organisation_id)
    if not org:
        raise HTTPException(404, "Organisation not found")
    assets = db.scalars(select(Asset).where(Asset.organisation_id == organisation_id, Asset.authorised.is_(True))).all()
    asset_map = {a.id: a for a in assets}
    software = db.scalars(select(SoftwareComponent).where(SoftwareComponent.asset_id.in_(asset_map))).all() if asset_map else []
    criteria = db.scalars(select(VulnerabilityCPECriterion)).all()
    vulns = {v.cve_id: v for v in db.scalars(select(Vulnerability)).all()}
    results = []
    for component in software:
        asset = asset_map[component.asset_id]
        for criterion in criteria:
            vuln = vulns.get(criterion.cve_id)
            if not vuln:
                continue
            match = compare_cpe(
                component.cpe23,
                criterion.affected_cpe23,
                version_start_including=criterion.version_start_including,
                version_start_excluding=criterion.version_start_excluding,
                version_end_including=criterion.version_end_including,
                version_end_excluding=criterion.version_end_excluding,
            )
            if match["status"] in ("exact", "possible", "unknown"):
                results.append({"asset_id": asset.id, "asset": asset.value, "cve_id": vuln.cve_id,
                    "vendor": vuln.vendor, "product": vuln.product, "kev": vuln.kev, "epss": vuln.epss,
                    "software_cpe23": component.cpe23, "affected_cpe23": criterion.affected_cpe23,
                    "status": match["status"], "match_basis": match.get("match_basis", ""),
                    "reason": match["reason"],
                    "match_confidence": round(match["confidence"] * component.confidence * criterion.confidence, 3),
                    "software_source": component.source, "software_evidence_ref": component.evidence_ref,
                    "criterion_source": criterion.source, "criterion_source_uri": criterion.source_uri,
                    "criterion_evidence_ref": criterion.evidence_ref,
                    "disclaimer": "Applicability triage only; verify vendor advisories and configuration before remediation decisions."})
    results.sort(key=lambda x: (x["status"] == "exact", x["kev"], x["epss"] or 0), reverse=True)
    return {"organisation_id": organisation_id, "authorised_assets_considered": len(asset_map),
            "software_components_considered": len(software), "criteria_considered": len(criteria),
            "matches": results, "limitations": ["Only explicitly registered CPE criteria are evaluated.",
            "Numeric dotted version ranges are supported; vendor-specific version strings and logical AND/OR CPE configuration trees remain marked unknown.",
            "A match is not proof that a vulnerable code path is reachable or exploitable."]}


@app.get("/organisations/{organisation_id}/prioritisation")
def organisation_prioritisation(organisation_id: int, as_of: datetime | None = None,
                                db: Session = Depends(get_db)):
    """Compare baseline EPSS/KEV prioritisation with relationship-aware heuristic triage."""
    assets, nodes, edges = _load_org_graph_data(organisation_id, db)
    asset_map = {a.id: a for a in assets}
    temporal = analyse_temporal_exposure(nodes, edges, as_of=as_of)
    exposure_by_asset = {row["asset_id"]: round(row["score"] / 100.0, 4) for row in temporal["nodes"]}
    path_by_asset = {row["asset_id"]: row["path_asset_ids"] for row in temporal["nodes"]}
    software = db.scalars(select(SoftwareComponent).where(SoftwareComponent.asset_id.in_(asset_map))).all() if asset_map else []
    criteria = db.scalars(select(VulnerabilityCPECriterion)).all()
    vulns = {v.cve_id: v for v in db.scalars(select(Vulnerability)).all()}

    items = []
    for component in software:
        asset = asset_map[component.asset_id]
        rel_exposure = exposure_by_asset.get(asset.id, 0.0)
        for criterion in criteria:
            vuln = vulns.get(criterion.cve_id)
            if not vuln:
                continue
            match = compare_cpe(
                component.cpe23,
                criterion.affected_cpe23,
                version_start_including=criterion.version_start_including,
                version_start_excluding=criterion.version_start_excluding,
                version_end_including=criterion.version_end_including,
                version_end_excluding=criterion.version_end_excluding,
            )
            if match["status"] not in ("exact", "possible"):
                continue
            match_conf = round(match["confidence"] * component.confidence * criterion.confidence, 3)
            baseline = calculate_risk(vuln.kev, vuln.epss, 3, confidence=1.0, relationship_exposure=0.0)
            contextual = calculate_risk(
                vuln.kev, vuln.epss, asset.criticality,
                confidence=match_conf, relationship_exposure=rel_exposure,
            )
            items.append({
                "asset_id": asset.id,
                "asset": asset.value,
                "cve_id": vuln.cve_id,
                "match_status": match["status"],
                "match_basis": match.get("match_basis", ""),
                "match_confidence": match_conf,
                "baseline_score": baseline["score"],
                "baseline_band": baseline["band"],
                "contextual_score": contextual["score"],
                "contextual_band": contextual["band"],
                "score_delta": round(contextual["score"] - baseline["score"], 1),
                "relationship_exposure": rel_exposure,
                "relationship_path_asset_ids": path_by_asset.get(asset.id, []),
                "known_facts": contextual["known_facts"],
                "uncertainties": contextual["uncertainties"],
                "recommended_verification": contextual["recommended_verification"],
                "reasons": contextual["reasons"],
                "factors": contextual["factors"],
            })

    items.sort(key=lambda x: (x["contextual_score"], x["baseline_score"]), reverse=True)
    return {
        "organisation_id": organisation_id,
        "item_count": len(items),
        "items": items,
        "methodology": "Side-by-side comparison of neutral KEV/EPSS heuristic baseline vs TerraGraph relationship-aware heuristic v0.4. Not a calibrated ML probability or validated superiority claim.",
    }


@app.get("/audit/events", dependencies=[Depends(require_api_key)])
def list_audit_events(limit: int = 100, db: Session = Depends(get_db)):
    """Return metadata-only audit events; newest first."""
    limit = min(max(limit, 1), 500)
    rows = db.scalars(select(AuditEvent).order_by(desc(AuditEvent.id)).limit(limit)).all()
    return [{"id": r.id, "request_id": r.request_id, "method": r.method,
             "path": r.path, "status_code": r.status_code,
             "actor_fingerprint": r.actor_fingerprint, "previous_hash": r.previous_hash,
             "event_hash": r.event_hash, "created_at": r.created_at.isoformat()} for r in rows]

@app.get("/audit/verify", dependencies=[Depends(require_api_key)])
def verify_audit_events(db: Session = Depends(get_db)):
    return verify_audit_chain(db)

@app.get("/audit/checkpoint", dependencies=[Depends(require_api_key)])
def audit_checkpoint(db: Session = Depends(get_db)):
    """Export an externalizable audit chain checkpoint (HMAC-signed if configured)."""
    return build_audit_checkpoint(db, signing_key=AUDIT_SIGNING_KEY or None)

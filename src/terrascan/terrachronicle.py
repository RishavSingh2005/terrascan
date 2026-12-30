"""TerraChronicle — historical infrastructure intelligence and change timeline.

Deterministically reconstructs how an organisation's authorised exposure surface
evolved over a time window and explicitly highlights changes that a single
point-in-time static snapshot misses (e.g. transient relationships that opened
and closed inside the window).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .temporal_exposure import _dt
from .terragraph import classify_relationship

CHANGE_EVENT_TYPES = {
    "configuration_change",
    "certificate_observed",
    "service_inventory_updated",
    "service_added",
    "service_removed",
    "technology_changed",
    "exposure_opened",
    "exposure_closed",
}


def _utc(value: datetime | str | None, fallback: datetime) -> datetime:
    parsed = _dt(value)
    return parsed if parsed is not None else fallback


def build_chronicle(
    assets: list[dict[str, Any]],
    observations: list[dict[str, Any]],
    relationships: list[dict[str, Any]],
    software_components: list[dict[str, Any]],
    evidence_records: list[dict[str, Any]],
    *,
    since: datetime | str | None = None,
    until: datetime | str | None = None,
    stale_after_days: int = 30,
) -> dict[str, Any]:
    """Build a chronological exposure evolution report for an organisation."""
    if stale_after_days < 1 or stale_after_days > 3650:
        raise ValueError("stale_after_days must be between 1 and 3650")

    end_dt = _utc(until, datetime.now(timezone.utc))
    start_dt = _utc(since, end_dt - timedelta(days=30))
    if start_dt > end_dt:
        raise ValueError("since must be earlier than or equal to until")

    asset_map = {int(a["id"]): a for a in assets}
    latest_obs: dict[int, datetime] = {}
    events: list[dict[str, Any]] = []
    change_events_count = 0

    for asset in assets:
        aid = int(asset["id"])
        created = _dt(asset.get("created_at"))
        if created and start_dt <= created <= end_dt:
            events.append({
                "timestamp": created.isoformat(),
                "category": "asset_registered",
                "asset_id": aid,
                "asset": str(asset.get("value", aid)),
                "summary": f"Authorised {asset.get('asset_type', 'asset')} registered (criticality {asset.get('criticality', 3)}/5)",
                "assertion_class": "observed_fact",
                "source": "asset_inventory",
                "evidence_ref": "",
                "confidence": 1.0,
                "uncertainty_note": "Registration date reflects inventory onboarding, not necessarily when the asset first existed externally.",
            })

    for obs in observations:
        aid = int(obs["asset_id"])
        if aid not in asset_map:
            continue
        ts = _dt(obs.get("observed_at"))
        if ts is None:
            continue
        if ts <= end_dt and (aid not in latest_obs or ts > latest_obs[aid]):
            latest_obs[aid] = ts
        if not (start_dt <= ts <= end_dt):
            continue
        event_type = str(obs.get("event_type") or "observation")
        conf = float(obs.get("confidence", 1.0))
        if event_type in CHANGE_EVENT_TYPES:
            change_events_count += 1
        assertion = "observed_fact" if conf >= 0.8 else ("inferred_relationship" if conf >= 0.5 else "unverified_possibility")
        events.append({
            "timestamp": ts.isoformat(),
            "category": "observation",
            "event_type": event_type,
            "asset_id": aid,
            "asset": str(asset_map[aid].get("value", aid)),
            "summary": f"{event_type}: {str(obs.get('details') or '')[:160]}".rstrip(": "),
            "assertion_class": assertion,
            "source": str(obs.get("source") or "analyst"),
            "evidence_ref": "",
            "confidence": round(conf, 4),
            "uncertainty_note": (
                "Observation confidence below 0.80; corroborate with primary source."
                if conf < 0.8
                else "Observed record; confirm current state before remediation."
            ),
        })

    transient_relationships: list[dict[str, Any]] = []
    new_active_relationships: list[dict[str, Any]] = []
    ended_relationships: list[dict[str, Any]] = []

    for rel in relationships:
        src, dst = int(rel["source"]), int(rel["target"])
        if src not in asset_map or dst not in asset_map:
            continue
        valid_from = _dt(rel.get("valid_from"))
        valid_until = _dt(rel.get("valid_until"))
        rel_type = str(rel.get("type") or rel.get("relation_type") or "unknown")
        info = classify_relationship(rel)
        src_label = str(asset_map[src].get("value", src))
        dst_label = str(asset_map[dst].get("value", dst))

        started_in_window = bool(valid_from and start_dt <= valid_from <= end_dt)
        ended_in_window = bool(valid_until and start_dt <= valid_until <= end_dt)

        if started_in_window:
            events.append({
                "timestamp": valid_from.isoformat(),
                "category": "relationship_started",
                "asset_id": src,
                "asset": src_label,
                "target_asset_id": dst,
                "target_asset": dst_label,
                "summary": f"Relationship opened: {src_label} -[{rel_type}]-> {dst_label}",
                "assertion_class": info["assertion_class"],
                "source": info["provenance_source"],
                "evidence_ref": str(rel.get("evidence_ref") or ""),
                "confidence": info["confidence"],
                "uncertainty_note": info["ownership_note"] if info["certificate_related"] else info["epistemic_note"],
            })

        if ended_in_window:
            events.append({
                "timestamp": valid_until.isoformat(),
                "category": "relationship_ended",
                "asset_id": src,
                "asset": src_label,
                "target_asset_id": dst,
                "target_asset": dst_label,
                "summary": f"Relationship closed: {src_label} -[{rel_type}]-> {dst_label}",
                "assertion_class": info["assertion_class"],
                "source": info["provenance_source"],
                "evidence_ref": str(rel.get("evidence_ref") or ""),
                "confidence": info["confidence"],
                "uncertainty_note": info["ownership_note"] if info["certificate_related"] else info["epistemic_note"],
            })

        record = {
            "id": rel.get("id"),
            "source_asset_id": src,
            "source_asset": src_label,
            "target_asset_id": dst,
            "target_asset": dst_label,
            "type": rel_type,
            "confidence": info["confidence"],
            "assertion_class": info["assertion_class"],
            "valid_from": valid_from.isoformat() if valid_from else None,
            "valid_until": valid_until.isoformat() if valid_until else None,
        }
        if started_in_window and ended_in_window:
            transient_relationships.append(record)
        elif started_in_window and (valid_until is None or valid_until > end_dt):
            new_active_relationships.append(record)
        elif ended_in_window:
            ended_relationships.append(record)

    for sw in software_components:
        aid = int(sw["asset_id"])
        if aid not in asset_map:
            continue
        ts = _dt(sw.get("observed_at"))
        if ts is None or not (start_dt <= ts <= end_dt):
            continue
        conf = float(sw.get("confidence", 0.5))
        events.append({
            "timestamp": ts.isoformat(),
            "category": "software_observed",
            "asset_id": aid,
            "asset": str(asset_map[aid].get("value", aid)),
            "summary": f"Software inventory observed: {sw.get('cpe23', '')}",
            "assertion_class": "observed_fact" if (conf >= 0.8 and sw.get("evidence_ref")) else "inferred_relationship",
            "source": str(sw.get("source") or "analyst"),
            "evidence_ref": str(sw.get("evidence_ref") or ""),
            "confidence": round(conf, 4),
            "uncertainty_note": "Inventory presence alone does not establish vulnerability reachability.",
        })

    for ev in evidence_records:
        ts = _dt(ev.get("observed_at"))
        if ts is None or not (start_dt <= ts <= end_dt):
            continue
        aid = ev.get("asset_id")
        asset_label = str(asset_map[int(aid)].get("value", aid)) if aid is not None and int(aid) in asset_map else "organisation"
        conf = float(ev.get("confidence", 0.5))
        events.append({
            "timestamp": ts.isoformat(),
            "category": "evidence_recorded",
            "asset_id": int(aid) if aid is not None and int(aid) in asset_map else None,
            "asset": asset_label,
            "summary": f"Evidence ({ev.get('evidence_type', 'record')}) recorded from {ev.get('source', 'unknown')}",
            "assertion_class": "observed_fact" if conf >= 0.8 else "inferred_relationship",
            "source": str(ev.get("source") or "unknown"),
            "evidence_ref": str(ev.get("content_sha256") or "")[:16],
            "confidence": round(conf, 4),
            "uncertainty_note": "SHA-256 hash verifies integrity from ingestion onward, not external truthfulness.",
        })

    events.sort(key=lambda item: item["timestamp"], reverse=True)

    stale_cutoff = end_dt - timedelta(days=stale_after_days)
    new_assets = [
        {"id": int(a["id"]), "value": str(a.get("value", a["id"])), "type": str(a.get("asset_type", "unknown"))}
        for a in assets
        if _dt(a.get("created_at")) and start_dt <= _dt(a.get("created_at")) <= end_dt
    ]
    stale_assets = []
    never_observed_assets = []
    for a in assets:
        aid = int(a["id"])
        last = latest_obs.get(aid)
        if last is None:
            never_observed_assets.append({"id": aid, "value": str(a.get("value", aid))})
        elif last < stale_cutoff:
            stale_assets.append({
                "id": aid,
                "value": str(a.get("value", aid)),
                "last_observed_at": last.isoformat(),
            })

    blind_spots = []
    if transient_relationships:
        blind_spots.append(
            f"{len(transient_relationships)} transient relationship(s) opened and closed within the window; a static snapshot at {end_dt.isoformat()} would miss them completely."
        )
    if ended_relationships:
        blind_spots.append(
            f"{len(ended_relationships)} previously active relationship(s) closed during the window; historical exposure paths differ from the current snapshot."
        )
    if never_observed_assets:
        blind_spots.append(
            f"{len(never_observed_assets)} authorised asset(s) have no observations recorded yet."
        )
    if stale_assets:
        blind_spots.append(
            f"{len(stale_assets)} authorised asset(s) have not been observed in over {stale_after_days} day(s)."
        )

    return {
        "window": {
            "since": start_dt.isoformat(),
            "until": end_dt.isoformat(),
            "stale_after_days": stale_after_days,
        },
        "total_assets": len(assets),
        "new_assets": new_assets,
        "stale_assets": stale_assets,
        "never_observed_assets": never_observed_assets,
        "event_count": len(events),
        "change_event_count": change_events_count,
        "static_vs_temporal": {
            "transient_relationship_count": len(transient_relationships),
            "new_active_relationship_count": len(new_active_relationships),
            "ended_relationship_count": len(ended_relationships),
            "transient_relationships": transient_relationships,
            "new_active_relationships": new_active_relationships,
            "ended_relationships": ended_relationships,
            "static_snapshot_blind_spots": blind_spots,
        },
        "events": events,
        "limitations": [
            "Chronicle reflects only data ingested into TERRASCAN; unobserved changes cannot be detected.",
            "Transient relationship detection depends on recording valid_from and valid_until accurately.",
            "This report is descriptive historical intelligence — not predictive attack forecasting.",
        ],
    }

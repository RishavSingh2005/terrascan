"""Externalizable tamper-evident audit checkpoint exporter.

A database-local hash chain cannot protect against a privileged database operator
who rewrites the entire table. Exporting checkpoints (ideally HMAC-signed and
written to append-only external storage) provides an independent anchor.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any

from sqlalchemy import desc, func, select

from .models import AuditEvent
from .security import verify_audit_chain


def build_audit_checkpoint(db, *, signing_key: str | None = None) -> dict[str, Any]:
    """Generate a verifiable checkpoint summary of the current audit hash chain."""
    verification = verify_audit_chain(db)
    total = int(db.scalar(select(func.count(AuditEvent.id))) or 0)
    first_id = db.scalar(select(AuditEvent.id).order_by(AuditEvent.id.asc()).limit(1))
    latest = db.scalar(select(AuditEvent).order_by(desc(AuditEvent.id)).limit(1))
    head_hash = latest.event_hash if latest else ("0" * 64)
    generated_at = datetime.now(timezone.utc).isoformat()

    payload: dict[str, Any] = {
        "generated_at": generated_at,
        "event_count": total,
        "first_event_id": first_id,
        "last_event_id": latest.id if latest else None,
        "head_hash": head_hash,
        "chain_valid": verification["valid"],
        "verified_count": verification["checked"],
        "failed_event_id": verification["failed_event_id"],
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["checkpoint_sha256"] = hashlib.sha256(canonical).hexdigest()

    if signing_key:
        payload["signature_algorithm"] = "HMAC-SHA256"
        payload["signature"] = hmac.new(
            signing_key.encode("utf-8"), canonical, hashlib.sha256
        ).hexdigest()
    else:
        payload["signature_algorithm"] = None
        payload["signature"] = None

    payload["limitation"] = (
        "Checkpoint reflects the current database state only. Copy signed checkpoints "
        "to independently controlled append-only storage to detect privileged DB tampering."
    )
    return payload

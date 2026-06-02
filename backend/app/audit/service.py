"""Audit event recording + read API (FR-14).

Append-only `audit_events` collection. Captured via two helpers:

  - `record_event(...)`         — async (Motor), used inside FastAPI handlers
  - `record_event_sync(db, ...)` — sync (PyMongo), used inside Crew agent tools
                                   that already hold a synchronous Database

Both share the same shape so consumers (the GET endpoint, downstream SIEM
exporters) see one uniform stream:

    {
      ts, actor_type, actor_id, actor_label,
      action, target_type, target_id,
      decision, details
    }

Truncation rules favour bounded storage over verbosity — `details` is JSON-
serialisable and capped at 4kB, label/decision at 240 chars.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Literal

from bson import ObjectId
from bson.errors import InvalidId
from motor.motor_asyncio import AsyncIOMotorDatabase
from pymongo.database import Database

ActorType = Literal["user", "agent", "scheduler", "system", "project_token", "issue_tracker"]
TargetType = Literal["scan", "finding", "policy_rule", "project", "settings"]

_MAX_DETAILS_BYTES = 4096
_MAX_LABEL = 240


def _safe_oid(value: Any) -> ObjectId | None:
    if isinstance(value, ObjectId):
        return value
    if isinstance(value, str):
        try:
            return ObjectId(value)
        except InvalidId:
            return None
    return None


def _truncate(text: str | None, n: int = _MAX_LABEL) -> str | None:
    if text is None:
        return None
    s = str(text).strip()
    return s[:n] if s else None


def _bound_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    try:
        blob = json.dumps(details, default=str, ensure_ascii=False)
    except TypeError:
        return {"_unserializable": True}
    if len(blob) <= _MAX_DETAILS_BYTES:
        return details
    return {"_truncated": True, "preview": blob[: _MAX_DETAILS_BYTES - 64]}


def _build_doc(
    *,
    actor_type: ActorType,
    actor_id: str | None,
    actor_label: str | None,
    action: str,
    target_type: TargetType | None,
    target_id: str | None,
    decision: str | None,
    details: dict[str, Any] | None,
) -> dict[str, Any]:
    return {
        "ts": datetime.now(timezone.utc),
        "actor_type": actor_type,
        "actor_id": actor_id,
        "actor_label": _truncate(actor_label),
        "action": _truncate(action) or "unknown",
        "target_type": target_type,
        "target_id": target_id,
        "decision": _truncate(decision),
        "details": _bound_details(details),
    }


async def record_event(
    db: AsyncIOMotorDatabase,
    *,
    actor_type: ActorType,
    actor_id: str | None,
    actor_label: str | None,
    action: str,
    target_type: TargetType | None = None,
    target_id: str | None = None,
    decision: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Async insert. Never raises — audit must not break the calling handler."""
    doc = _build_doc(
        actor_type=actor_type,
        actor_id=actor_id,
        actor_label=actor_label,
        action=action,
        target_type=target_type,
        target_id=target_id,
        decision=decision,
        details=details,
    )
    try:
        await db.audit_events.insert_one(doc)
    except Exception:
        # Audit failures must never break the user-facing flow.
        pass

    # Tier 2 #6: every audit-logged event also fans out to webhook
    # subscribers whose action filter matches. Local import keeps the
    # audit module from depending on webhooks at import time (avoids a
    # cycle through `record_event` calls inside the webhooks service).
    try:
        from app.webhooks.service import publish_for_audit_event

        await publish_for_audit_event(
            db,
            action=action,
            target_type=target_type,
            target_id=target_id,
            actor_type=actor_type,
            actor_id=actor_id,
            decision=decision,
            details=details,
        )
    except Exception:  # noqa: BLE001 — webhook fan-out is best-effort
        pass

    # Tier 2 #9: also dispatch to issue-tracker integrations whose
    # `on_actions` filter matches. Same best-effort discipline.
    try:
        from app.issue_trackers.service import maybe_dispatch_for_audit_event

        await maybe_dispatch_for_audit_event(
            db,
            action=action,
            target_type=target_type,
            target_id=target_id,
            actor_type=actor_type,
            actor_id=actor_id,
            decision=decision,
            details=details,
        )
    except Exception:  # noqa: BLE001 — tracker fan-out is best-effort
        pass


def record_event_sync(
    db: Database,
    *,
    actor_type: ActorType,
    actor_id: str | None,
    actor_label: str | None,
    action: str,
    target_type: TargetType | None = None,
    target_id: str | None = None,
    decision: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Sync insert for Crew agent tools that hold a PyMongo `Database`."""
    doc = _build_doc(
        actor_type=actor_type,
        actor_id=actor_id,
        actor_label=actor_label,
        action=action,
        target_type=target_type,
        target_id=target_id,
        decision=decision,
        details=details,
    )
    try:
        db.audit_events.insert_one(doc)
    except Exception:
        pass


async def list_audit_events(
    db: AsyncIOMotorDatabase,
    *,
    skip: int = 0,
    limit: int = 50,
    actor_type: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    action: str | None = None,
    since: datetime | None = None,
) -> tuple[list[dict[str, Any]], int]:
    q: dict[str, Any] = {}
    if actor_type:
        q["actor_type"] = actor_type
    if target_type:
        q["target_type"] = target_type
    if target_id:
        q["target_id"] = target_id
    if action:
        q["action"] = action
    if since is not None:
        q["ts"] = {"$gte": since}

    total = await db.audit_events.count_documents(q)
    cursor = (
        db.audit_events.find(q)
        .sort("ts", -1)
        .skip(max(0, skip))
        .limit(min(500, max(1, limit)))
    )
    items = [doc async for doc in cursor]
    return items, total

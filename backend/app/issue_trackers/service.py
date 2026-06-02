"""Issue-tracker integration CRUD + dispatch.

Auth tokens are encrypted at rest with the existing FERNET_KEY (same
mechanism as project github_token). Each `record_event` fires the
``maybe_dispatch_for_audit_event`` hook in addition to the webhook bus
fan-out; integrations whose `on_actions` filter matches enqueue an
ARQ job that calls the matching provider.
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException

from app.audit.service import record_event
from app.auth.models import CurrentUser
from app.config import settings as app_settings
from app.database import get_database
from app.issue_trackers.models import (
    IssueTrackerCreate,
    IssueTrackerOut,
    IssueTrackerUpdate,
    Provider,
)
from app.issue_trackers.providers import PROVIDERS

logger = logging.getLogger(__name__)


def _encrypt(plain: str) -> str:
    if not plain:
        return ""
    return Fernet(app_settings.fernet_key.encode("utf-8")).encrypt(
        plain.encode("utf-8")
    ).decode("utf-8")


def _decrypt(enc: str) -> str:
    if not enc:
        return ""
    try:
        return Fernet(app_settings.fernet_key.encode("utf-8")).decrypt(
            enc.encode("utf-8")
        ).decode("utf-8")
    except InvalidToken:
        return ""


def _doc_to_out(doc: dict[str, Any]) -> IssueTrackerOut:
    pid = doc.get("project_id")
    return IssueTrackerOut(
        id=str(doc["_id"]),
        name=str(doc.get("name") or ""),
        provider=str(doc.get("provider") or "github"),  # type: ignore[arg-type]
        base_url=str(doc.get("base_url") or ""),
        target=str(doc.get("target") or ""),
        on_actions=list(doc.get("on_actions") or []),
        project_id=str(pid) if pid is not None else None,
        label_prefix=str(doc.get("label_prefix") or "vulnwatch"),
        active=bool(doc.get("active", True)),
        auth_email=doc.get("auth_email"),
        created_at=doc["created_at"],
        last_used_at=doc.get("last_used_at"),
        last_status=doc.get("last_status"),
        consecutive_failures=int(doc.get("consecutive_failures", 0) or 0),
    )


# ─── CRUD ─────────────────────────────────────────────────────────────────


async def list_trackers() -> list[IssueTrackerOut]:
    db = get_database()
    out: list[IssueTrackerOut] = []
    async for d in db.issue_trackers.find({}).sort("created_at", -1):
        out.append(_doc_to_out(d))
    return out


async def create_tracker(body: IssueTrackerCreate, user: CurrentUser) -> IssueTrackerOut:
    if body.provider not in PROVIDERS:
        raise HTTPException(status_code=400, detail=f"Unknown provider: {body.provider}")
    if body.provider == "jira" and not (body.auth_email or "").strip():
        raise HTTPException(
            status_code=400, detail="Jira integration requires auth_email"
        )
    if body.project_id:
        try:
            poid = ObjectId(body.project_id)
        except InvalidId as exc:
            raise HTTPException(status_code=400, detail="Invalid project_id") from exc
    else:
        poid = None

    db = get_database()
    now = datetime.now(timezone.utc)
    doc = {
        "name": body.name.strip()[:120],
        "provider": body.provider,
        "base_url": body.base_url.strip(),
        "target": body.target.strip(),
        "auth_token_enc": _encrypt(body.auth_token),
        "auth_email": (body.auth_email or "").strip() or None,
        "on_actions": [a.strip() for a in body.on_actions if a and a.strip()],
        "project_id": poid,
        "label_prefix": body.label_prefix.strip() or "vulnwatch",
        "active": bool(body.active),
        "created_by": ObjectId(user.id),
        "created_at": now,
        "last_used_at": None,
        "last_status": None,
        "consecutive_failures": 0,
    }
    res = await db.issue_trackers.insert_one(doc)
    doc["_id"] = res.inserted_id
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="issue_tracker.created",
        target_type="settings",
        target_id=str(res.inserted_id),
        details={"provider": body.provider, "name": doc["name"], "target": doc["target"]},
    )
    return _doc_to_out(doc)


async def update_tracker(
    tracker_id: str, body: IssueTrackerUpdate, user: CurrentUser
) -> IssueTrackerOut:
    db = get_database()
    try:
        tid = ObjectId(tracker_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Tracker not found") from exc
    updates: dict[str, Any] = {}
    if body.name is not None:
        updates["name"] = body.name.strip()[:120]
    if body.target is not None:
        updates["target"] = body.target.strip()
    if body.auth_token is not None:
        updates["auth_token_enc"] = _encrypt(body.auth_token)
    if body.auth_email is not None:
        updates["auth_email"] = body.auth_email.strip() or None
    if body.on_actions is not None:
        updates["on_actions"] = [a.strip() for a in body.on_actions if a and a.strip()]
    if body.label_prefix is not None:
        updates["label_prefix"] = body.label_prefix.strip() or "vulnwatch"
    if body.active is not None:
        updates["active"] = bool(body.active)
        if body.active:
            updates["consecutive_failures"] = 0
    if not updates:
        doc = await db.issue_trackers.find_one({"_id": tid})
        if not doc:
            raise HTTPException(status_code=404, detail="Tracker not found")
        return _doc_to_out(doc)
    res = await db.issue_trackers.update_one({"_id": tid}, {"$set": updates})
    if not res.matched_count:
        raise HTTPException(status_code=404, detail="Tracker not found")
    doc = await db.issue_trackers.find_one({"_id": tid})
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="issue_tracker.updated",
        target_type="settings",
        target_id=tracker_id,
        details={"fields": list(updates.keys())},
    )
    assert doc is not None
    return _doc_to_out(doc)


async def delete_tracker(tracker_id: str, user: CurrentUser) -> None:
    db = get_database()
    try:
        tid = ObjectId(tracker_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Tracker not found") from exc
    res = await db.issue_trackers.delete_one({"_id": tid})
    if not res.deleted_count:
        raise HTTPException(status_code=404, detail="Tracker not found")
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="issue_tracker.deleted",
        target_type="settings",
        target_id=tracker_id,
    )


# ─── Dispatch ─────────────────────────────────────────────────────────────


def _action_matches(subscribed: list[str], action: str) -> bool:
    for s in subscribed:
        if s == "*" or s == action:
            return True
        if s.endswith(".*") and action.startswith(s[:-2] + "."):
            return True
    return False


async def maybe_dispatch_for_audit_event(
    db: Any,
    *,
    action: str,
    target_type: str | None,
    target_id: str | None,
    actor_type: str | None,
    actor_id: str | None,
    decision: str | None,
    details: dict[str, Any] | None,
) -> None:
    """Audit-event hook (called from `record_event`). Best-effort —
    never raises. Enqueues `create_tracker_issue` for each matching
    integration."""
    try:
        # Resolve project_id from target type, like the webhook bus does.
        project_id: str | None = None
        try:
            if details and isinstance(details, dict) and details.get("project_id"):
                project_id = str(details["project_id"])
            elif target_type == "scan" and target_id:
                doc = await db.scans.find_one({"_id": ObjectId(target_id)}, {"project_id": 1})
                if doc and doc.get("project_id"):
                    project_id = str(doc["project_id"])
            elif target_type == "finding" and target_id:
                doc = await db.findings.find_one({"_id": ObjectId(target_id)}, {"project_id": 1})
                if doc and doc.get("project_id"):
                    project_id = str(doc["project_id"])
            elif target_type == "project" and target_id:
                project_id = target_id
        except Exception:  # noqa: BLE001
            project_id = None

        match_q: dict[str, Any] = {"active": True}
        if project_id:
            try:
                match_q["$or"] = [
                    {"project_id": None},
                    {"project_id": ObjectId(project_id)},
                ]
            except InvalidId:
                match_q["project_id"] = None
        else:
            match_q["project_id"] = None

        envelope = {
            "event": action,
            "project_id": project_id,
            "target_type": target_type,
            "target_id": target_id,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "decision": decision,
            "details": details or {},
            "ts": datetime.now(timezone.utc).isoformat(),
        }

        from app.arq_pool import get_arq_pool

        pool = await get_arq_pool()
        cursor = db.issue_trackers.find(match_q)
        async for doc in cursor:
            if not _action_matches(list(doc.get("on_actions") or []), action):
                continue
            await pool.enqueue_job(
                "create_tracker_issue",
                str(doc["_id"]),
                envelope,
            )
    except Exception as exc:  # noqa: BLE001
        logger.warning("issue_trackers dispatch failed for action=%s: %s", action, exc)


# ─── ARQ job: create issue ────────────────────────────────────────────────


async def create_tracker_issue(
    ctx: object,
    integration_id: str,
    envelope: dict[str, Any],
) -> None:
    """Look up the integration, decrypt its token, dispatch to the
    provider, and persist a finding_issue_link if the event was about a
    finding."""
    from motor.motor_asyncio import AsyncIOMotorClient

    from app.config import settings

    client = AsyncIOMotorClient(settings.mongo_url)
    try:
        db = client[settings.mongo_db_name]
        try:
            tid = ObjectId(integration_id)
        except InvalidId:
            return
        doc = await db.issue_trackers.find_one({"_id": tid})
        if not doc or not doc.get("active"):
            return
        provider_key = str(doc.get("provider") or "")
        provider_fn = PROVIDERS.get(provider_key)
        if provider_fn is None:
            return

        token = _decrypt(str(doc.get("auth_token_enc") or ""))
        integration = {
            "provider": provider_key,
            "base_url": doc.get("base_url"),
            "target": doc.get("target"),
            "auth_token": token,
            "auth_email": doc.get("auth_email"),
            "label_prefix": doc.get("label_prefix") or "vulnwatch",
        }

        try:
            result = await provider_fn(integration, envelope)
        except Exception as exc:  # noqa: BLE001
            logger.warning(
                "issue_tracker[%s] failed for action=%s: %s",
                provider_key, envelope.get("event"), exc,
            )
            await db.issue_trackers.update_one(
                {"_id": tid},
                {
                    "$set": {
                        "last_used_at": datetime.now(timezone.utc),
                        "last_status": str(exc)[:200],
                    },
                    "$inc": {"consecutive_failures": 1},
                },
            )
            await record_event(
                db,
                actor_type="system",
                actor_id=None,
                actor_label=None,
                action="issue_tracker.failed",
                target_type="settings",
                target_id=integration_id,
                decision="failed",
                details={
                    "event": envelope.get("event"),
                    "error": str(exc)[:240],
                    "provider": provider_key,
                },
            )
            return

        await db.issue_trackers.update_one(
            {"_id": tid},
            {
                "$set": {
                    "last_used_at": datetime.now(timezone.utc),
                    "last_status": "ok",
                    "consecutive_failures": 0,
                }
            },
        )
        # Persist a finding link if the event referred to one — gives
        # us the foreign key Phase B will need for back-sync.
        target_type = envelope.get("target_type")
        target_id = envelope.get("target_id")
        if target_type == "finding" and target_id:
            try:
                fid = ObjectId(str(target_id))
                await db.finding_issue_links.update_one(
                    {
                        "finding_id": fid,
                        "provider": provider_key,
                        "tracker_id": tid,
                    },
                    {
                        "$set": {
                            "finding_id": fid,
                            "provider": provider_key,
                            "tracker_id": tid,
                            "external_key": result.get("key"),
                            "external_url": result.get("url"),
                            "created_at": datetime.now(timezone.utc),
                        }
                    },
                    upsert=True,
                )
            except InvalidId:
                pass

        await record_event(
            db,
            actor_type="system",
            actor_id=None,
            actor_label=None,
            action="issue_tracker.issue_created",
            target_type="settings",
            target_id=integration_id,
            decision="ok",
            details={
                "event": envelope.get("event"),
                "provider": provider_key,
                "external_key": result.get("key"),
                "external_url": result.get("url"),
            },
        )
    finally:
        client.close()

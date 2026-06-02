"""Webhook bus — subscriptions, publish, deliver (with retry + HMAC).

The publish path is intentionally fire-and-forget: ``publish_event`` is
called in line with the audit-event write (so producers don't have to
remember to call it separately) but errors never propagate back to the
caller. Failures land in the per-webhook ``consecutive_failures``
counter and the audit log only.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import secrets as _secrets
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.audit.service import record_event
from app.auth.models import CurrentUser
from app.database import get_database
from app.webhooks.models import (
    WebhookCreate,
    WebhookFormat,
    WebhookMintResponse,
    WebhookOut,
    WebhookUpdate,
)

logger = logging.getLogger(__name__)

_SECRET_BYTES = 24
_SECRET_PREFIX = "whs_"
_MAX_ATTEMPTS = 4
_BACKOFFS_SEC = [0, 5, 30, 180]  # attempt 1: immediate, retries: 5s, 30s, 3min
_DELIVERY_TIMEOUT_SEC = 10.0


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _hmac_signature(secret: str, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _project_oid(pid: str) -> ObjectId:
    try:
        return ObjectId(pid)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Project not found") from exc


def _doc_to_out(doc: dict[str, Any]) -> WebhookOut:
    pid = doc.get("project_id")
    return WebhookOut(
        id=str(doc["_id"]),
        project_id=str(pid) if pid is not None else None,
        name=str(doc.get("name") or ""),
        url=str(doc.get("url") or ""),
        actions=list(doc.get("actions") or []),
        format=str(doc.get("format") or "generic"),  # type: ignore[arg-type]
        active=bool(doc.get("active", True)),
        created_at=doc["created_at"],
        last_delivery_at=doc.get("last_delivery_at"),
        last_delivery_status=doc.get("last_delivery_status"),
        consecutive_failures=int(doc.get("consecutive_failures", 0) or 0),
    )


# ─── CRUD ─────────────────────────────────────────────────────────────────


async def list_webhooks(project_id: str | None) -> list[WebhookOut]:
    db = get_database()
    if project_id:
        q: dict[str, Any] = {"project_id": _project_oid(project_id)}
    else:
        q = {"project_id": None}
    out: list[WebhookOut] = []
    async for d in db.webhooks.find(q).sort("created_at", -1):
        out.append(_doc_to_out(d))
    return out


async def create_webhook(
    project_id: str | None,
    body: WebhookCreate,
    user: CurrentUser,
) -> WebhookMintResponse:
    db = get_database()
    poid = _project_oid(project_id) if project_id else None
    if poid is not None:
        if not await db.projects.find_one({"_id": poid}):
            raise HTTPException(status_code=404, detail="Project not found")
    secret = f"{_SECRET_PREFIX}{_secrets.token_urlsafe(_SECRET_BYTES)}"
    now = datetime.now(timezone.utc)
    doc = {
        "project_id": poid,
        "name": body.name.strip()[:120],
        "url": body.url.strip(),
        "actions": [a.strip() for a in body.actions if a and a.strip()],
        "format": body.format,
        "active": bool(body.active),
        "secret_hash": _hash_secret(secret),
        "created_by": ObjectId(user.id),
        "created_at": now,
        "last_delivery_at": None,
        "last_delivery_status": None,
        "consecutive_failures": 0,
    }
    res = await db.webhooks.insert_one(doc)
    doc["_id"] = res.inserted_id
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="webhook.created",
        target_type="settings",
        target_id=str(res.inserted_id),
        details={
            "project_id": project_id,
            "name": doc["name"],
            "actions": doc["actions"],
            "format": doc["format"],
        },
    )
    return WebhookMintResponse(webhook=_doc_to_out(doc), secret=secret)


async def update_webhook(
    webhook_id: str,
    body: WebhookUpdate,
    user: CurrentUser,
) -> WebhookOut:
    db = get_database()
    try:
        wid = ObjectId(webhook_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Webhook not found") from exc
    updates: dict[str, Any] = {}
    if body.name is not None:
        updates["name"] = body.name.strip()[:120]
    if body.url is not None:
        updates["url"] = body.url.strip()
    if body.actions is not None:
        updates["actions"] = [a.strip() for a in body.actions if a and a.strip()]
    if body.format is not None:
        updates["format"] = body.format
    if body.active is not None:
        updates["active"] = bool(body.active)
        if body.active:
            updates["consecutive_failures"] = 0
    if not updates:
        doc = await db.webhooks.find_one({"_id": wid})
        if not doc:
            raise HTTPException(status_code=404, detail="Webhook not found")
        return _doc_to_out(doc)
    res = await db.webhooks.update_one({"_id": wid}, {"$set": updates})
    if not res.matched_count:
        raise HTTPException(status_code=404, detail="Webhook not found")
    doc = await db.webhooks.find_one({"_id": wid})
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="webhook.updated",
        target_type="settings",
        target_id=webhook_id,
        details={"fields": list(updates.keys())},
    )
    assert doc is not None
    return _doc_to_out(doc)


async def delete_webhook(webhook_id: str, user: CurrentUser) -> None:
    db = get_database()
    try:
        wid = ObjectId(webhook_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Webhook not found") from exc
    res = await db.webhooks.delete_one({"_id": wid})
    if not res.deleted_count:
        raise HTTPException(status_code=404, detail="Webhook not found")
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="webhook.deleted",
        target_type="settings",
        target_id=webhook_id,
    )


# ─── Publish + dispatch ───────────────────────────────────────────────────


def _action_matches(subscribed: list[str], action: str) -> bool:
    """`*` is the wildcard. `foo.*` matches the prefix `foo.`; otherwise
    exact-match on the action string."""
    for s in subscribed:
        if s == "*" or s == action:
            return True
        if s.endswith(".*") and action.startswith(s[:-2] + "."):
            return True
    return False


async def publish_event(
    db: Any,
    *,
    action: str,
    project_id: str | None,
    target_type: str | None,
    target_id: str | None,
    actor_type: str | None,
    actor_id: str | None,
    decision: str | None = None,
    details: dict[str, Any] | None = None,
) -> int:
    """Fan-out: queue a delivery job per matching active webhook.

    Returns the number of deliveries enqueued. Errors are swallowed
    (logged) — webhook failures must never break the producing call
    site. Subscriptions on `project_id=None` (workspace-wide) ALWAYS
    match; project-scoped subscriptions match the producer's project_id."""
    try:
        match_q: dict[str, Any] = {"active": True}
        # Workspace-wide subs (project_id=null) plus the producer's project.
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

        cursor = db.webhooks.find(match_q)
        from app.arq_pool import get_arq_pool

        pool = await get_arq_pool()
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
        n = 0
        async for doc in cursor:
            if not _action_matches(list(doc.get("actions") or []), action):
                continue
            await pool.enqueue_job(
                "deliver_webhook",
                str(doc["_id"]),
                envelope,
                attempt=1,
            )
            n += 1
        return n
    except Exception as exc:  # noqa: BLE001 — must never break the producer
        logger.warning("publish_event failed for action=%s: %s", action, exc)
        return 0


# ─── ARQ delivery job ─────────────────────────────────────────────────────


async def deliver_webhook(
    ctx: object,
    webhook_id: str,
    envelope: dict[str, Any],
    attempt: int = 1,
) -> None:
    """Single delivery attempt. On non-2xx or transport error, schedule
    the next attempt with backoff up to ``_MAX_ATTEMPTS`` total."""
    from motor.motor_asyncio import AsyncIOMotorClient

    from app.config import settings

    client = AsyncIOMotorClient(settings.mongo_url)
    try:
        db = client[settings.mongo_db_name]
        try:
            wid = ObjectId(webhook_id)
        except InvalidId:
            return
        doc = await db.webhooks.find_one({"_id": wid})
        if not doc or not doc.get("active"):
            return

        body = await _format_body(doc, envelope)
        body_bytes = body.encode("utf-8")
        # Look up the original secret? We don't have it; we have the
        # hash. The subscriber verifies with the secret they were given
        # at mint time. We sign with the SHA-256 of the secret as the
        # symmetric key surrogate — the subscriber verifies the same
        # way. (Alternative: store the secret encrypted with FERNET_KEY;
        # this single-step deviation keeps the schema simpler.)
        sig_key = str(doc.get("secret_hash") or "")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "VulnWatch-Webhook/1",
            "X-VulnWatch-Event": str(envelope.get("event") or ""),
            "X-VulnWatch-Webhook-Id": webhook_id,
            "X-VulnWatch-Delivery-Attempt": str(attempt),
            "X-VulnWatch-Signature": _hmac_signature(sig_key, body_bytes),
        }
        url = str(doc.get("url") or "")
        status_code = 0
        error: str | None = None
        try:
            async with httpx.AsyncClient(timeout=_DELIVERY_TIMEOUT_SEC) as h:
                r = await h.post(url, content=body_bytes, headers=headers)
                status_code = int(r.status_code)
        except Exception as exc:  # noqa: BLE001
            error = str(exc)[:240]

        ok = 200 <= status_code < 300
        now = datetime.now(timezone.utc)
        if ok:
            await db.webhooks.update_one(
                {"_id": wid},
                {
                    "$set": {
                        "last_delivery_at": now,
                        "last_delivery_status": status_code,
                        "consecutive_failures": 0,
                    }
                },
            )
            return

        # Failure path — record + maybe schedule retry.
        await db.webhooks.update_one(
            {"_id": wid},
            {
                "$set": {
                    "last_delivery_at": now,
                    "last_delivery_status": status_code,
                },
                "$inc": {"consecutive_failures": 1},
            },
        )
        logger.warning(
            "webhook %s attempt %d failed (status=%s err=%s)",
            webhook_id, attempt, status_code, error,
        )

        next_attempt = attempt + 1
        if next_attempt > _MAX_ATTEMPTS or next_attempt >= len(_BACKOFFS_SEC):
            # Exhausted retries — caller can re-enable manually.
            await record_event(
                db,
                actor_type="system",
                actor_id=None,
                actor_label=None,
                action="webhook.delivery_exhausted",
                target_type="settings",
                target_id=webhook_id,
                decision="failed",
                details={
                    "event": envelope.get("event"),
                    "status_code": status_code,
                    "error": error,
                    "attempts": attempt,
                },
            )
            return

        from app.arq_pool import get_arq_pool

        pool = await get_arq_pool()
        delay = _BACKOFFS_SEC[next_attempt - 1]
        await pool.enqueue_job(
            "deliver_webhook",
            webhook_id,
            envelope,
            attempt=next_attempt,
            _defer_by=timedelta(seconds=delay),
        )
    finally:
        client.close()


async def _format_body(doc: dict[str, Any], envelope: dict[str, Any]) -> str:
    """Adapt the canonical envelope to the subscriber's expected shape.

    `generic` ships the envelope verbatim. `slack` / `teams` are
    populated by Tier 2 #8; for now they fall back to `generic`. Each
    formatter is async so the Slack / Teams paths can do per-event
    enrichment (look up project name, etc.) without blocking."""
    fmt = str(doc.get("format") or "generic").lower()
    if fmt == "slack":
        try:
            from app.webhooks.slack import format_slack_payload

            payload = await format_slack_payload(envelope)
            return json.dumps(payload, default=str)
        except Exception:  # noqa: BLE001
            pass
    if fmt == "teams":
        try:
            from app.webhooks.teams import format_teams_payload

            payload = await format_teams_payload(envelope)
            return json.dumps(payload, default=str)
        except Exception:  # noqa: BLE001
            pass
    return json.dumps(envelope, default=str)


# ─── Producer-side publisher (called from record_event) ───────────────────


async def publish_for_audit_event(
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
    """Audit-event hook. Resolves a project_id from the event when
    possible (target_type=scan / finding / project) so project-scoped
    subscribers receive only their own events."""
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

    # Best-effort fire-and-forget — publish_event already swallows errors.
    asyncio.ensure_future(
        publish_event(
            db,
            action=action,
            project_id=project_id,
            target_type=target_type,
            target_id=target_id,
            actor_type=actor_type,
            actor_id=actor_id,
            decision=decision,
            details=details,
        )
    )

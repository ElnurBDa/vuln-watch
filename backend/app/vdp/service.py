"""VDP CRUD + status workflow."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.audit.service import record_event
from app.auth.models import CurrentUser
from app.database import get_database
from app.vdp.models import (
    VdpComment,
    VdpCommentRequest,
    VdpReportOut,
    VdpStatusChange,
    VdpSubmission,
    VdpSubmitResponse,
)


def _fingerprint(title: str, description: str) -> str:
    blob = (title.strip().lower() + "\n" + description.strip().lower()).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _doc_to_out(doc: dict[str, Any]) -> VdpReportOut:
    return VdpReportOut(
        id=str(doc["_id"]),
        title=str(doc.get("title") or ""),
        description=str(doc.get("description") or ""),
        severity_estimate=doc.get("severity_estimate") or "medium",
        contact_email=doc.get("contact_email"),
        affected_url=doc.get("affected_url"),
        affected_project=doc.get("affected_project"),
        handle=doc.get("handle"),
        status=doc.get("status") or "submitted",
        duplicate_of=str(doc["duplicate_of"]) if doc.get("duplicate_of") else None,
        internal_notes=doc.get("internal_notes"),
        created_at=doc["created_at"],
        updated_at=doc.get("updated_at") or doc["created_at"],
        comments=[VdpComment(**c) for c in (doc.get("comments") or [])],
        fingerprint=str(doc.get("fingerprint") or ""),
    )


# ─── Public-facing submit ─────────────────────────────────────────────────


async def submit_report(body: VdpSubmission) -> VdpSubmitResponse:
    """Create or dedupe a report. Triggers a `vdp.submitted` audit
    event (which fans out via the existing webhook bus / issue
    trackers) so the security team gets notified without a separate
    pipeline."""
    db = get_database()
    now = datetime.now(timezone.utc)
    fp = _fingerprint(body.title, body.description)

    existing = await db.vdp_reports.find_one({"fingerprint": fp})
    if existing:
        return VdpSubmitResponse(
            id=str(existing["_id"]),
            status=existing.get("status") or "submitted",
            deduped=True,
        )

    doc = {
        "title": body.title.strip(),
        "description": body.description.strip(),
        "severity_estimate": body.severity_estimate,
        "contact_email": (body.contact_email if body.contact_email else None),
        "affected_url": body.affected_url,
        "affected_project": body.affected_project,
        "handle": body.handle,
        "status": "submitted",
        "duplicate_of": None,
        "internal_notes": None,
        "comments": [],
        "fingerprint": fp,
        "created_at": now,
        "updated_at": now,
    }
    res = await db.vdp_reports.insert_one(doc)
    rid = str(res.inserted_id)
    await record_event(
        db,
        actor_type="system",
        actor_id=None,
        actor_label=body.handle or body.contact_email or "anonymous",
        action="vdp.submitted",
        target_type="settings",
        target_id=rid,
        decision=body.severity_estimate,
        details={
            "title": doc["title"][:120],
            "severity_estimate": body.severity_estimate,
            "affected_project": body.affected_project,
            "affected_url": body.affected_url,
            "contact_provided": bool(body.contact_email),
        },
    )
    return VdpSubmitResponse(id=rid, status="submitted", deduped=False)


# ─── Admin triage ─────────────────────────────────────────────────────────


def _oid(rid: str) -> ObjectId:
    try:
        return ObjectId(rid)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Report not found") from exc


async def list_reports(status: str | None, limit: int) -> list[VdpReportOut]:
    db = get_database()
    q: dict[str, Any] = {}
    if status:
        q["status"] = status
    out: list[VdpReportOut] = []
    async for d in db.vdp_reports.find(q).sort("created_at", -1).limit(int(limit)):
        out.append(_doc_to_out(d))
    return out


async def get_report(report_id: str) -> VdpReportOut:
    db = get_database()
    rid = _oid(report_id)
    doc = await db.vdp_reports.find_one({"_id": rid})
    if not doc:
        raise HTTPException(status_code=404, detail="Report not found")
    return _doc_to_out(doc)


async def change_status(
    report_id: str,
    body: VdpStatusChange,
    user: CurrentUser,
) -> VdpReportOut:
    db = get_database()
    rid = _oid(report_id)
    doc = await db.vdp_reports.find_one({"_id": rid})
    if not doc:
        raise HTTPException(status_code=404, detail="Report not found")

    updates: dict[str, Any] = {"status": body.status, "updated_at": datetime.now(timezone.utc)}
    if body.duplicate_of is not None:
        if body.status != "duplicate":
            raise HTTPException(
                status_code=400,
                detail="duplicate_of can only be set when status=duplicate",
            )
        try:
            updates["duplicate_of"] = ObjectId(body.duplicate_of)
        except InvalidId as exc:
            raise HTTPException(status_code=400, detail="Invalid duplicate_of") from exc
    if body.internal_notes is not None:
        updates["internal_notes"] = body.internal_notes.strip()[:8000] or None
    await db.vdp_reports.update_one({"_id": rid}, {"$set": updates})
    new_doc = await db.vdp_reports.find_one({"_id": rid})

    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="vdp.status_change",
        target_type="settings",
        target_id=report_id,
        decision=body.status,
        details={
            "previous_status": doc.get("status"),
            "duplicate_of": body.duplicate_of,
        },
    )
    assert new_doc is not None
    return _doc_to_out(new_doc)


async def add_comment(
    report_id: str,
    body: VdpCommentRequest,
    user: CurrentUser,
) -> VdpReportOut:
    db = get_database()
    rid = _oid(report_id)
    doc = await db.vdp_reports.find_one({"_id": rid})
    if not doc:
        raise HTTPException(status_code=404, detail="Report not found")
    now = datetime.now(timezone.utc)
    comment = {
        "text": body.text.strip()[:8000],
        "author_email": user.email,
        "author_role": body.role,
        "created_at": now,
    }
    await db.vdp_reports.update_one(
        {"_id": rid},
        {"$push": {"comments": comment}, "$set": {"updated_at": now}},
    )
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="vdp.comment_added",
        target_type="settings",
        target_id=report_id,
        details={"role": body.role},
    )
    new_doc = await db.vdp_reports.find_one({"_id": rid})
    assert new_doc is not None
    return _doc_to_out(new_doc)

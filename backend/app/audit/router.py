"""Audit-event read API (FR-14). Admin-only."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.audit.models import AuditEventOut, AuditEventsPage
from app.audit.service import list_audit_events
from app.auth.dependencies import require_roles
from app.auth.models import Role
from app.database import get_database

router = APIRouter(dependencies=[Depends(require_roles(Role.admin))])


def _to_out(doc: dict) -> AuditEventOut:
    return AuditEventOut(
        id=str(doc["_id"]),
        ts=doc["ts"],
        actor_type=doc.get("actor_type", "system"),
        actor_id=doc.get("actor_id"),
        actor_label=doc.get("actor_label"),
        action=doc.get("action", "unknown"),
        target_type=doc.get("target_type"),
        target_id=doc.get("target_id"),
        decision=doc.get("decision"),
        details=doc.get("details") or {},
    )


@router.get("/events", response_model=AuditEventsPage)
async def list_events(
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    actor_type: Annotated[str | None, Query()] = None,
    target_type: Annotated[str | None, Query()] = None,
    target_id: Annotated[str | None, Query()] = None,
    action: Annotated[str | None, Query()] = None,
    since: Annotated[datetime | None, Query(description="ISO-8601 lower bound on ts")] = None,
) -> AuditEventsPage:
    db = get_database()
    docs, total = await list_audit_events(
        db,
        skip=skip,
        limit=limit,
        actor_type=actor_type,
        target_type=target_type,
        target_id=target_id,
        action=action,
        since=since,
    )
    return AuditEventsPage(
        items=[_to_out(d) for d in docs],
        total=total,
        skip=skip,
        limit=limit,
    )

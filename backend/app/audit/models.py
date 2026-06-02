"""Pydantic models for the audit-event API (FR-14)."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel

ActorType = Literal["user", "agent", "scheduler", "system", "project_token", "issue_tracker"]
TargetType = Literal["scan", "finding", "policy_rule", "project", "settings"]


class AuditEventOut(BaseModel):
    id: str
    ts: datetime
    actor_type: ActorType
    actor_id: str | None
    actor_label: str | None
    action: str
    target_type: TargetType | None
    target_id: str | None
    decision: str | None
    details: dict[str, Any] = {}


class AuditEventsPage(BaseModel):
    items: list[AuditEventOut]
    total: int
    skip: int
    limit: int

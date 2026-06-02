"""Pydantic shapes for VDP submission + triage."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field

VdpStatus = Literal[
    "submitted",
    "triaging",
    "accepted",
    "fixed",
    "disclosed",
    "duplicate",
    "declined",
]
VdpSeverityEstimate = Literal["critical", "high", "medium", "low", "informational"]


class VdpSubmission(BaseModel):
    """Payload accepted at the unauthenticated submit endpoint."""
    title: str = Field(min_length=4, max_length=200)
    description: str = Field(min_length=20, max_length=20000)
    """Markdown is fine; we never render it as HTML — the admin UI
    shows it as plain text."""
    severity_estimate: VdpSeverityEstimate = "medium"
    contact_email: EmailStr | None = None
    """If omitted the submission is treated as anonymous; researchers
    will not receive status updates."""
    affected_url: str | None = Field(None, max_length=2048)
    affected_project: str | None = Field(None, max_length=200)
    """Free-text — researchers won't know your internal project IDs."""
    handle: str | None = Field(None, max_length=120)
    """Optional researcher handle / pseudonym for the disclosure
    write-up."""


class VdpComment(BaseModel):
    text: str = Field(min_length=1, max_length=8000)
    author_email: str
    author_role: Literal["researcher", "triage"]
    created_at: datetime


class VdpReportOut(BaseModel):
    id: str
    title: str
    description: str
    severity_estimate: VdpSeverityEstimate
    contact_email: str | None
    affected_url: str | None
    affected_project: str | None
    handle: str | None
    status: VdpStatus
    duplicate_of: str | None = None
    """When status=duplicate, the canonical report's id."""
    internal_notes: str | None
    created_at: datetime
    updated_at: datetime
    comments: list[VdpComment] = []
    fingerprint: str
    """SHA-256 of (title + description) — used to dedupe across rapid
    re-submissions of the same report."""


class VdpSubmitResponse(BaseModel):
    id: str
    status: VdpStatus
    deduped: bool = False
    """True when the submission collided with an existing report.
    Body is unchanged on the server side so we don't accidentally
    overwrite a legitimate triage state."""


class VdpStatusChange(BaseModel):
    status: VdpStatus
    duplicate_of: str | None = None
    internal_notes: str | None = None


class VdpCommentRequest(BaseModel):
    text: str = Field(min_length=1, max_length=8000)
    role: Literal["researcher", "triage"] = "triage"

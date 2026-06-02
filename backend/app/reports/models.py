"""Pydantic shapes for the executive report module."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

ReportPeriod = Literal["weekly", "monthly"]


class ExecutiveReportSummary(BaseModel):
    id: str
    period: ReportPeriod
    project_id: str | None
    generated_at: datetime
    headline: str


class ExecutiveReportOut(BaseModel):
    id: str | None
    period: ReportPeriod
    project_id: str | None
    generated_at: datetime
    """When the report was rendered."""
    window_start: datetime
    window_end: datetime
    """The data window the report covers."""
    headline: str
    """One-sentence elevator pitch — surfaced as the report title and
    the audit-event message."""
    metrics: dict[str, float | int | str | None]
    """Key numbers: open findings, new findings, remediated, MTTR, etc."""
    severity_breakdown: dict[str, int]
    top_findings: list[dict]
    """Up to 5 highest-risk_score open findings (with cve_id, severity,
    risk_score, project_name)."""
    burndown_points: list[dict]
    """Daily open-findings counts for the report window — each point is
    `{date, critical, high, medium, low, info}`."""
    html: str
    """Full self-contained HTML body (Calibri-style typography, no
    external CSS). Drop into an email or print to PDF as-is."""

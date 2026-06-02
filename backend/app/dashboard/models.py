from datetime import datetime

from pydantic import BaseModel


class TriageSlaSummary(BaseModel):
    """FR-12 surface: how many recent scans breached the configured SLA."""

    sla_seconds: int
    window_scans: int
    breached_scans: int
    p50_seconds: float | None
    p95_seconds: float | None
    last_breach_at: datetime | None


class DashboardStatsOut(BaseModel):
    total_findings: int
    open_findings: int
    projects_count: int
    scans_count: int
    severity: dict[str, int]
    status: dict[str, int]
    triage_sla: TriageSlaSummary | None = None


class DashboardRecentItem(BaseModel):
    id: str
    scan_id: str
    cve_id: str | None
    severity: str | None
    status: str
    created_at: datetime | None


class DashboardRecentOut(BaseModel):
    items: list[DashboardRecentItem]


class TrendPoint(BaseModel):
    date: str
    count: int


class DashboardTrendOut(BaseModel):
    days: int
    points: list[TrendPoint]


class MttrBucket(BaseModel):
    """Tier 4 #17 — Mean Time To Remediate per severity."""
    severity: str
    sample_size: int
    mean_seconds: float | None
    median_seconds: float | None
    p95_seconds: float | None


class DashboardMttrOut(BaseModel):
    days: int
    project_id: str | None
    overall_mean_seconds: float | None
    overall_median_seconds: float | None
    overall_sample_size: int
    by_severity: list[MttrBucket]


class BurndownPoint(BaseModel):
    """Daily open-finding counts split by severity. Sums (across all
    severity keys) give the line you'd plot for "open findings over time"."""
    date: str
    critical: int
    high: int
    medium: int
    low: int
    info: int


class DashboardBurndownOut(BaseModel):
    days: int
    project_id: str | None
    points: list[BurndownPoint]

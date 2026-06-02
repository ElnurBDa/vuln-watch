from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.pipeline.models import ScanPipeline
from app.risk_intel.models import ProjectExposure

ScanStatusLite = Literal["pending", "running", "completed", "failed", "cancelled"]


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = ""
    repo_url: str = Field(min_length=1, max_length=2048)
    github_token: str | None = Field(None, max_length=2000)
    scan_interval_hours: int | None = Field(None, ge=1, le=24 * 30)
    """When set, the scheduler auto-triggers a scan if the last scan started ≥ this many hours ago."""
    auto_merge_enabled: bool = False
    """FR-09: allow the remediation PR to auto-merge when CI goes green (requires pipeline + global flags)."""
    auto_merge_agent_enabled: bool = False
    """When True, the auto-merge agent cron periodically attempts to merge every
    open VulnWatch PR for this project (respecting CI). Toggle off to stop."""
    min_pr_severity: str | None = Field(None, max_length=16)
    """Per-project default for the minimum severity that receives a remediation PR.
    When set, overrides the pipeline default at scan time. null → fall back to
    pipeline value (default 'high')."""
    triage_sla_seconds: int | None = Field(None, ge=60, le=86400)
    """P-07: per-project triage-cycle SLA override. null → use global TRIAGE_SLA_SECONDS."""
    sbom_sla_seconds: int | None = Field(None, ge=30, le=3600)
    """P-07: per-project SBOM-step SLA override. null → use global SBOM_SLA_SECONDS."""
    exposure: ProjectExposure | None = None
    """Where this project's artefact runs. Feeds the composite risk score
    (PR2). null → treated as 'internal' for scoring purposes."""
    business_criticality: int | None = Field(None, ge=1, le=5)
    """1=throw-away, 5=mission-critical. Feeds the composite risk score.
    null → treated as 3 for scoring purposes."""


class ProjectUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=200)
    description: str | None = None
    repo_url: str | None = Field(None, min_length=1, max_length=2048)
    github_token: str | None = Field(None, max_length=2000)
    scan_interval_hours: int | None = Field(None, ge=0, le=24 * 30)
    """0 disables the schedule; null means leave unchanged."""
    auto_merge_enabled: bool | None = None
    auto_merge_agent_enabled: bool | None = None
    min_pr_severity: str | None = Field(None, max_length=16)
    """Empty string clears the override; null means leave unchanged."""
    triage_sla_seconds: int | None = Field(None, ge=0, le=86400)
    """0 clears the override (falls back to global); null means leave unchanged."""
    sbom_sla_seconds: int | None = Field(None, ge=0, le=3600)
    exposure: ProjectExposure | Literal[""] | None = None
    """Empty string clears the override (treated as null/unscored); null means leave unchanged."""
    business_criticality: int | None = Field(None, ge=0, le=5)
    """0 clears the override; null means leave unchanged. Stored value range is 1..5."""


class ProjectOut(BaseModel):
    id: str
    name: str
    description: str
    repo_url: str
    has_github_token: bool
    github_token_last4: str | None = None
    created_by: str
    created_at: datetime
    updated_at: datetime
    last_scan_id: str | None
    last_scan_status: ScanStatusLite | None = None
    last_scan_completed_at: datetime | None = None
    scan_interval_hours: int | None = None
    last_auto_scan_at: datetime | None = None
    auto_merge_enabled: bool = False
    auto_merge_agent_enabled: bool = False
    min_pr_severity: str | None = None
    triage_sla_seconds: int | None = None
    sbom_sla_seconds: int | None = None
    exposure: ProjectExposure | None = None
    business_criticality: int | None = None


class AutoMergerPrEntry(BaseModel):
    finding_id: str
    cve_id: str | None
    package_name: str | None
    severity: str | None
    pr_number: int | None
    pr_url: str | None
    pr_state: str | None
    pr_merged: bool
    pr_merged_at: datetime | None
    pr_auto_merged_at: datetime | None
    pr_merged_by: str | None
    pr_merged_externally: bool | None
    pr_closed_without_merge: bool | None
    pr_merge_commit_sha: str | None
    pr_ci_status: str | None
    is_package_lead: bool
    package_target_version: str | None
    package_covered_cves: list[str] = []


class AutoMergerAuditEntry(BaseModel):
    ts: datetime
    action: str
    decision: str | None
    finding_id: str | None
    pr_url: str | None
    reason: str | None = None
    merge_sha: str | None = None
    siblings_remediated: int | None = None


class AutoMergerHistory(BaseModel):
    project_id: str
    auto_merge_enabled: bool
    auto_merge_agent_enabled: bool
    merge_method: str
    merged_prs: list[AutoMergerPrEntry]
    open_prs: list[AutoMergerPrEntry]
    recent_events: list[AutoMergerAuditEntry]
    totals: dict[str, int]


class ScanSummary(BaseModel):
    id: str
    status: ScanStatusLite
    triggered_by: str
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    total_components: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int


class ScanTriggerBody(BaseModel):
    """Optional body for POST …/scan — omit for legacy defaults (full pipeline)."""

    pipeline: ScanPipeline | None = None


class ScanTriggerResponse(BaseModel):
    scan_id: str
    status: ScanStatusLite


class BulkProjectsCreate(BaseModel):
    projects: list[ProjectCreate] = Field(min_length=1, max_length=200)


class BulkProjectsCsvBody(BaseModel):
    csv_text: str = Field(min_length=1, max_length=2_000_000)


class MassScanRequest(BaseModel):
    project_ids: list[str] = Field(min_length=1, max_length=100)
    pipeline: ScanPipeline | None = None
    sequential: bool | None = None


class MassScanResponse(BaseModel):
    scan_ids: list[str]
    message: str

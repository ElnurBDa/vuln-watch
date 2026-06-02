from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from app.pipeline.models import ScanPipeline

ScanStatus = Literal["pending", "running", "completed", "failed", "cancelled"]
Severity = Literal["critical", "high", "medium", "low", "info"]
FindingStatus = Literal["open", "accepted", "resolved", "false_positive", "remediated"]


class SbomQualityOut(BaseModel):
    level: Literal["ok", "warn", "bad"]
    warnings: list[str]


class ScanDetailOut(BaseModel):
    id: str
    project_id: str
    status: ScanStatus
    triggered_by: str
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    sbom_path: str | None
    sbom_spdx_path: str | None = None
    total_components: int
    total_findings: int
    # P-10: raw Trivy row count kept for diagnostics (shows double-emit cases).
    total_findings_raw: int | None = None
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    error_message: str | None = None
    crew_summary_text: str | None = None
    crew_finished_at: datetime | None = None
    crew_started_at: datetime | None = None
    crew_error: str | None = None
    sbom_quality: SbomQualityOut | None = None
    slsa_attestations: dict | None = None
    """Tier 5 #21 — rolled-up SLSA / sigstore status for any container
    images scanned. Either ``{checked: false, reason: …}`` or
    ``{checked: true, total, signed, attested_provenance, unsigned,
    per_image: [{image, signed, attested_provenance, error}]}``."""
    pipeline: ScanPipeline | None = None
    nested_finding_count: int = 0
    cancel_requested: bool = False
    # FR-12: end-to-end triage timing (set on terminal status only).
    triage_duration_sec: float | None = None
    triage_sla_seconds: int | None = None
    triage_sla_breached: bool | None = None
    # NFR P-02: per-stage timing + SBOM-specific SLA.
    stage_durations: dict[str, float] = {}
    sbom_duration_sec: float | None = None
    sbom_sla_seconds: int | None = None
    sbom_sla_breached: bool | None = None


class ScanPrLink(BaseModel):
    finding_id: str
    cve_id: str | None
    package_name: str | None
    pr_url: str
    pr_number: int | None


class ScanIntelRow(BaseModel):
    finding_id: str
    cve_id: str | None
    severity: str | None
    status: str
    package_name: str | None
    pr_url: str | None
    pr_number: int | None
    agent_summary_excerpt: str | None
    remediation_excerpt: str | None


class AgentPipelineStepOut(BaseModel):
    role: str
    status: str
    ts: datetime | None = None
    output_excerpt: str | None = None
    error: str | None = None
    duration_sec: float | None = None


class AgentLogEntryOut(BaseModel):
    ts: str | None = None
    message: str
    role: str | None = None


class AgentActivityOut(BaseModel):
    steps: list[AgentPipelineStepOut]
    log: list[AgentLogEntryOut]
    crew_started_at: datetime | None = None
    crew_finished_at: datetime | None = None
    crew_error: str | None = None
    scan_status: str
    findings_enriched: int
    findings_with_reachability: int
    policy_decisions: int
    prs_opened: int
    prs_merged: int


class ScanAgentSummaryOut(BaseModel):
    crew_narrative: str | None
    crew_finished_at: datetime | None
    pull_requests: list[ScanPrLink]
    finding_intel: list[ScanIntelRow]


class SBOMComponentOut(BaseModel):
    id: str
    scan_id: str
    name: str
    version: str | None
    purl: str | None
    type: str | None
    supplier: str | None
    licenses: list[str]
    language: str | None


class FindingListOut(BaseModel):
    id: str
    scan_id: str
    cve_id: str | None
    severity: Severity | None
    status: FindingStatus
    cvss_score: float | None
    analysis_scope: str | None = None
    dependency_depth: int | None = None
    finding_source: str | None = None


class PaginatedComponents(BaseModel):
    items: list[SBOMComponentOut]
    total: int
    skip: int
    limit: int


class PaginatedFindings(BaseModel):
    items: list[FindingListOut]
    total: int
    skip: int
    limit: int
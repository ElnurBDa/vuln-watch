from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class FindingListRow(BaseModel):
    id: str
    scan_id: str
    cve_id: str | None
    severity: str | None
    status: str
    cvss_score: float | None = None
    created_at: datetime | None = None
    analysis_scope: str | None = None
    dependency_depth: int | None = None
    finding_source: str | None = None
    # Tier 1 #1 (PR2): composite risk + the inputs surfaced as UI badges.
    risk_score: float | None = None
    epss_percentile: float | None = None
    kev: bool | None = None
    # Tier 1 #2: kind taxonomy (vulnerability / misconfig / secret).
    # `rule_id` carries the Trivy AVD-* / secret-rule identifier for non-CVE rows.
    kind: str | None = None
    rule_id: str | None = None
    title: str | None = None


class GlobalFindingsPage(BaseModel):
    items: list[FindingListRow]
    total: int
    skip: int
    limit: int


class SBOMComponentBrief(BaseModel):
    id: str
    name: str
    version: str | None
    purl: str | None


class FindingNoteOut(BaseModel):
    text: str
    author_id: str
    author_email: str
    created_at: datetime


class FindingDetailOut(BaseModel):
    id: str
    scan_id: str
    project_id: str
    package_name: str | None = None
    dedupe_key: str | None = None
    component: SBOMComponentBrief | None
    cve_id: str | None
    severity: str | None
    cvss_score: float | None
    description: str | None
    affected_versions: str | None
    fixed_version: str | None
    status: str
    reachability: str | None
    exploit_maturity: str | None
    pr_url: str | None
    pr_number: int | None
    pr_triggered_at: datetime | None = None
    pr_triggered_by: str | None = None
    pr_head_sha: str | None = None
    pr_ci_status: Literal["pending", "success", "failure", "neutral", "timeout", "unknown"] | None = None
    pr_ci_status_at: datetime | None = None
    pr_ci_checks: list[dict] = []
    pr_merge_commit_sha: str | None = None
    pr_auto_merged_at: datetime | None = None
    pr_state: str | None = None
    pr_merged: bool | None = None
    pr_merged_at: datetime | None = None
    pr_closed_at: datetime | None = None
    pr_merged_by: str | None = None
    pr_merged_externally: bool | None = None
    pr_closed_without_merge: bool | None = None
    pr_state_checked_at: datetime | None = None
    agent_summary: str | None
    remediation_suggestion: str | None
    assigned_to: str | None
    notes: list[FindingNoteOut]
    created_at: datetime | None
    updated_at: datetime | None
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    remediated_at: datetime | None = None
    analysis_scope: str | None = None
    dependency_depth: int | None = None
    dependency_chain: list[str] | None = None
    finding_source: str | None = None
    # Tier 1 #1 (PR2): composite risk inputs + breakdown for the
    # "why this score" panel in the UI.
    epss_score: float | None = None
    epss_percentile: float | None = None
    kev: bool | None = None
    kev_date_added: datetime | None = None
    risk_score: float | None = None
    risk_score_breakdown: dict | None = None
    risk_scored_at: datetime | None = None
    # Tier 1 #2: non-CVE kinds (misconfig / secret) carry these instead of
    # cve_id / package_name / affected_versions.
    kind: str | None = None
    rule_id: str | None = None
    title: str | None = None
    resolution: str | None = None
    file_path: str | None = None
    start_line: int | None = None
    end_line: int | None = None


class FindingStatusUpdateRequest(BaseModel):
    status: Literal["open", "accepted", "resolved", "false_positive", "remediated"]


class FindingNoteCreateRequest(BaseModel):
    text: str = Field(min_length=1, max_length=4000)


class FindingAssignRequest(BaseModel):
    assigned_to: str | None = None


class FindingPrTriggerOut(BaseModel):
    message: str
    pr_url: str | None = None
    pr_number: int | None = None

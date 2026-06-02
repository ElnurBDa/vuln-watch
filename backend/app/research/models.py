"""API models for research summary table."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class ResearchProjectRow(BaseModel):
    project_id: str
    project_name: str
    repo_url: str
    latest_scan_id: str | None = None
    scan_completed_at: datetime | None = None
    """Latest completed scan for this project, if any."""

    sbom_third_party_components: int = 0
    """SBOM component rows stored for that scan (third-party deps as catalogued)."""

    findings_total_last_scan: int = 0
    findings_trivy_direct: int = 0
    """Rows tied to filesystem / direct scanner (finding_source trivy_fs)."""

    findings_nested_osv: int = 0
    """Transitive graph + OSV pass (finding_source nested_osv)."""

    nested_rows_emitted: int = 0
    """Raw nested OSV rows from worker (may differ slightly from persisted after dedupe)."""

    transitive_pipeline_enabled: bool = False
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    findings_depth_gte_2: int = 0
    """Findings with dependency_depth >= 2 (transitive chain)."""

    findings_depth_gte_3: int = 0


class ResearchSummaryOut(BaseModel):
    rows: list[ResearchProjectRow]
    generated_at: datetime

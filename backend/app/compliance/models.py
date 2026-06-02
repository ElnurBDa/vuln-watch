"""Pydantic shapes for the compliance report API."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel

from app.compliance.mappings import Framework


class ComplianceFindingRef(BaseModel):
    id: str
    cve_id: str | None
    rule_id: str | None
    kind: str | None
    severity: str | None
    package_name: str | None
    project_name: str | None


class ControlCoverage(BaseModel):
    control_id: str
    title: str
    family: str
    finding_count: int
    sample_findings: list[ComplianceFindingRef]


class ComplianceReportOut(BaseModel):
    framework: Framework
    framework_label: str
    project_id: str | None
    generated_at: datetime
    total_open_findings: int
    controls_covered: int
    controls_total: int
    coverage: list[ControlCoverage]

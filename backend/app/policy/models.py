"""Policy rule Pydantic models — Phase 6."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

PolicyRuleType = Literal[
    "severity_threshold",
    "component_blocklist",
    "license_blocklist",
    "age_threshold",
]

PolicyAction = Literal["flag", "auto-close", "block-pr"]


class PolicyRuleOut(BaseModel):
    id: str
    name: str
    description: str
    rule_type: PolicyRuleType
    config: dict[str, Any]
    is_active: bool
    created_by: str
    created_at: datetime
    updated_at: datetime


class PolicyRuleCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=2000)
    rule_type: PolicyRuleType
    config: dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True


class PolicyRuleUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=200)
    description: str | None = Field(None, max_length=2000)
    rule_type: PolicyRuleType | None = None
    config: dict[str, Any] | None = None
    is_active: bool | None = None


class PolicyToggleBody(BaseModel):
    """If is_active is omitted, the rule is toggled."""

    is_active: bool | None = None


class PolicyPreviewMatchOut(BaseModel):
    rule_id: str
    rule_name: str
    rule_type: str
    finding_id: str
    cve_id: str | None
    severity: str | None
    package_name: str | None
    current_status: str
    proposed_status: str
    note: str


class PolicyPreviewOut(BaseModel):
    scan_id: str
    findings_examined: int
    matches: list[PolicyPreviewMatchOut]

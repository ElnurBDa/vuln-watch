"""Canonical VEX types — internal representation independent of wire format."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

VexStatus = Literal[
    "not_affected",
    "affected",
    "fixed",
    "under_investigation",
]
"""The four states defined by every modern VEX format. Internal naming
follows OpenVEX (also accepted as-is by CycloneDX-VEX); the CSAF
serializer remaps to its `known_*` variants."""

VexJustification = Literal[
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
]
"""OpenVEX-defined justifications. Required when status is
`not_affected`. CycloneDX uses the same vocabulary; CSAF requires
mapping these into a free-form `impact` string."""


class VexProduct(BaseModel):
    """Identifies *what* the statement applies to.

    Mirrors the project + the affected component(s). PURL is preferred —
    every consumer can resolve it; falls back to a synthetic identifier
    when the SBOM didn't supply one.
    """
    project_id: str
    project_name: str
    repo_url: str | None = None
    component_name: str | None = None
    component_version: str | None = None
    purl: str | None = None


class VexStatement(BaseModel):
    """One CVE × product assertion. The smallest emittable unit."""
    cve_id: str
    status: VexStatus
    justification: VexJustification | None = None
    impact_statement: str | None = None
    """Free-form note explaining the decision. Surfaces as `impact_statement`
    in OpenVEX and CSAF, and as the analysis `detail` in CycloneDX."""
    action_statement: str | None = None
    """Remediation guidance (CSAF / OpenVEX `action_statement` field)."""
    product: VexProduct
    timestamp: datetime
    """When this triage decision was last updated (`findings.updated_at`)."""


class VexDocument(BaseModel):
    """A complete VEX file — header + statements."""
    document_id: str
    """Stable identifier for this exact document instance. Produced from
    project_id + format + timestamp so consumers can dedupe / track
    versioning. Format: ``vulnwatch:{project_id}:{format}:{iso_ts}``."""
    project_id: str
    project_name: str
    project_repo_url: str | None = None
    timestamp: datetime
    """Document publication time."""
    statements: list[VexStatement] = Field(default_factory=list)
    author: str = "VulnWatch"
    author_role: str = "vendor"

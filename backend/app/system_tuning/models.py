"""DB-overridable runtime tuning knobs.

These were env-only originally; promoting them to a Mongo doc lets admins
tune SLAs, scan limits, and external-API rate-limits without a redeploy.

Defaults intentionally mirror the previous env defaults so a missing doc
behaves identically to the legacy stack.
"""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class SystemTuningConfig(BaseModel):
    # SLA windows — env was TRIAGE_SLA_SECONDS / SBOM_SLA_SECONDS
    triage_sla_seconds: int = Field(1800, ge=60, le=86400)
    """Whole-triage SLA (scan creation → completed). Per-project override
    on `projects.triage_sla_seconds` still wins per-scan."""
    sbom_sla_seconds: int = Field(300, ge=30, le=3600)
    """SBOM-step SLA (clone + Syft + Trivy backfill). Same per-project
    override as above."""

    # Scan tuning — env was TRANSITIVE_DEADLINE_SEC / REACHABILITY_MAX_FILES_PER_ECOSYSTEM
    transitive_deadline_sec: int = Field(240, ge=10, le=3600)
    """Wall-clock deadline for the nested OSV pass."""
    reachability_max_files_per_ecosystem: int = Field(5000, ge=100, le=200000)
    """Per-ecosystem file-count cap on the import-grep reachability pass."""

    # Mass-scan default — env was MASS_SCAN_DEFAULT_SEQUENTIAL
    mass_scan_default_sequential: bool = True
    """Default for `POST /projects/mass-scan` when the body omits
    `sequential`. Callers can still override per-request."""

    # Crew master switch — env was CREW_ENABLED
    crew_enabled: bool = True
    """Per-scan `pipeline.crew_enabled` still wins; this is the workspace
    default. Off here = skip CrewAI even if a pipeline tries to enable it."""

    # External-API rate limits + timeouts — env was {NVD,OSV,GHSA}_{HTTP_TIMEOUT,MAX_RPM}
    nvd_http_timeout: float = Field(25.0, ge=1.0, le=600.0)
    nvd_max_rpm: int = Field(45, ge=1, le=600)
    osv_http_timeout: float = Field(20.0, ge=1.0, le=600.0)
    osv_max_rpm: int = Field(60, ge=1, le=600)
    ghsa_http_timeout: float = Field(20.0, ge=1.0, le=600.0)
    ghsa_max_rpm: int = Field(30, ge=1, le=600)

    # Risk-score weights (Tier 1 #1, PR2). Tunable per workspace; defaults
    # below are calibrated for "internet-facing service, mid-criticality"
    # — re-weight to taste. All multipliers are floats; severity weights
    # are 0..100 base values (the score itself is clamped to [0, 100]).
    risk_severity_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "critical": 90.0,
            "high": 70.0,
            "medium": 40.0,
            "low": 15.0,
            "info": 5.0,
            "unknown": 30.0,
        }
    )
    risk_reachability_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "reachable": 1.0,
            "unknown": 0.7,
            "unreachable": 0.3,
        }
    )
    risk_exposure_weights: dict[str, float] = Field(
        default_factory=lambda: {
            "internet_facing": 1.3,
            "internal": 1.0,
            "dev": 0.6,
        }
    )
    risk_kev_floor: float = Field(80.0, ge=0.0, le=100.0)
    """Minimum risk_score for any finding on the CISA KEV catalogue. Set 0
    to disable the floor (purely multiplicative scoring)."""
    risk_kev_multiplier: float = Field(1.5, ge=0.5, le=5.0)
    risk_epss_min_mult: float = Field(0.5, ge=0.0, le=5.0)
    """Multiplier applied at EPSS percentile=0."""
    risk_epss_max_mult: float = Field(1.5, ge=0.0, le=5.0)
    """Multiplier applied at EPSS percentile=1.0 (lerp between min/max)."""


class SystemTuningResponse(BaseModel):
    effective: SystemTuningConfig
    has_database_overrides: bool
    updated_at: datetime | None = None

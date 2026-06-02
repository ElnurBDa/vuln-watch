"""Pydantic models for per-scan pipeline configuration."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field, model_validator


class ScanPipeline(BaseModel):
    """Stored on each `scans` document as `pipeline` (versioned dict)."""

    version: int = Field(default=1, ge=1, le=99)

    syft_enabled: bool = True
    trivy_fs_enabled: bool = True

    trivy_iac_enabled: bool = True
    """Tier 1 #2: include `trivy --scanners misconfig` in the same fs pass.
    Catches Terraform / Kubernetes / Dockerfile / CloudFormation
    misconfigurations alongside the dependency-vuln scan. Near-zero marginal
    cost (Trivy walks the tree once)."""

    trivy_secret_enabled: bool = True
    """Tier 1 #2: include `trivy --scanners secret` in the same fs pass.
    Catches committed credentials, API keys, private-key blocks. Same
    walk; secret-rule pass is an additional regex sweep."""

    trivy_image_enabled: bool = False
    """Tier 5 #24: scan container images referenced from the repo
    (Dockerfile FROM directives, k8s/compose `image:` keys). One
    `trivy image` invocation per distinct ref; results carry
    `analysis_scope=trivy_image` and a `file_path` like
    `image://<ref>` so they're easy to filter from source-tree vulns.
    Off by default — pulls images, which can be costly on bandwidth
    and may need registry credentials."""

    typosquat_enabled: bool = True
    """Tier 5 #22: heuristic typo-squat / starjacking detection over
    SBOM components. Damerau-Levenshtein distance ≤ 2 against a baked-
    in popular-package list per ecosystem, plus a starjacking pattern
    for names like `official-react` / `lodash-dev2`. Cheap CPU pass;
    on by default."""

    trivy_image_max_refs: int = Field(8, ge=1, le=64)
    """Cap on the number of distinct image refs scanned per repo.
    A monorepo with 100 microservices doesn't need 100 image scans
    on every commit; pick the most important via Dockerfile order
    (we sort lexicographically for determinism)."""

    spdx_enabled: bool = True
    """When True, also emit SPDX-JSON alongside CycloneDX (ENISA / NIST SP 800-218 alignment)."""

    full_git_clone: bool = False
    """When True, clone without --depth (full history on the default branch). Use if shallow clone misses files."""

    reachability_enabled: bool = True
    """When True, run lightweight import-grep reachability analysis on cloned source after Trivy."""


    transitive_enabled: bool = False
    """Walk CycloneDX dependency graph and query OSV for nested packages."""

    transitive_min_depth: int = Field(2, ge=1, le=20)
    """Only query OSV for nodes at least this many hops from the SBOM root (1 = direct deps)."""

    transitive_max_depth: int = Field(4, ge=1, le=20)
    """Do not traverse or query beyond this depth."""

    max_transitive_nodes: int = Field(500, ge=1, le=10000)
    """Safety cap on distinct graph nodes visited."""

    crew_enabled: bool = True
    """When True, run CrewAI after scan if global CREW_ENABLED and LLM configured."""

    crew_include_nested_findings: bool = False
    """When True, agent tools include nested (transitive OSV) findings; when False, direct/Trivy only."""

    crew_pr_enabled: bool = True
    """When False, Crew remediation cannot open GitHub PRs (suggestions only)."""

    crew_pr_min_severity: str = "high"
    """Minimum severity a finding must have before a remediation PR is opened.
    One of: critical | high | medium | low | info. Default 'high' matches the
    legacy behavior where only high/critical received PRs. Set to 'medium' to
    also get PRs for medium-severity findings, etc."""

    crew_pr_wait_for_ci: bool = False
    """FR-09 tier 2: after opening a PR, poll CI until terminal; record pr_ci_status."""

    crew_pr_auto_merge_when_green: bool = False
    """FR-09 tier 3: when CI goes green, merge (requires project.auto_merge_enabled + infra opt-in)."""

    stages_parallel: bool = True
    """P-03: Run independent scanner stages concurrently (Syft ∥ Trivy FS; GHSA ∥ reachability)."""

    uploaded_sbom_path: str | None = None
    """Tier 2 #10: server-side filesystem path to an uploaded CycloneDX
    or SPDX JSON file. When set, the worker skips clone + Syft + Trivy
    and uses this file as the SBOM directly. The pipeline still runs
    transitive OSV (forced on), GHSA enrichment, and risk scoring."""

    @model_validator(mode="after")
    def _depth_order(self) -> ScanPipeline:
        if self.transitive_min_depth > self.transitive_max_depth:
            raise ValueError("transitive_min_depth cannot exceed transitive_max_depth")
        return self

    @model_validator(mode="after")
    def _pr_min_severity_valid(self) -> ScanPipeline:
        if self.crew_pr_min_severity.strip().lower() not in (
            "critical",
            "high",
            "medium",
            "low",
            "info",
        ):
            raise ValueError(
                "crew_pr_min_severity must be one of: critical, high, medium, low, info"
            )
        return self

    def to_mongo_dict(self) -> dict[str, Any]:
        return self.model_dump()


def parse_pipeline(raw: Any) -> ScanPipeline:
    """Coerce Mongo / JSON dict to ScanPipeline with defaults for missing keys."""
    if raw is None:
        return ScanPipeline()
    if isinstance(raw, ScanPipeline):
        return raw
    if not isinstance(raw, dict):
        return ScanPipeline()
    # Ignore unknown keys for forward compatibility
    allowed = set(ScanPipeline.model_fields.keys())
    data = {k: v for k, v in raw.items() if k in allowed}
    return ScanPipeline(**data)


def validate_pipeline_for_trigger(p: ScanPipeline) -> None:
    """Raise ValueError with user-facing message if options are inconsistent."""
    if not (p.syft_enabled or p.trivy_fs_enabled):
        raise ValueError("Enable at least one of: Syft or Trivy filesystem scan.")
    if p.transitive_enabled:
        if not (p.syft_enabled or p.trivy_fs_enabled):
            raise ValueError("Nested OSV needs Syft and/or Trivy to build a dependency graph.")
        if p.transitive_min_depth > p.transitive_max_depth:
            raise ValueError("Invalid transitive depth range.")

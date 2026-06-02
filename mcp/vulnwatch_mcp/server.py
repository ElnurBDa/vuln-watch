"""FastMCP server exposing every VulnWatch API endpoint as an authenticated tool.

Tools mirror the REST surface defined in `backend/app/*/router.py`. Each tool
calls the real API via a shared `VulnWatchClient` that auto-logs-in against
`/api/auth/login` using the seeded admin credentials from the project `.env`.
"""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP

from .client import get_client

mcp = FastMCP("vulnwatch")


# ---------------------------------------------------------------------------
# Health / auth (current user)
# ---------------------------------------------------------------------------


@mcp.tool()
async def health() -> dict:
    """GET /api/health — ping Mongo + Redis through the backend."""
    c = await get_client()
    return await c.request("GET", "/api/health", auth=False)


@mcp.tool()
async def whoami() -> dict:
    """GET /api/auth/me — identity of the MCP-authenticated user."""
    c = await get_client()
    return await c.request("GET", "/api/auth/me")


@mcp.tool()
async def update_me(full_name: str | None = None, password: str | None = None) -> dict:
    """PUT /api/auth/me — update the MCP user's own profile."""
    c = await get_client()
    body: dict[str, Any] = {}
    if full_name is not None:
        body["full_name"] = full_name
    if password is not None:
        body["password"] = password
    return await c.request("PUT", "/api/auth/me", json=body)


@mcp.tool()
async def register_user(
    email: str, password: str, full_name: str, role: str = "analyst"
) -> dict:
    """POST /api/auth/register — admin-only: create a user (role: admin|analyst|viewer)."""
    c = await get_client()
    return await c.request(
        "POST",
        "/api/auth/register",
        json={"email": email, "password": password, "full_name": full_name, "role": role},
    )


# ---------------------------------------------------------------------------
# Users (admin)
# ---------------------------------------------------------------------------


@mcp.tool()
async def users_list(skip: int = 0, limit: int = 100) -> dict:
    """GET /api/users/ — admin: paginated user list."""
    c = await get_client()
    return await c.request("GET", "/api/users/", params={"skip": skip, "limit": limit})


@mcp.tool()
async def users_create(
    email: str, password: str, full_name: str, role: str = "analyst"
) -> dict:
    """POST /api/users/ — admin: create a user."""
    c = await get_client()
    return await c.request(
        "POST",
        "/api/users/",
        json={"email": email, "password": password, "full_name": full_name, "role": role},
    )


@mcp.tool()
async def users_patch(
    user_id: str,
    full_name: str | None = None,
    role: str | None = None,
    is_active: bool | None = None,
    password: str | None = None,
) -> dict:
    """PATCH /api/users/{id} — admin: partial update of a user."""
    c = await get_client()
    body: dict[str, Any] = {}
    if full_name is not None:
        body["full_name"] = full_name
    if role is not None:
        body["role"] = role
    if is_active is not None:
        body["is_active"] = is_active
    if password is not None:
        body["password"] = password
    return await c.request("PATCH", f"/api/users/{user_id}", json=body)


# ---------------------------------------------------------------------------
# Projects
# ---------------------------------------------------------------------------


@mcp.tool()
async def projects_list() -> list[dict]:
    """GET /api/projects/ — list all projects."""
    c = await get_client()
    return await c.request("GET", "/api/projects/")


@mcp.tool()
async def projects_get(project_id: str) -> dict:
    """GET /api/projects/{id}."""
    c = await get_client()
    return await c.request("GET", f"/api/projects/{project_id}")


@mcp.tool()
async def projects_create(
    name: str,
    repo_url: str,
    description: str = "",
    github_token: str | None = None,
    scan_interval_hours: int | None = None,
    auto_merge_enabled: bool | None = None,
    auto_merge_agent_enabled: bool | None = None,
    min_pr_severity: str | None = None,
    triage_sla_seconds: int | None = None,
    sbom_sla_seconds: int | None = None,
) -> dict:
    """POST /api/projects/ — create a single project.

    Optional fields:
    - scan_interval_hours: set >0 to auto-trigger scans on a cadence
    - auto_merge_enabled: per-project CI-gated auto-merge opt-in
    - auto_merge_agent_enabled: per-project toggle for the auto-merge-agent
      cron (periodically merges every open VulnWatch PR)
    - min_pr_severity: per-project minimum severity that receives a
      remediation PR (critical|high|medium|low|info)
    - triage_sla_seconds / sbom_sla_seconds: per-project SLA overrides
    """
    c = await get_client()
    body: dict[str, Any] = {"name": name, "repo_url": repo_url, "description": description}
    if github_token:
        body["github_token"] = github_token
    if scan_interval_hours is not None:
        body["scan_interval_hours"] = scan_interval_hours
    if auto_merge_enabled is not None:
        body["auto_merge_enabled"] = auto_merge_enabled
    if auto_merge_agent_enabled is not None:
        body["auto_merge_agent_enabled"] = auto_merge_agent_enabled
    if min_pr_severity is not None:
        body["min_pr_severity"] = min_pr_severity
    if triage_sla_seconds is not None:
        body["triage_sla_seconds"] = triage_sla_seconds
    if sbom_sla_seconds is not None:
        body["sbom_sla_seconds"] = sbom_sla_seconds
    return await c.request("POST", "/api/projects/", json=body)


@mcp.tool()
async def projects_update(
    project_id: str,
    name: str | None = None,
    description: str | None = None,
    repo_url: str | None = None,
    github_token: str | None = None,
    scan_interval_hours: int | None = None,
    auto_merge_enabled: bool | None = None,
    auto_merge_agent_enabled: bool | None = None,
    min_pr_severity: str | None = None,
    triage_sla_seconds: int | None = None,
    sbom_sla_seconds: int | None = None,
) -> dict:
    """PUT /api/projects/{id} — partial update.

    For schedule / SLA overrides: pass 0 to clear, a positive integer to set,
    null/omitted to leave unchanged. For min_pr_severity, pass "" to clear the
    override, a valid severity string to set, omit to leave unchanged.
    """
    c = await get_client()
    body: dict[str, Any] = {}
    if name is not None:
        body["name"] = name
    if description is not None:
        body["description"] = description
    if repo_url is not None:
        body["repo_url"] = repo_url
    if github_token is not None:
        body["github_token"] = github_token
    if scan_interval_hours is not None:
        body["scan_interval_hours"] = scan_interval_hours
    if auto_merge_enabled is not None:
        body["auto_merge_enabled"] = auto_merge_enabled
    if auto_merge_agent_enabled is not None:
        body["auto_merge_agent_enabled"] = auto_merge_agent_enabled
    if min_pr_severity is not None:
        body["min_pr_severity"] = min_pr_severity
    if triage_sla_seconds is not None:
        body["triage_sla_seconds"] = triage_sla_seconds
    if sbom_sla_seconds is not None:
        body["sbom_sla_seconds"] = sbom_sla_seconds
    return await c.request("PUT", f"/api/projects/{project_id}", json=body)


@mcp.tool()
async def projects_delete(project_id: str) -> dict:
    """DELETE /api/projects/{id} — admin only."""
    c = await get_client()
    return await c.request("DELETE", f"/api/projects/{project_id}")


@mcp.tool()
async def projects_bulk_create(projects: list[dict]) -> list[dict]:
    """POST /api/projects/bulk — each item: {name, repo_url, description?, github_token?}."""
    c = await get_client()
    return await c.request("POST", "/api/projects/bulk", json={"projects": projects})


@mcp.tool()
async def projects_bulk_create_csv(csv_text: str) -> list[dict]:
    """POST /api/projects/bulk-csv — raw CSV (see OPERATIONS.md for column aliases)."""
    c = await get_client()
    return await c.request("POST", "/api/projects/bulk-csv", json={"csv_text": csv_text})


@mcp.tool()
async def projects_list_scans(project_id: str) -> list[dict]:
    """GET /api/projects/{id}/scans — scan history for a project."""
    c = await get_client()
    return await c.request("GET", f"/api/projects/{project_id}/scans")


@mcp.tool()
async def projects_auto_merger(project_id: str) -> dict:
    """GET /api/projects/{id}/auto-merger — per-project Auto-Merger agent history.

    Returns the merged / open VulnWatch PRs for this project plus recent audit
    events (auto-merge attempts, conflict closures, sibling follow-throughs).
    Used by the ProjectDetail page's Auto-Merger panel."""
    c = await get_client()
    return await c.request("GET", f"/api/projects/{project_id}/auto-merger")


def _pipeline_body(
    syft_enabled: bool | None,
    trivy_fs_enabled: bool | None,
    full_git_clone: bool | None,
    transitive_enabled: bool | None,
    transitive_min_depth: int | None,
    transitive_max_depth: int | None,
    max_transitive_nodes: int | None,
    crew_enabled: bool | None,
    crew_include_nested_findings: bool | None,
    crew_pr_enabled: bool | None,
    spdx_enabled: bool | None = None,
    reachability_enabled: bool | None = None,
    crew_pr_wait_for_ci: bool | None = None,
    crew_pr_auto_merge_when_green: bool | None = None,
    stages_parallel: bool | None = None,
    crew_pr_min_severity: str | None = None,
    trivy_iac_enabled: bool | None = None,
    trivy_secret_enabled: bool | None = None,
    trivy_image_enabled: bool | None = None,
    trivy_image_max_refs: int | None = None,
    typosquat_enabled: bool | None = None,
) -> dict[str, Any] | None:
    pipeline: dict[str, Any] = {}
    if syft_enabled is not None:
        pipeline["syft_enabled"] = syft_enabled
    if trivy_fs_enabled is not None:
        pipeline["trivy_fs_enabled"] = trivy_fs_enabled
    if full_git_clone is not None:
        pipeline["full_git_clone"] = full_git_clone
    if transitive_enabled is not None:
        pipeline["transitive_enabled"] = transitive_enabled
    if transitive_min_depth is not None:
        pipeline["transitive_min_depth"] = transitive_min_depth
    if transitive_max_depth is not None:
        pipeline["transitive_max_depth"] = transitive_max_depth
    if max_transitive_nodes is not None:
        pipeline["max_transitive_nodes"] = max_transitive_nodes
    if crew_enabled is not None:
        pipeline["crew_enabled"] = crew_enabled
    if crew_include_nested_findings is not None:
        pipeline["crew_include_nested_findings"] = crew_include_nested_findings
    if crew_pr_enabled is not None:
        pipeline["crew_pr_enabled"] = crew_pr_enabled
    # New flags (FR-01 / FR-06 / FR-09 / NFR P-03).
    if spdx_enabled is not None:
        pipeline["spdx_enabled"] = spdx_enabled
    if reachability_enabled is not None:
        pipeline["reachability_enabled"] = reachability_enabled
    if crew_pr_wait_for_ci is not None:
        pipeline["crew_pr_wait_for_ci"] = crew_pr_wait_for_ci
    if crew_pr_auto_merge_when_green is not None:
        pipeline["crew_pr_auto_merge_when_green"] = crew_pr_auto_merge_when_green
    if stages_parallel is not None:
        pipeline["stages_parallel"] = stages_parallel
    if crew_pr_min_severity is not None:
        pipeline["crew_pr_min_severity"] = crew_pr_min_severity
    if trivy_iac_enabled is not None:
        pipeline["trivy_iac_enabled"] = trivy_iac_enabled
    if trivy_secret_enabled is not None:
        pipeline["trivy_secret_enabled"] = trivy_secret_enabled
    if trivy_image_enabled is not None:
        pipeline["trivy_image_enabled"] = trivy_image_enabled
    if trivy_image_max_refs is not None:
        pipeline["trivy_image_max_refs"] = trivy_image_max_refs
    if typosquat_enabled is not None:
        pipeline["typosquat_enabled"] = typosquat_enabled
    return pipeline or None


@mcp.tool()
async def projects_trigger_scan(
    project_id: str,
    syft_enabled: bool | None = None,
    trivy_fs_enabled: bool | None = None,
    full_git_clone: bool | None = None,
    transitive_enabled: bool | None = None,
    transitive_min_depth: int | None = None,
    transitive_max_depth: int | None = None,
    max_transitive_nodes: int | None = None,
    crew_enabled: bool | None = None,
    crew_include_nested_findings: bool | None = None,
    crew_pr_enabled: bool | None = None,
    spdx_enabled: bool | None = None,
    reachability_enabled: bool | None = None,
    crew_pr_wait_for_ci: bool | None = None,
    crew_pr_auto_merge_when_green: bool | None = None,
    stages_parallel: bool | None = None,
    crew_pr_min_severity: str | None = None,
    trivy_iac_enabled: bool | None = None,
    trivy_secret_enabled: bool | None = None,
    trivy_image_enabled: bool | None = None,
    trivy_image_max_refs: int | None = None,
    typosquat_enabled: bool | None = None,
) -> dict:
    """POST /api/projects/{id}/scan — queue a scan with optional pipeline overrides.

    Flags:
    - spdx_enabled: emit SPDX-JSON alongside CycloneDX in a single Syft pass.
    - reachability_enabled: lightweight import-grep reachability.
    - crew_pr_wait_for_ci: poll CI on opened PRs, record pr_ci_status.
    - crew_pr_auto_merge_when_green: on CI green, auto-merge (all three flags must
      be true — global setting + project.auto_merge_enabled + this).
    - stages_parallel: run GHSA ∥ reachability concurrently (default true).
    - crew_pr_min_severity: minimum severity that receives a PR — one of
      critical | high | medium | low | info. Default 'high'. Findings below
      this are skipped for PR automation (remediation text still written).
    - trivy_iac_enabled: Tier 1 #2 — Terraform / k8s / Dockerfile misconfig pass.
    - trivy_secret_enabled: Tier 1 #2 — committed credentials / API-key pass.
    - trivy_image_enabled: container-image scanning of any referenced images.
    - trivy_image_max_refs: cap on image refs scanned per scan (default 8).
    - typosquat_enabled: Damerau-Levenshtein typosquat heuristic against the
      curated POPULAR list.
    """
    c = await get_client()
    pipeline = _pipeline_body(
        syft_enabled,
        trivy_fs_enabled,
        full_git_clone,
        transitive_enabled,
        transitive_min_depth,
        transitive_max_depth,
        max_transitive_nodes,
        crew_enabled,
        crew_include_nested_findings,
        crew_pr_enabled,
        spdx_enabled=spdx_enabled,
        reachability_enabled=reachability_enabled,
        crew_pr_wait_for_ci=crew_pr_wait_for_ci,
        crew_pr_auto_merge_when_green=crew_pr_auto_merge_when_green,
        stages_parallel=stages_parallel,
        crew_pr_min_severity=crew_pr_min_severity,
        trivy_iac_enabled=trivy_iac_enabled,
        trivy_secret_enabled=trivy_secret_enabled,
        trivy_image_enabled=trivy_image_enabled,
        trivy_image_max_refs=trivy_image_max_refs,
        typosquat_enabled=typosquat_enabled,
    )
    body: dict[str, Any] = {}
    if pipeline:
        body["pipeline"] = pipeline
    return await c.request("POST", f"/api/projects/{project_id}/scan", json=body or None)


@mcp.tool()
async def projects_mass_scan(
    project_ids: list[str],
    sequential: bool | None = None,
    syft_enabled: bool | None = None,
    trivy_fs_enabled: bool | None = None,
    full_git_clone: bool | None = None,
    transitive_enabled: bool | None = None,
    transitive_min_depth: int | None = None,
    transitive_max_depth: int | None = None,
    max_transitive_nodes: int | None = None,
    crew_enabled: bool | None = None,
    crew_include_nested_findings: bool | None = None,
    crew_pr_enabled: bool | None = None,
    spdx_enabled: bool | None = None,
    reachability_enabled: bool | None = None,
    crew_pr_wait_for_ci: bool | None = None,
    crew_pr_auto_merge_when_green: bool | None = None,
    stages_parallel: bool | None = None,
) -> dict:
    """POST /api/projects/mass-scan — queue many scans (sequential=true ordered, false parallel).

    Supports the same extended pipeline flags as projects_trigger_scan.
    """
    c = await get_client()
    pipeline = _pipeline_body(
        syft_enabled,
        trivy_fs_enabled,
        full_git_clone,
        transitive_enabled,
        transitive_min_depth,
        transitive_max_depth,
        max_transitive_nodes,
        crew_enabled,
        crew_include_nested_findings,
        crew_pr_enabled,
        spdx_enabled=spdx_enabled,
        reachability_enabled=reachability_enabled,
        crew_pr_wait_for_ci=crew_pr_wait_for_ci,
        crew_pr_auto_merge_when_green=crew_pr_auto_merge_when_green,
        stages_parallel=stages_parallel,
    )
    body: dict[str, Any] = {"project_ids": project_ids}
    if sequential is not None:
        body["sequential"] = sequential
    if pipeline:
        body["pipeline"] = pipeline
    return await c.request("POST", "/api/projects/mass-scan", json=body)


# ---------------------------------------------------------------------------
# Scans
# ---------------------------------------------------------------------------


@mcp.tool()
async def scans_get(scan_id: str) -> dict:
    """GET /api/scans/{id} — full scan detail including agent_log."""
    c = await get_client()
    return await c.request("GET", f"/api/scans/{scan_id}")


@mcp.tool()
async def scans_cancel(scan_id: str, force: bool = False) -> dict:
    """POST /api/scans/{id}/cancel — cooperative cancel by default.

    `force=True` flips status to cancelled immediately and the worker SIGKILLs
    the active subprocess (git/Syft/Trivy) — no checkpoint wait.
    """
    c = await get_client()
    return await c.request(
        "POST",
        f"/api/scans/{scan_id}/cancel",
        params={"force": "true"} if force else None,
    )


@mcp.tool()
async def scans_summary(scan_id: str) -> dict:
    """GET /api/scans/{id}/summary — CrewAI agent summary (if present)."""
    c = await get_client()
    return await c.request("GET", f"/api/scans/{scan_id}/summary")


@mcp.tool()
async def scans_agents(scan_id: str) -> dict:
    """GET /api/scans/{id}/agents — structured crew activity.

    Returns per-role steps (scanner → classifier → policy → remediation) with
    status, duration, output excerpts, plus counters for findings enriched,
    reachability decisions, policy decisions, PRs opened / merged."""
    c = await get_client()
    return await c.request("GET", f"/api/scans/{scan_id}/agents")


@mcp.tool()
async def scans_components(scan_id: str, skip: int = 0, limit: int = 50) -> dict:
    """GET /api/scans/{id}/components — paginated SBOM components."""
    c = await get_client()
    return await c.request(
        "GET", f"/api/scans/{scan_id}/components", params={"skip": skip, "limit": limit}
    )


@mcp.tool()
async def scans_findings(
    scan_id: str,
    skip: int = 0,
    limit: int = 50,
    severity: str | None = None,
    status: str | None = None,
    scope: str | None = None,
) -> dict:
    """GET /api/scans/{id}/findings — paginated scan findings. scope: direct|nested|all."""
    c = await get_client()
    return await c.request(
        "GET",
        f"/api/scans/{scan_id}/findings",
        params={
            "skip": skip,
            "limit": limit,
            "severity": severity,
            "status": status,
            "scope": scope,
        },
    )


@mcp.tool()
async def scans_log(scan_id: str) -> dict:
    """Snapshot the scan's agent_log (polls /api/scans/{id} — avoids SSE for tool use)."""
    c = await get_client()
    doc = await c.request("GET", f"/api/scans/{scan_id}")
    return {
        "status": doc.get("status"),
        "cancel_requested": doc.get("cancel_requested"),
        "agent_log": doc.get("agent_log") or [],
    }


# ---------------------------------------------------------------------------
# Findings (global)
# ---------------------------------------------------------------------------


@mcp.tool()
async def findings_list(
    skip: int = 0,
    limit: int = 50,
    severity: str | None = None,
    status: str | None = None,
    scan_id: str | None = None,
    project_id: str | None = None,
    scope: str | None = None,
) -> dict:
    """GET /api/findings/ — global deduped findings (filter by severity/status/scan/project/scope)."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/findings/",
        params={
            "skip": skip,
            "limit": limit,
            "severity": severity,
            "status": status,
            "scan_id": scan_id,
            "project_id": project_id,
            "scope": scope,
        },
    )


@mcp.tool()
async def findings_get(finding_id: str) -> dict:
    """GET /api/findings/{id} — full finding detail."""
    c = await get_client()
    return await c.request("GET", f"/api/findings/{finding_id}")


@mcp.tool()
async def findings_update_status(finding_id: str, status: str) -> dict:
    """PUT /api/findings/{id}/status — open|triaged|resolved|false_positive|accepted_risk etc."""
    c = await get_client()
    return await c.request(
        "PUT", f"/api/findings/{finding_id}/status", json={"status": status}
    )


@mcp.tool()
async def findings_add_note(finding_id: str, text: str) -> dict:
    """POST /api/findings/{id}/notes — append a note authored by the MCP user."""
    c = await get_client()
    return await c.request(
        "POST", f"/api/findings/{finding_id}/notes", json={"text": text}
    )


@mcp.tool()
async def findings_assign(finding_id: str, assigned_to: str | None = None) -> dict:
    """PUT /api/findings/{id}/assign — user id or null to unassign."""
    c = await get_client()
    return await c.request(
        "PUT", f"/api/findings/{finding_id}/assign", json={"assigned_to": assigned_to}
    )


@mcp.tool()
async def findings_trigger_pr(finding_id: str) -> dict:
    """POST /api/findings/{id}/pr — kick off remediation PR (requires GitHub token).

    Refuses findings below the project's `min_pr_severity` (default 'high') — the
    response message will explain; no GitHub call is made in that case."""
    c = await get_client()
    return await c.request("POST", f"/api/findings/{finding_id}/pr")


@mcp.tool()
async def findings_refresh_pr_state(finding_id: str) -> dict:
    """POST /api/findings/{id}/refresh-pr-state — re-query GitHub for the PR's
    open/closed/merged state. Picks up external merges (user merged on GitHub)
    and closures without merge. Persists pr_state / pr_merged / pr_merged_at etc.
    Idempotent."""
    c = await get_client()
    return await c.request("POST", f"/api/findings/{finding_id}/refresh-pr-state")


@mcp.tool()
async def findings_consolidate_project(project_id: str) -> dict:
    """POST /api/findings/consolidate/{project_id} — admin: collapse duplicate
    findings that share (cve, package) into one master, merging triage fields
    (notes, PR, remediation, agent_summary). Returns {'removed': N}."""
    c = await get_client()
    return await c.request("POST", f"/api/findings/consolidate/{project_id}")


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


@mcp.tool()
async def policy_preview(scan_id: str) -> dict:
    """GET /api/policy/preview — dry-run matches for a scan, no writes."""
    c = await get_client()
    return await c.request("GET", "/api/policy/preview", params={"scan_id": scan_id})


@mcp.tool()
async def policy_list_rules() -> list[dict]:
    """GET /api/policy/rules — admin."""
    c = await get_client()
    return await c.request("GET", "/api/policy/rules")


@mcp.tool()
async def policy_create_rule(
    name: str,
    rule_type: str,
    config: dict,
    description: str = "",
    is_active: bool = True,
) -> dict:
    """POST /api/policy/rules — admin. rule_type examples: severity_threshold."""
    c = await get_client()
    return await c.request(
        "POST",
        "/api/policy/rules",
        json={
            "name": name,
            "description": description,
            "rule_type": rule_type,
            "config": config,
            "is_active": is_active,
        },
    )


@mcp.tool()
async def policy_update_rule(
    rule_id: str,
    name: str | None = None,
    description: str | None = None,
    rule_type: str | None = None,
    config: dict | None = None,
    is_active: bool | None = None,
) -> dict:
    """PUT /api/policy/rules/{id} — admin."""
    c = await get_client()
    body: dict[str, Any] = {}
    if name is not None:
        body["name"] = name
    if description is not None:
        body["description"] = description
    if rule_type is not None:
        body["rule_type"] = rule_type
    if config is not None:
        body["config"] = config
    if is_active is not None:
        body["is_active"] = is_active
    return await c.request("PUT", f"/api/policy/rules/{rule_id}", json=body)


@mcp.tool()
async def policy_delete_rule(rule_id: str) -> dict:
    """DELETE /api/policy/rules/{id} — admin."""
    c = await get_client()
    return await c.request("DELETE", f"/api/policy/rules/{rule_id}")


@mcp.tool()
async def policy_toggle_rule(rule_id: str, is_active: bool | None = None) -> dict:
    """POST /api/policy/rules/{id}/toggle — admin. Omit is_active to flip."""
    c = await get_client()
    body: dict[str, Any] = {}
    if is_active is not None:
        body["is_active"] = is_active
    return await c.request("POST", f"/api/policy/rules/{rule_id}/toggle", json=body)


# ---------------------------------------------------------------------------
# Dashboard / Jobs / Research
# ---------------------------------------------------------------------------


@mcp.tool()
async def dashboard_stats() -> dict:
    """GET /api/dashboard/stats."""
    c = await get_client()
    return await c.request("GET", "/api/dashboard/stats")


@mcp.tool()
async def dashboard_recent(limit: int = 10) -> dict:
    """GET /api/dashboard/recent — recent findings (1–50)."""
    c = await get_client()
    return await c.request("GET", "/api/dashboard/recent", params={"limit": limit})


@mcp.tool()
async def dashboard_trend(days: int = 14) -> dict:
    """GET /api/dashboard/trend — daily findings histogram (1–90 days)."""
    c = await get_client()
    return await c.request("GET", "/api/dashboard/trend", params={"days": days})


@mcp.tool()
async def jobs_queue(limit: int = 25) -> dict:
    """GET /api/jobs/queue — ARQ queue summary."""
    c = await get_client()
    return await c.request("GET", "/api/jobs/queue", params={"limit": limit})


@mcp.tool()
async def research_summary(as_csv: bool = False) -> Any:
    """GET /api/research/summary — JSON by default; as_csv=true returns raw CSV text."""
    c = await get_client()
    if as_csv:
        return await c.request(
            "GET", "/api/research/summary", params={"format": "csv"}, raw=True
        )
    return await c.request("GET", "/api/research/summary")


# ---------------------------------------------------------------------------
# Settings — LLM
# ---------------------------------------------------------------------------


@mcp.tool()
async def settings_llm_get() -> dict:
    """GET /api/settings/llm — admin: current LLM configuration."""
    c = await get_client()
    return await c.request("GET", "/api/settings/llm")


@mcp.tool()
async def settings_llm_put(body: dict) -> dict:
    """PUT /api/settings/llm — admin: replace LLM settings (see LLMSettingsPutBody)."""
    c = await get_client()
    return await c.request("PUT", "/api/settings/llm", json=body)


@mcp.tool()
async def settings_llm_reset() -> dict:
    """POST /api/settings/llm/reset — admin: restore defaults from env."""
    c = await get_client()
    return await c.request("POST", "/api/settings/llm/reset")


@mcp.tool()
async def settings_github_test() -> dict:
    """POST /api/settings/github/test — admin: verify GitHub app token."""
    c = await get_client()
    return await c.request("POST", "/api/settings/github/test")


# ---------------------------------------------------------------------------
# Settings — Crew agent prompts
# ---------------------------------------------------------------------------


@mcp.tool()
async def settings_agents_get() -> dict:
    """GET /api/settings/agents — admin: Crew agent prompt overrides (if any)."""
    c = await get_client()
    return await c.request("GET", "/api/settings/agents")


@mcp.tool()
async def settings_agents_put(body: dict) -> dict:
    """PUT /api/settings/agents — admin: set Crew agent prompt overrides."""
    c = await get_client()
    return await c.request("PUT", "/api/settings/agents", json=body)


@mcp.tool()
async def settings_agents_reset() -> dict:
    """POST /api/settings/agents/reset — admin: clear overrides, restore defaults."""
    c = await get_client()
    return await c.request("POST", "/api/settings/agents/reset")


# ---------------------------------------------------------------------------
# Internal diagnostics (X-Internal-Key, no JWT)
# ---------------------------------------------------------------------------


@mcp.tool()
async def internal_scan_diagnostics(scan_id: str) -> dict:
    """GET /api/internal/diagnostics/scan/{id} — requires INTERNAL_RESEARCH_API_KEY in env."""
    c = await get_client()
    return await c.internal_request(
        "GET", f"/api/internal/diagnostics/scan/{scan_id}"
    )


# ---------------------------------------------------------------------------
# Project-scope exports (Tier 1 #3 + Tier 2 #5/7/10)
# ---------------------------------------------------------------------------


@mcp.tool()
async def projects_vex_export(
    project_id: str,
    fmt: str = "openvex",
    include_under_investigation: bool = False,
) -> Any:
    """GET /api/projects/{id}/vex — VEX (OpenVEX / CycloneDX-VEX / CSAF).

    `fmt` is one of `openvex`, `cyclonedx`, `csaf`.
    """
    c = await get_client()
    return await c.request(
        "GET",
        f"/api/projects/{project_id}/vex",
        params={
            "format": fmt,
            "include_under_investigation": include_under_investigation,
        },
    )


@mcp.tool()
async def projects_sbom_upload(
    project_id: str,
    sbom_filename: str,
    sbom_text: str,
    content_type: str = "application/json",
) -> dict:
    """POST /api/projects/{id}/sbom — upload a CycloneDX or SPDX-JSON
    SBOM (Tier 2 #10). Provide the file as text via `sbom_text`; the
    backend skips clone + Syft + Trivy and parses the upload directly.
    """
    c = await get_client()
    return await c.upload(
        f"/api/projects/{project_id}/sbom",
        field="file",
        filename=sbom_filename,
        content=sbom_text.encode("utf-8"),
        content_type=content_type,
    )


@mcp.tool()
async def projects_tokens_list(project_id: str) -> dict:
    """GET /api/projects/{id}/tokens — list project tokens (no secrets)."""
    c = await get_client()
    return await c.request("GET", f"/api/projects/{project_id}/tokens")


@mcp.tool()
async def projects_tokens_mint(
    project_id: str,
    name: str,
    expires_in_days: int | None = None,
) -> dict:
    """POST /api/projects/{id}/tokens — mint a project token. Plain
    secret is in the response and shown only ONCE."""
    body: dict[str, Any] = {"name": name}
    if expires_in_days is not None:
        body["expires_in_days"] = expires_in_days
    c = await get_client()
    return await c.request("POST", f"/api/projects/{project_id}/tokens", json=body)


@mcp.tool()
async def projects_tokens_revoke(project_id: str, token_id: str) -> dict:
    """DELETE /api/projects/{id}/tokens/{token_id}."""
    c = await get_client()
    return await c.request(
        "DELETE", f"/api/projects/{project_id}/tokens/{token_id}"
    )


@mcp.tool()
async def scans_sarif(scan_id: str) -> Any:
    """GET /api/scans/{id}/sarif — SARIF 2.1.0 export (Tier 2 #7)."""
    c = await get_client()
    return await c.request("GET", f"/api/scans/{scan_id}/sarif")


@mcp.tool()
async def scans_policy_verdict(
    scan_id: str,
    min_severity: str | None = None,
    min_risk_score: float | None = None,
    block_on_kev: bool | None = None,
) -> dict:
    """GET /api/scans/{id}/policy-verdict — push-mode CI gate verdict
    (Tier 2 #5). Returns `{blocked, blocking_findings, summary, gates}`."""
    c = await get_client()
    return await c.request(
        "GET",
        f"/api/scans/{scan_id}/policy-verdict",
        params={
            "min_severity": min_severity,
            "min_risk_score": min_risk_score,
            "block_on_kev": block_on_kev,
        },
    )


# ---------------------------------------------------------------------------
# Audit log (admin only)
# ---------------------------------------------------------------------------


@mcp.tool()
async def audit_events(
    skip: int = 0,
    limit: int = 50,
    actor_type: str | None = None,
    target_type: str | None = None,
    target_id: str | None = None,
    action: str | None = None,
    since: str | None = None,
) -> dict:
    """GET /api/audit/events — append-only audit-event stream (admin only)."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/audit/events",
        params={
            "skip": skip,
            "limit": limit,
            "actor_type": actor_type,
            "target_type": target_type,
            "target_id": target_id,
            "action": action,
            "since": since,
        },
    )


# ---------------------------------------------------------------------------
# Webhooks (Tier 2 #6)
# ---------------------------------------------------------------------------


@mcp.tool()
async def webhooks_list() -> Any:
    """GET /api/webhooks/ — workspace-wide event subscriptions."""
    c = await get_client()
    return await c.request("GET", "/api/webhooks/")


@mcp.tool()
async def webhooks_create(
    name: str,
    url: str,
    actions: list[str],
    fmt: str = "generic",
) -> dict:
    """POST /api/webhooks/ — create a workspace-wide subscription. Secret
    is returned ONCE."""
    c = await get_client()
    return await c.request(
        "POST",
        "/api/webhooks/",
        json={"name": name, "url": url, "actions": actions, "format": fmt},
    )


@mcp.tool()
async def webhooks_list_by_project(project_id: str) -> Any:
    """GET /api/webhooks/by-project/{project_id}."""
    c = await get_client()
    return await c.request("GET", f"/api/webhooks/by-project/{project_id}")


@mcp.tool()
async def webhooks_create_by_project(
    project_id: str,
    name: str,
    url: str,
    actions: list[str],
    fmt: str = "generic",
) -> dict:
    """POST /api/webhooks/by-project/{project_id}."""
    c = await get_client()
    return await c.request(
        "POST",
        f"/api/webhooks/by-project/{project_id}",
        json={"name": name, "url": url, "actions": actions, "format": fmt},
    )


@mcp.tool()
async def webhooks_patch(
    webhook_id: str,
    name: str | None = None,
    url: str | None = None,
    actions: list[str] | None = None,
    fmt: str | None = None,
    is_active: bool | None = None,
) -> dict:
    """PATCH /api/webhooks/{id}."""
    body = {
        "name": name,
        "url": url,
        "actions": actions,
        "format": fmt,
        "is_active": is_active,
    }
    body = {k: v for k, v in body.items() if v is not None}
    c = await get_client()
    return await c.request("PATCH", f"/api/webhooks/{webhook_id}", json=body)


@mcp.tool()
async def webhooks_delete(webhook_id: str) -> dict:
    """DELETE /api/webhooks/{id}."""
    c = await get_client()
    return await c.request("DELETE", f"/api/webhooks/{webhook_id}")


# ---------------------------------------------------------------------------
# Issue trackers (Tier 2 #9)
# ---------------------------------------------------------------------------


@mcp.tool()
async def issue_trackers_list() -> Any:
    """GET /api/issue-trackers — GitHub / Jira / Linear integrations."""
    c = await get_client()
    return await c.request("GET", "/api/issue-trackers")


@mcp.tool()
async def issue_trackers_create(
    provider: str,
    name: str,
    base_url: str,
    auth_token: str,
    on_actions: list[str],
    auth_email: str | None = None,
    project_key: str | None = None,
    repo: str | None = None,
    is_active: bool = True,
) -> dict:
    """POST /api/issue-trackers. `provider` is `github`, `jira`, or `linear`.
    Jira requires `auth_email`. Token is encrypted at rest."""
    body = {
        "provider": provider,
        "name": name,
        "base_url": base_url,
        "auth_token": auth_token,
        "on_actions": on_actions,
        "is_active": is_active,
    }
    if auth_email:
        body["auth_email"] = auth_email
    if project_key:
        body["project_key"] = project_key
    if repo:
        body["repo"] = repo
    c = await get_client()
    return await c.request("POST", "/api/issue-trackers", json=body)


@mcp.tool()
async def issue_trackers_patch(
    tracker_id: str,
    body: dict,
) -> dict:
    """PATCH /api/issue-trackers/{id} — pass any subset of mutable fields."""
    c = await get_client()
    return await c.request("PATCH", f"/api/issue-trackers/{tracker_id}", json=body)


@mcp.tool()
async def issue_trackers_delete(tracker_id: str) -> dict:
    """DELETE /api/issue-trackers/{id}."""
    c = await get_client()
    return await c.request("DELETE", f"/api/issue-trackers/{tracker_id}")


# ---------------------------------------------------------------------------
# Compliance (Tier 3 #14 + Track H1/H2)
# ---------------------------------------------------------------------------


@mcp.tool()
async def compliance_frameworks() -> Any:
    """GET /api/compliance/frameworks."""
    c = await get_client()
    return await c.request("GET", "/api/compliance/frameworks")


@mcp.tool()
async def compliance_report(
    framework: str, project_id: str | None = None
) -> dict:
    """GET /api/compliance/{framework} — coverage report (JSON)."""
    c = await get_client()
    return await c.request(
        "GET", f"/api/compliance/{framework}", params={"project_id": project_id}
    )


@mcp.tool()
async def compliance_gap_audit() -> dict:
    """GET /api/compliance/gap-audit — Track H1 mapping defensibility view."""
    c = await get_client()
    return await c.request("GET", "/api/compliance/gap-audit")


@mcp.tool()
async def compliance_trajectory(
    framework: str, project_id: str | None = None, days: int = 90
) -> dict:
    """GET /api/compliance/trajectory/{framework} — Track H2
    longitudinal coverage time series."""
    c = await get_client()
    return await c.request(
        "GET",
        f"/api/compliance/trajectory/{framework}",
        params={"project_id": project_id, "days": days},
    )


@mcp.tool()
async def compliance_trajectory_snapshot_now() -> dict:
    """POST /api/compliance/trajectory/snapshot-now — admin only."""
    c = await get_client()
    return await c.request("POST", "/api/compliance/trajectory/snapshot-now")


# ---------------------------------------------------------------------------
# Reports (Tier 4 #18)
# ---------------------------------------------------------------------------


@mcp.tool()
async def reports_executive(
    period: str = "weekly", project_id: str | None = None
) -> dict:
    """GET /api/reports/executive — `period` is `weekly` or `monthly`."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/reports/executive",
        params={"period": period, "project_id": project_id},
    )


@mcp.tool()
async def reports_list(limit: int = 25) -> Any:
    """GET /api/reports/list — recent persisted executive reports."""
    c = await get_client()
    return await c.request("GET", "/api/reports/list", params={"limit": limit})


@mcp.tool()
async def reports_get(report_id: str) -> dict:
    """GET /api/reports/{id} — fetch a persisted executive report."""
    c = await get_client()
    return await c.request("GET", f"/api/reports/{report_id}")


# ---------------------------------------------------------------------------
# Chat (Tier 4 #19)
# ---------------------------------------------------------------------------


@mcp.tool()
async def chat_ask(
    message: str,
    project_id: str | None = None,
    scan_id: str | None = None,
    scope: str = "all",
) -> dict:
    """POST /api/chat — scope-grounded chat-with-findings.
    `scope` is `direct | nested | all`."""
    body: dict[str, Any] = {"message": message, "scope": scope}
    if project_id:
        body["project_id"] = project_id
    if scan_id:
        body["scan_id"] = scan_id
    c = await get_client()
    return await c.request("POST", "/api/chat", json=body)


# ---------------------------------------------------------------------------
# VDP (Tier 5 #23 — admin triage)
# ---------------------------------------------------------------------------


@mcp.tool()
async def vdp_list() -> Any:
    """GET /api/vdp — admin/analyst: list VDP submissions."""
    c = await get_client()
    return await c.request("GET", "/api/vdp")


@mcp.tool()
async def vdp_get(report_id: str) -> dict:
    """GET /api/vdp/{id}."""
    c = await get_client()
    return await c.request("GET", f"/api/vdp/{report_id}")


@mcp.tool()
async def vdp_update_status(report_id: str, status: str) -> dict:
    """PATCH /api/vdp/{id}/status."""
    c = await get_client()
    return await c.request(
        "PATCH", f"/api/vdp/{report_id}/status", json={"status": status}
    )


@mcp.tool()
async def vdp_add_comment(report_id: str, text: str) -> dict:
    """POST /api/vdp/{id}/comments — admin response on a VDP thread."""
    c = await get_client()
    return await c.request(
        "POST", f"/api/vdp/{report_id}/comments", json={"text": text}
    )


# ---------------------------------------------------------------------------
# Research surface (Tracks A–G)
# ---------------------------------------------------------------------------


@mcp.tool()
async def research_risk_export(
    project_id: str | None = None,
    limit: int | None = None,
    as_csv: bool = False,
) -> Any:
    """GET /api/research/risk-export — Track A1."""
    c = await get_client()
    if as_csv:
        return await c.request(
            "GET",
            "/api/research/risk-export",
            params={"project_id": project_id, "limit": limit, "format": "csv"},
            raw=True,
        )
    return await c.request(
        "GET",
        "/api/research/risk-export",
        params={"project_id": project_id, "limit": limit},
    )


@mcp.tool()
async def research_risk_ablation(
    project_id: str | None = None, top_k: int = 50
) -> dict:
    """GET /api/research/risk-ablation — Track A2."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/research/risk-ablation",
        params={"project_id": project_id, "top_k": top_k},
    )


@mcp.tool()
async def research_risk_logreg(
    project_id: str | None = None,
    epochs: int = 400,
    lr: float = 0.1,
    l2: float = 0.01,
) -> dict:
    """GET /api/research/risk-logreg — Track A3."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/research/risk-logreg",
        params={"project_id": project_id, "epochs": epochs, "lr": lr, "l2": l2},
    )


@mcp.tool()
async def research_reachability_benchmark() -> dict:
    """GET /api/research/reachability-benchmark — Track B."""
    c = await get_client()
    return await c.request("GET", "/api/research/reachability-benchmark")


@mcp.tool()
async def research_reachability_followup(project_id: str | None = None) -> dict:
    """GET /api/research/reachability-followup — Track B."""
    c = await get_client()
    return await c.request(
        "GET", "/api/research/reachability-followup", params={"project_id": project_id}
    )


@mcp.tool()
async def research_typosquat_benchmark() -> dict:
    """GET /api/research/typosquat-benchmark — Track C."""
    c = await get_client()
    return await c.request("GET", "/api/research/typosquat-benchmark")


@mcp.tool()
async def research_agent_pr_success(project_id: str | None = None) -> dict:
    """GET /api/research/agent-pr-success — Track D2."""
    c = await get_client()
    return await c.request(
        "GET", "/api/research/agent-pr-success", params={"project_id": project_id}
    )


@mcp.tool()
async def research_agent_output_eval(
    project_id: str | None = None, limit: int | None = None
) -> dict:
    """GET /api/research/agent-output-eval — Track D1."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/research/agent-output-eval",
        params={"project_id": project_id, "limit": limit},
    )


@mcp.tool()
async def research_agent_broker_vs_inproc(project_id: str | None = None) -> dict:
    """GET /api/research/agent-broker-vs-inproc — Track D3."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/research/agent-broker-vs-inproc",
        params={"project_id": project_id},
    )


@mcp.tool()
async def research_chat_benchmark(top_k: int = 15) -> dict:
    """GET /api/research/chat-benchmark — Track E."""
    c = await get_client()
    return await c.request(
        "GET", "/api/research/chat-benchmark", params={"top_k": top_k}
    )


@mcp.tool()
async def research_sbom_reproducibility(project_id: str, max_scans: int = 30) -> dict:
    """GET /api/research/sbom-reproducibility — Track F1."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/research/sbom-reproducibility",
        params={"project_id": project_id, "max_scans": max_scans},
    )


@mcp.tool()
async def research_scanner_agreement(project_id: str | None = None) -> dict:
    """GET /api/research/scanner-agreement — Track F2."""
    c = await get_client()
    return await c.request(
        "GET", "/api/research/scanner-agreement", params={"project_id": project_id}
    )


@mcp.tool()
async def research_sbom_quality_validation(project_id: str | None = None) -> dict:
    """GET /api/research/sbom-quality-validation — Track F3."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/research/sbom-quality-validation",
        params={"project_id": project_id},
    )


@mcp.tool()
async def research_sla_breach_predictor(
    project_id: str | None = None, epochs: int = 400, lr: float = 0.1, l2: float = 0.01
) -> dict:
    """GET /api/research/sla-breach-predictor — Track G1."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/research/sla-breach-predictor",
        params={"project_id": project_id, "epochs": epochs, "lr": lr, "l2": l2},
    )


@mcp.tool()
async def research_dedupe_audit(
    project_id: str | None = None, candidate_limit: int = 50
) -> dict:
    """GET /api/research/dedupe-audit — Track G2."""
    c = await get_client()
    return await c.request(
        "GET",
        "/api/research/dedupe-audit",
        params={"project_id": project_id, "candidate_limit": candidate_limit},
    )


@mcp.tool()
async def research_corpus_reports_list(limit: int = 100) -> dict:
    """GET /api/research/corpus-reports — list."""
    c = await get_client()
    return await c.request(
        "GET", "/api/research/corpus-reports", params={"limit": limit}
    )


@mcp.tool()
async def research_corpus_reports_get(report_id: str) -> dict:
    """GET /api/research/corpus-reports/{id} — full report incl. figures."""
    c = await get_client()
    return await c.request("GET", f"/api/research/corpus-reports/{report_id}")


@mcp.tool()
async def research_corpus_reports_create(
    name: str, description: str | None = None
) -> dict:
    """POST /api/research/corpus-reports — generate + persist a report."""
    c = await get_client()
    body: dict[str, Any] = {"name": name}
    if description:
        body["description"] = description
    return await c.request("POST", "/api/research/corpus-reports", json=body)


@mcp.tool()
async def research_corpus_reports_delete(report_id: str) -> dict:
    """DELETE /api/research/corpus-reports/{id}."""
    c = await get_client()
    return await c.request("DELETE", f"/api/research/corpus-reports/{report_id}")


# ---------------------------------------------------------------------------
# Settings — automation + system tuning
# ---------------------------------------------------------------------------


@mcp.tool()
async def settings_automation_get() -> dict:
    """GET /api/settings/automation."""
    c = await get_client()
    return await c.request("GET", "/api/settings/automation")


@mcp.tool()
async def settings_automation_put(body: dict) -> dict:
    """PUT /api/settings/automation — admin: update automation settings."""
    c = await get_client()
    return await c.request("PUT", "/api/settings/automation", json=body)


@mcp.tool()
async def settings_automation_reset() -> dict:
    """POST /api/settings/automation/reset."""
    c = await get_client()
    return await c.request("POST", "/api/settings/automation/reset")


@mcp.tool()
async def settings_system_tuning_get() -> dict:
    """GET /api/settings/system-tuning."""
    c = await get_client()
    return await c.request("GET", "/api/settings/system-tuning")


@mcp.tool()
async def settings_system_tuning_put(body: dict) -> dict:
    """PUT /api/settings/system-tuning."""
    c = await get_client()
    return await c.request("PUT", "/api/settings/system-tuning", json=body)


@mcp.tool()
async def settings_system_tuning_reset() -> dict:
    """POST /api/settings/system-tuning/reset."""
    c = await get_client()
    return await c.request("POST", "/api/settings/system-tuning/reset")


# ---------------------------------------------------------------------------
# Internal — risk-score backfill (Tier 1 #1)
# ---------------------------------------------------------------------------


@mcp.tool()
async def internal_backfill_risk_scores(project_id: str | None = None) -> dict:
    """POST /api/internal/backfill-risk-scores — requires INTERNAL_RESEARCH_API_KEY."""
    c = await get_client()
    return await c.internal_request(
        "POST",
        "/api/internal/backfill-risk-scores",
        params={"project_id": project_id},
    )

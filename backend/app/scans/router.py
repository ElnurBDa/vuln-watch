import asyncio
import json
from typing import Annotated

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import APIRouter, Depends, HTTPException, Query
from sse_starlette.sse import EventSourceResponse

from app.auth.dependencies import (
    enforce_project_scope,
    get_current_user,
    get_current_user_sse,
    get_user_or_project_token,
    require_roles,
)
from app.auth.models import CurrentUser, Role
from app.database import get_database
from app.scans import service as scan_service
from app.scans.models import AgentActivityOut, PaginatedComponents, PaginatedFindings, ScanAgentSummaryOut, ScanDetailOut
from app.scans.policy_verdict import build_policy_verdict, PolicyVerdictOut
from app.scans.sarif import build_sarif
from app.scans.sbom_diff import SbomDiffOut, build_sbom_diff

router = APIRouter()
_auth = [Depends(get_current_user)]
_analyst_plus = Depends(require_roles(Role.admin, Role.analyst))


async def _scan_project_id_or_404(scan_id: str) -> str:
    """Resolve a scan's project_id so combined-auth routes can scope a
    project-token request before returning data."""
    try:
        sid = ObjectId(scan_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc
    db = get_database()
    doc = await db.scans.find_one({"_id": sid}, {"project_id": 1})
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")
    return str(doc["project_id"])


@router.get("/{scan_id}", response_model=ScanDetailOut)
async def get_scan(
    scan_id: str,
    principal: Annotated[object, Depends(get_user_or_project_token)],
) -> ScanDetailOut:
    enforce_project_scope(principal, await _scan_project_id_or_404(scan_id))
    return await scan_service.get_scan(scan_id)


@router.post(
    "/{scan_id}/cancel",
    status_code=204,
    dependencies=[_analyst_plus],
)
async def cancel_scan(
    scan_id: str,
    user: Annotated[CurrentUser, Depends(get_current_user)],
    force: Annotated[bool, Query(description="Immediately flip status to cancelled and SIGKILL subprocesses.")] = False,
) -> None:
    await scan_service.request_scan_cancellation(scan_id, user, force=force)


@router.delete(
    "/{scan_id}",
    dependencies=[_analyst_plus],
)
async def delete_scan(
    scan_id: str,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> dict:
    """Hard-delete a terminal scan and cascade through SBOM components,
    per-scan findings, and master-finding pointers. Refuses
    pending/running scans — cancel first."""
    return await scan_service.delete_scan(scan_id, user)


@router.get("/{scan_id}/summary", response_model=ScanAgentSummaryOut)
async def get_scan_summary(
    scan_id: str,
    principal: Annotated[object, Depends(get_user_or_project_token)],
) -> ScanAgentSummaryOut:
    enforce_project_scope(principal, await _scan_project_id_or_404(scan_id))
    return await scan_service.get_scan_agent_summary(scan_id)


@router.get("/{scan_id}/policy-verdict", response_model=PolicyVerdictOut)
async def get_scan_policy_verdict(
    scan_id: str,
    principal: Annotated[object, Depends(get_user_or_project_token)],
    min_severity: Annotated[
        str | None,
        Query(description="Block if any open finding meets or exceeds this severity (critical|high|medium|low). Default: high"),
    ] = "high",
    min_risk_score: Annotated[
        float | None,
        Query(description="Block if any open finding's risk_score >= this. 0 disables.", ge=0, le=100),
    ] = 0.0,
    block_on_kev: Annotated[
        bool,
        Query(description="Block if any open finding is on the CISA KEV list."),
    ] = True,
) -> PolicyVerdictOut:
    """Tier 2 #5 — push-mode CI verdict.

    Aggregates the project's existing policy_rules with the configurable
    severity / risk-score / KEV gates and returns a structured decision
    the `vulnwatch ci` CLI uses to set its exit code.
    """
    enforce_project_scope(principal, await _scan_project_id_or_404(scan_id))
    return await build_policy_verdict(
        scan_id,
        min_severity=(min_severity or "").strip().lower() or None,
        min_risk_score=float(min_risk_score) if min_risk_score is not None else 0.0,
        block_on_kev=bool(block_on_kev),
    )


@router.get("/{scan_id}/agents", response_model=AgentActivityOut, dependencies=_auth)
async def get_scan_agents(scan_id: str) -> AgentActivityOut:
    """Structured crew-activity view: pipeline steps, log attributed by role, and
    lightweight counters (findings enriched, PRs opened / merged, policy decisions)."""
    return await scan_service.get_scan_agent_activity(scan_id)


@router.get("/{scan_id}/components", response_model=PaginatedComponents, dependencies=_auth)
async def list_components(
    scan_id: str,
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> PaginatedComponents:
    return await scan_service.list_components(scan_id, skip, limit)


@router.get("/{scan_id}/diff/{base_scan_id}", response_model=SbomDiffOut, dependencies=_auth)
async def get_sbom_diff(scan_id: str, base_scan_id: str) -> SbomDiffOut:
    """Tier 4 #16: SBOM diff between two scans of the same project.

    `scan_id` is the head (newer) scan, `base_scan_id` is the older one.
    Returns three buckets — added / removed / upgraded — keyed by PURL
    where available, falling back to (name, version)."""
    return await build_sbom_diff(base_scan_id, scan_id)


@router.get("/{scan_id}/sarif")
async def export_sarif(
    scan_id: str,
    principal: Annotated[object, Depends(get_user_or_project_token)],
):
    """Tier 2 #7: SARIF 2.1.0 export. Drop the file in
    ``github/codeql-action/upload-sarif`` (or use the bundled composite
    action) to surface findings in GitHub's Security tab."""
    from fastapi.responses import JSONResponse

    enforce_project_scope(principal, await _scan_project_id_or_404(scan_id))
    payload = await build_sarif(scan_id)
    fname = f"vulnwatch-{scan_id}.sarif.json"
    return JSONResponse(
        content=payload,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.get("/{scan_id}/findings", response_model=PaginatedFindings)
async def list_findings(
    scan_id: str,
    principal: Annotated[object, Depends(get_user_or_project_token)],
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    severity: Annotated[str | None, Query()] = None,
    status: Annotated[str | None, Query()] = None,
    scope: Annotated[str | None, Query(description="direct | nested | all")] = None,
) -> PaginatedFindings:
    enforce_project_scope(principal, await _scan_project_id_or_404(scan_id))
    return await scan_service.list_findings_for_scan(scan_id, skip, limit, severity, status, scope)


@router.get("/{scan_id}/log")
async def scan_log_stream(
    scan_id: str,
    _user: Annotated[CurrentUser, Depends(get_current_user_sse)],
):
    """SSE: use ?access_token=... (EventSource cannot send Authorization header)."""

    async def gen():
        from bson import ObjectId
        from bson.errors import InvalidId

        try:
            oid = ObjectId(scan_id)
        except InvalidId:
            yield {"data": json.dumps({"error": "invalid scan id"})}
            return

        db = get_database()
        last_count = 0
        while True:
            doc = await db.scans.find_one({"_id": oid})
            if not doc:
                yield {"data": json.dumps({"error": "scan not found"})}
                break

            log = doc.get("agent_log") or []
            if len(log) > last_count:
                for entry in log[last_count:]:
                    yield {"data": json.dumps(entry, default=str)}
                last_count = len(log)

            status = doc.get("status")
            if status in ("completed", "failed", "cancelled"):
                yield {"data": json.dumps({"done": True, "status": status})}
                break

            await asyncio.sleep(0.5)

    return EventSourceResponse(gen())

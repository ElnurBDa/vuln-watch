"""
Diagnostics without JWT — protected by INTERNAL_RESEARCH_API_KEY only.
If the env var is unset, all routes return 404 (hidden).
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException

from app.arq_pool import get_arq_pool
from app.config import settings
from app.research.service import scan_diagnostics


async def verify_internal_key(
    x_internal_key: Annotated[str | None, Header(alias="X-Internal-Key")] = None,
) -> bool:
    expected = (settings.internal_research_api_key or "").strip()
    if not expected:
        raise HTTPException(status_code=404, detail="Not found")
    if not x_internal_key or x_internal_key.strip() != expected:
        raise HTTPException(status_code=404, detail="Not found")
    return True


router = APIRouter(
    prefix="/internal",
    tags=["internal-diagnostics"],
    dependencies=[Depends(verify_internal_key)],
)


@router.get("/diagnostics/scan/{scan_id}")
async def diagnostics_for_scan(scan_id: str) -> dict:
    """Structured scan + transitive-vuln explanation for debugging (same DB as UI)."""
    return await scan_diagnostics(scan_id)


@router.post("/backfill-risk-scores")
async def backfill_risk_scores(project_id: str | None = None) -> dict:
    """Tier 1 #1: enqueue the ARQ job that re-scores existing findings
    using the current EPSS / KEV caches and the latest risk-weight tuning.

    Pass ``project_id`` to scope to one project; omit for a full-workspace
    backfill. Returns the ARQ job id so the caller can correlate logs.
    """
    pool = await get_arq_pool()
    job = await pool.enqueue_job(
        "backfill_risk_scores_job",
        project_id=project_id,
    )
    return {
        "job_id": getattr(job, "job_id", None),
        "scope": project_id or "all_projects",
    }

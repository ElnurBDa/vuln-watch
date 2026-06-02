from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.auth.dependencies import get_current_user
from app.dashboard.models import (
    DashboardBurndownOut,
    DashboardMttrOut,
    DashboardRecentOut,
    DashboardStatsOut,
    DashboardTrendOut,
)
from app.dashboard import service as dashboard_service

router = APIRouter(dependencies=[Depends(get_current_user)])


@router.get("/stats", response_model=DashboardStatsOut)
async def dashboard_stats() -> DashboardStatsOut:
    return await dashboard_service.get_dashboard_stats()


@router.get("/recent", response_model=DashboardRecentOut)
async def dashboard_recent(
    limit: Annotated[int, Query(ge=1, le=50)] = 10,
) -> DashboardRecentOut:
    return await dashboard_service.get_recent_findings(limit)


@router.get("/trend", response_model=DashboardTrendOut)
async def dashboard_trend(
    days: Annotated[int, Query(ge=1, le=90)] = 14,
) -> DashboardTrendOut:
    return await dashboard_service.get_findings_trend(days)


@router.get("/mttr", response_model=DashboardMttrOut)
async def dashboard_mttr(
    days: Annotated[int, Query(ge=1, le=365)] = 90,
    project_id: Annotated[str | None, Query()] = None,
) -> DashboardMttrOut:
    """Tier 4 #17: Mean Time To Remediate by severity over the trailing
    window. ``remediated_at - first_seen_at`` per finding."""
    return await dashboard_service.get_findings_mttr(days, project_id)


@router.get("/burndown", response_model=DashboardBurndownOut)
async def dashboard_burndown(
    days: Annotated[int, Query(ge=1, le=90)] = 30,
    project_id: Annotated[str | None, Query()] = None,
) -> DashboardBurndownOut:
    """Tier 4 #17: daily open-finding count split by severity. Plot the
    sum across severities to get the classic burn-down line."""
    return await dashboard_service.get_findings_burndown(days, project_id)

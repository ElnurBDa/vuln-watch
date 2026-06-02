"""Executive report routes."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import Role
from app.reports import service
from app.reports.models import ExecutiveReportOut, ExecutiveReportSummary, ReportPeriod

router = APIRouter(dependencies=[Depends(get_current_user)])

_analyst_plus = Depends(require_roles(Role.admin, Role.analyst))


@router.get("/executive", response_model=ExecutiveReportOut, dependencies=[_analyst_plus])
async def get_live_executive_report(
    period: Annotated[ReportPeriod, Query(description="weekly | monthly")] = "weekly",
    project_id: Annotated[str | None, Query()] = None,
) -> ExecutiveReportOut:
    """Render an executive report **live** from current data without
    persisting it. Useful for ad-hoc previewing or for callers that
    want to embed the metrics elsewhere."""
    return await service.build_executive_report(period, project_id)


@router.get(
    "/executive/html",
    response_class=HTMLResponse,
    dependencies=[_analyst_plus],
)
async def get_live_executive_report_html(
    period: Annotated[ReportPeriod, Query()] = "weekly",
    project_id: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    """Same as `/executive` but returns just the HTML body — open in
    a browser tab and use Save-as-PDF to archive."""
    out = await service.build_executive_report(period, project_id)
    return HTMLResponse(content=out.html)


@router.get(
    "/list",
    response_model=list[ExecutiveReportSummary],
    dependencies=[_analyst_plus],
)
async def list_persisted_reports(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[ExecutiveReportSummary]:
    return await service.list_reports(limit=limit)


@router.get(
    "/{report_id}",
    response_model=ExecutiveReportOut,
    dependencies=[_analyst_plus],
)
async def get_persisted_report(report_id: str) -> ExecutiveReportOut:
    return await service.get_report(report_id)


@router.get(
    "/{report_id}/html",
    response_class=HTMLResponse,
    dependencies=[_analyst_plus],
)
async def get_persisted_report_html(report_id: str) -> HTMLResponse:
    out = await service.get_report(report_id)
    return HTMLResponse(content=out.html)

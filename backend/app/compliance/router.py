"""Compliance routes."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import Role
from app.compliance import service
from app.compliance.gap_audit import build_gap_report, render_gap_html
from app.compliance.mappings import CONTROL_CATALOGUES, FRAMEWORK_LABELS, Framework
from app.compliance.models import ComplianceReportOut
from app.compliance.trajectory import fetch_trajectory, take_snapshots

router = APIRouter(dependencies=[Depends(get_current_user)])

_analyst_plus = Depends(require_roles(Role.admin, Role.analyst))


@router.get("/frameworks", dependencies=[_analyst_plus])
async def list_frameworks() -> list[dict[str, str | int]]:
    """Catalogue summary so the UI can render a framework picker."""
    return [
        {
            "id": fw,
            "label": FRAMEWORK_LABELS[fw],
            "controls_total": len(CONTROL_CATALOGUES[fw]),
        }
        for fw in CONTROL_CATALOGUES.keys()
    ]


@router.get("/gap-audit", dependencies=[_analyst_plus])
async def gap_audit() -> dict:
    """Track H1 — structural defensibility view of the curated
    kind+severity → control mapping. Per-framework: which controls have
    a base mapping, which are reachable only via the severity boost,
    and which are listed in the catalogue but never receive evidence."""
    return build_gap_report()


@router.get(
    "/gap-audit/html",
    response_class=HTMLResponse,
    dependencies=[_analyst_plus],
)
async def gap_audit_html() -> HTMLResponse:
    return HTMLResponse(content=render_gap_html(build_gap_report()))


@router.get("/trajectory/{framework}", dependencies=[_analyst_plus])
async def trajectory(
    framework: Framework,
    project_id: Annotated[str | None, Query()] = None,
    days: Annotated[int, Query(ge=1, le=730)] = 90,
) -> dict:
    """Track H2 — read the persisted weekly snapshots of per-control
    coverage. Returns headline coverage % over time + per-control
    series for any control that ever became covered in the window."""
    return await fetch_trajectory(framework, project_id=project_id, days=days)


@router.post(
    "/trajectory/snapshot-now",
    dependencies=[Depends(require_roles(Role.admin))],
)
async def trajectory_snapshot_now() -> dict:
    """Track H2 — manually trigger a snapshot pass (admin only).
    Idempotent per UTC day."""
    counters = await take_snapshots()
    return {"ok": True, "counters": counters}


@router.get(
    "/{framework}",
    response_model=ComplianceReportOut,
    dependencies=[_analyst_plus],
)
async def coverage_report(
    framework: Framework,
    project_id: Annotated[str | None, Query()] = None,
) -> ComplianceReportOut:
    return await service.build_report(framework, project_id)


@router.get(
    "/{framework}/html",
    response_class=HTMLResponse,
    dependencies=[_analyst_plus],
)
async def coverage_html(
    framework: Framework,
    project_id: Annotated[str | None, Query()] = None,
) -> HTMLResponse:
    rep = await service.build_report(framework, project_id)
    return HTMLResponse(content=service.render_html(rep))

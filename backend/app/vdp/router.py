"""VDP routes — split into public submission + admin triage.

The public ``/api/vdp/submit`` endpoint is intentionally
unauthenticated. Operators must place a WAF / rate-limit at the
edge if abuse becomes a problem; the backend itself enforces
payload-size caps via Pydantic and a fingerprint-based dedupe so
a single researcher can't flood the queue.
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, status

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import CurrentUser, Role
from app.vdp import service
from app.vdp.models import (
    VdpCommentRequest,
    VdpReportOut,
    VdpStatusChange,
    VdpSubmission,
    VdpSubmitResponse,
)

# Public router — no auth on /submit. Mounted at /api/vdp.
router = APIRouter()
# Admin router — JWT required, role-gated. Mounted at /api/vdp.
admin_router = APIRouter(dependencies=[Depends(get_current_user)])


@router.post(
    "/submit",
    response_model=VdpSubmitResponse,
    status_code=status.HTTP_201_CREATED,
)
async def submit(body: VdpSubmission) -> VdpSubmitResponse:
    """Public — no auth. Researchers POST here. Returns the report id
    so the researcher can quote it in follow-up communication."""
    return await service.submit_report(body)


@admin_router.get(
    "/",
    response_model=list[VdpReportOut],
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def list_reports(
    status: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[VdpReportOut]:
    return await service.list_reports(status, limit)


@admin_router.get(
    "/{report_id}",
    response_model=VdpReportOut,
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def get_report(report_id: str) -> VdpReportOut:
    return await service.get_report(report_id)


@admin_router.patch(
    "/{report_id}/status",
    response_model=VdpReportOut,
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def change_status(
    report_id: str,
    body: VdpStatusChange,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> VdpReportOut:
    return await service.change_status(report_id, body, user)


@admin_router.post(
    "/{report_id}/comments",
    response_model=VdpReportOut,
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def add_comment(
    report_id: str,
    body: VdpCommentRequest,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> VdpReportOut:
    return await service.add_comment(report_id, body, user)

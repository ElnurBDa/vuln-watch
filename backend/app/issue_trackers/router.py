"""Issue-tracker integration CRUD routes — admin only."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import CurrentUser, Role
from app.issue_trackers import service
from app.issue_trackers.models import (
    IssueTrackerCreate,
    IssueTrackerOut,
    IssueTrackerUpdate,
)

router = APIRouter(dependencies=[Depends(get_current_user)])

_admin = Depends(require_roles(Role.admin))


@router.get("/", response_model=list[IssueTrackerOut], dependencies=[_admin])
async def list_trackers() -> list[IssueTrackerOut]:
    return await service.list_trackers()


@router.post(
    "/",
    response_model=IssueTrackerOut,
    status_code=status.HTTP_201_CREATED,
    dependencies=[_admin],
)
async def create_tracker(
    body: IssueTrackerCreate,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> IssueTrackerOut:
    return await service.create_tracker(body, user)


@router.patch(
    "/{tracker_id}",
    response_model=IssueTrackerOut,
    dependencies=[_admin],
)
async def patch_tracker(
    tracker_id: str,
    body: IssueTrackerUpdate,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> IssueTrackerOut:
    return await service.update_tracker(tracker_id, body, user)


@router.delete(
    "/{tracker_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[_admin],
)
async def remove_tracker(
    tracker_id: str,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> None:
    await service.delete_tracker(tracker_id, user)

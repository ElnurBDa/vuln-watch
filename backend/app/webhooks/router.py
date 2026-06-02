"""Webhook subscription CRUD + test-fire endpoint."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import CurrentUser, Role
from app.webhooks import service
from app.webhooks.models import WebhookCreate, WebhookMintResponse, WebhookOut, WebhookUpdate

router = APIRouter(dependencies=[Depends(get_current_user)])

_admin = Depends(require_roles(Role.admin))
_analyst_plus = Depends(require_roles(Role.admin, Role.analyst))


@router.get("/", response_model=list[WebhookOut], dependencies=[_analyst_plus])
async def list_workspace_webhooks() -> list[WebhookOut]:
    """Workspace-wide subscriptions (project_id=null)."""
    return await service.list_webhooks(None)


@router.post(
    "/",
    response_model=WebhookMintResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[_admin],
)
async def create_workspace_webhook(
    body: WebhookCreate,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> WebhookMintResponse:
    return await service.create_webhook(None, body, user)


@router.get(
    "/by-project/{project_id}",
    response_model=list[WebhookOut],
    dependencies=[_analyst_plus],
)
async def list_project_webhooks(project_id: str) -> list[WebhookOut]:
    return await service.list_webhooks(project_id)


@router.post(
    "/by-project/{project_id}",
    response_model=WebhookMintResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[_analyst_plus],
)
async def create_project_webhook(
    project_id: str,
    body: WebhookCreate,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> WebhookMintResponse:
    return await service.create_webhook(project_id, body, user)


@router.patch(
    "/{webhook_id}",
    response_model=WebhookOut,
    dependencies=[_analyst_plus],
)
async def patch_webhook(
    webhook_id: str,
    body: WebhookUpdate,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> WebhookOut:
    return await service.update_webhook(webhook_id, body, user)


@router.delete(
    "/{webhook_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[_analyst_plus],
)
async def remove_webhook(
    webhook_id: str,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> None:
    await service.delete_webhook(webhook_id, user)

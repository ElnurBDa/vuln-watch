"""Project token CRUD routes — JWT-only (admin/analyst). The tokens
themselves are used elsewhere (CI calling the scan + verdict endpoints)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import CurrentUser, Role
from app.project_tokens import service
from app.project_tokens.models import (
    ProjectTokenCreate,
    ProjectTokenMintResponse,
    ProjectTokenOut,
)

router = APIRouter(dependencies=[Depends(get_current_user)])

_analyst_plus = Depends(require_roles(Role.admin, Role.analyst))


@router.post(
    "/{project_id}/tokens",
    response_model=ProjectTokenMintResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[_analyst_plus],
)
async def mint_token(
    project_id: str,
    body: ProjectTokenCreate,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> ProjectTokenMintResponse:
    """Mint a new project token. The plaintext secret is returned
    EXACTLY ONCE — copy it to your CI secret store immediately."""
    return await service.mint_project_token(project_id, body, user)


@router.get(
    "/{project_id}/tokens",
    response_model=list[ProjectTokenOut],
    dependencies=[_analyst_plus],
)
async def list_tokens(project_id: str) -> list[ProjectTokenOut]:
    return await service.list_project_tokens(project_id)


@router.delete(
    "/{project_id}/tokens/{token_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[_analyst_plus],
)
async def revoke_token(
    project_id: str,
    token_id: str,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> None:
    await service.revoke_project_token(project_id, token_id, user)

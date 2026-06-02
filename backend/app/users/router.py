from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import CurrentUser, Role, UserPublic, UserRegisterRequest
from app.auth.service import create_user, user_doc_to_public
from app.database import get_database
from app.users.models import UserAdminPatchRequest, UserListResponse
from app.users import service as users_service
from fastapi import HTTPException

router = APIRouter(dependencies=[Depends(require_roles(Role.admin))])


@router.get("/", response_model=UserListResponse)
async def list_users(
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> UserListResponse:
    return await users_service.list_users(skip, limit)


@router.post("/", response_model=UserPublic, status_code=201)
async def admin_create_user(body: UserRegisterRequest) -> UserPublic:
    db = get_database()
    uid = await create_user(
        db,
        email=str(body.email),
        password=body.password,
        full_name=body.full_name,
        role=body.role,
    )
    doc = await db.users.find_one({"_id": uid})
    if not doc:
        raise HTTPException(status_code=500, detail="User creation failed")
    return UserPublic.model_validate(user_doc_to_public(doc))


@router.patch("/{user_id}", response_model=UserPublic)
async def admin_patch_user(
    user_id: str,
    body: UserAdminPatchRequest,
    actor: Annotated[CurrentUser, Depends(get_current_user)],
) -> UserPublic:
    return await users_service.admin_patch_user(actor, user_id, body)

from pydantic import BaseModel, Field

from app.auth.models import Role, UserPublic


class UserAdminPatchRequest(BaseModel):
    full_name: str | None = Field(None, min_length=1, max_length=200)
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(None, min_length=8, max_length=72)


class UserListResponse(BaseModel):
    items: list[UserPublic]
    total: int
    skip: int
    limit: int

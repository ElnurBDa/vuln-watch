from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field

from app.auth.validators import LooseEmail


class Role(str, Enum):
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"


@dataclass(frozen=True)
class CurrentUser:
    id: str
    email: str
    full_name: str
    role: Role
    is_active: bool


class UserRegisterRequest(BaseModel):
    email: LooseEmail
    password: str = Field(min_length=8, max_length=72)
    full_name: str = Field(min_length=1, max_length=200)
    role: Role


class UserLoginRequest(BaseModel):
    email: LooseEmail
    password: str = Field(min_length=1, max_length=72)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class RefreshRequest(BaseModel):
    refresh_token: str | None = None


class UserPublic(BaseModel):
    id: str
    email: str
    full_name: str
    role: Role
    created_at: datetime
    last_login: datetime | None
    is_active: bool

    model_config = {"from_attributes": True}


class UserProfileUpdateRequest(BaseModel):
    full_name: str | None = Field(None, min_length=1, max_length=200)
    password: str | None = Field(None, min_length=8, max_length=72)

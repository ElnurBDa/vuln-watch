"""Pydantic shapes for project token CRUD."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class ProjectTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    """Human label — shown in the UI; not security-sensitive."""
    expires_in_days: int | None = Field(None, ge=1, le=730)
    """null = no expiry. Default UI choice will offer 30 / 90 / 365 / never."""


class ProjectTokenOut(BaseModel):
    id: str
    project_id: str
    name: str
    created_by: str
    created_at: datetime
    expires_at: datetime | None
    last_used_at: datetime | None
    revoked: bool = False


class ProjectTokenMintResponse(BaseModel):
    """Returned ONCE on mint. The plain `secret` is never readable again
    after this response — the DB only keeps a hash. Caller must copy it
    to their CI secret store immediately."""
    token: ProjectTokenOut
    secret: str
    """Format: `pt_<token_id>_<random>`. Send back as
    `Authorization: Bearer <secret>` on every CI request."""

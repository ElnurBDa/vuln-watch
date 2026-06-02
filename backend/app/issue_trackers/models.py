"""Pydantic shapes for issue-tracker integration CRUD."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

Provider = Literal["github", "jira", "linear"]


class IssueTrackerCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    provider: Provider
    base_url: str = Field(min_length=4, max_length=512)
    """GitHub: ``https://api.github.com`` (or GHE host).
    Jira: ``https://yourorg.atlassian.net``.
    Linear: ``https://api.linear.app``."""
    target: str = Field(min_length=1, max_length=200)
    """GitHub: ``owner/repo``. Jira: project key (e.g. ``SEC``).
    Linear: team key (e.g. ``ENG``)."""
    auth_token: str = Field(min_length=4, max_length=2000)
    """For GitHub: a fine-grained PAT or app token.
    For Jira: the user's API token (paired with `auth_email`).
    For Linear: a personal API key (`lin_api_…`)."""
    auth_email: str | None = Field(None, max_length=200)
    """Jira-only: the email associated with the API token."""
    on_actions: list[str] = Field(min_length=1, max_length=64)
    """Audit-event actions that should produce an issue. Wildcards
    (``*``, ``foo.*``) supported, same as the webhook bus."""
    project_id: str | None = None
    """Optional: limit triggers to one project. Null = workspace-wide."""
    label_prefix: str = Field("vulnwatch", max_length=40)
    active: bool = True


class IssueTrackerUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=120)
    target: str | None = Field(None, min_length=1, max_length=200)
    auth_token: str | None = Field(None, max_length=2000)
    auth_email: str | None = Field(None, max_length=200)
    on_actions: list[str] | None = None
    label_prefix: str | None = Field(None, max_length=40)
    active: bool | None = None


class IssueTrackerOut(BaseModel):
    id: str
    name: str
    provider: Provider
    base_url: str
    target: str
    on_actions: list[str]
    project_id: str | None
    label_prefix: str
    active: bool
    auth_email: str | None = None
    created_at: datetime
    last_used_at: datetime | None
    last_status: str | None
    consecutive_failures: int

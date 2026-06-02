"""Pydantic shapes for webhook CRUD."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

WebhookFormat = Literal["generic", "slack", "teams"]
"""`generic` posts the raw VulnWatch JSON envelope (with HMAC).
`slack` / `teams` adapt the payload to their respective message shapes
(see Tier 2 #8). Format affects the wire body, not the subscription
mechanism."""


class WebhookCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    url: str = Field(min_length=8, max_length=2048)
    actions: list[str] = Field(min_length=1, max_length=64)
    """Audit-event action strings to subscribe to. Use `"*"` to match
    every event for the project. Examples:
    `scan.completed`, `scan.sla_breached`, `finding.pr_triggered`,
    `finding.auto_merged`, `finding.status_change`."""
    format: WebhookFormat = "generic"
    active: bool = True


class WebhookUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=120)
    url: str | None = Field(None, min_length=8, max_length=2048)
    actions: list[str] | None = None
    format: WebhookFormat | None = None
    active: bool | None = None


class WebhookOut(BaseModel):
    id: str
    project_id: str | None
    name: str
    url: str
    actions: list[str]
    format: WebhookFormat
    active: bool
    created_at: datetime
    last_delivery_at: datetime | None
    last_delivery_status: int | None
    consecutive_failures: int


class WebhookMintResponse(BaseModel):
    """Created-webhook response: the `secret` is shown once. Subscribers
    use it to verify `X-VulnWatch-Signature` headers; we only retain a
    SHA-256 hash."""
    webhook: WebhookOut
    secret: str

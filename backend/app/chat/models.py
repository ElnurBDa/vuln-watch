"""Chat-with-findings payload shapes."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

ChatRole = Literal["user", "assistant"]
"""System messages are produced server-side from the knowledge pack —
never sent in by the caller."""


class ChatMessage(BaseModel):
    role: ChatRole
    content: str = Field(min_length=1, max_length=8000)


class ChatScope(BaseModel):
    project_id: str | None = None
    scan_id: str | None = None
    finding_id: str | None = None


class ChatRequest(BaseModel):
    messages: list[ChatMessage] = Field(min_length=1, max_length=20)
    scope: ChatScope = ChatScope()


class ChatContextSummary(BaseModel):
    """Compact summary of the knowledge pack injected into the prompt —
    surfaced to the UI so the user sees what was retrieved."""
    label: str
    counts: dict[str, int]
    """E.g. `{projects, findings_open, top_risk, recent_audit_events}`."""


class ChatResponse(BaseModel):
    reply: str
    provider: str
    """Which LLM answered — `gemini`, `claude`, `azure_openai`, `ollama`."""
    context: ChatContextSummary
    truncated: bool = False

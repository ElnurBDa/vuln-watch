"""Chat-with-findings endpoint."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from app.audit.service import record_event
from app.auth.dependencies import get_current_user
from app.auth.models import CurrentUser
from app.chat.context import build_knowledge_pack
from app.chat.llm import chat_with_llm
from app.chat.models import ChatRequest, ChatResponse
from app.database import get_database

router = APIRouter(dependencies=[Depends(get_current_user)])


@router.post("/", response_model=ChatResponse)
async def chat(
    body: ChatRequest,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> ChatResponse:
    """Tier 4 #19 — chat-with-findings.

    Builds a compact knowledge pack from Mongo for the requested scope
    (workspace / project / scan / finding), prepends it as the system
    message, and asks the configured LLM to answer the user's question
    using only that context. Not full RAG — no vector store — but the
    pragmatic 80% solution: structured retrieval by scope + one LLM
    call.
    """
    pack, summary = await build_knowledge_pack(body.scope)
    reply, provider = await chat_with_llm(pack, body.messages)

    # Audit so abuse / runaway questions can be traced.
    db = get_database()
    last_user = next(
        (m for m in reversed(body.messages) if m.role == "user"), None,
    )
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="chat.query",
        target_type="settings",
        target_id=None,
        decision=provider,
        details={
            "scope_label": summary.label,
            "context_counts": summary.counts,
            "user_message_preview": (last_user.content if last_user else "")[:240],
            "reply_chars": len(reply),
        },
    )

    return ChatResponse(
        reply=reply,
        provider=provider,
        context=summary,
        truncated=False,
    )

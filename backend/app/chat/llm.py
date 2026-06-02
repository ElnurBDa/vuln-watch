"""Direct provider clients for the chat endpoint.

Uses httpx instead of pulling provider SDKs — keeps the deps lean.
Provider selection follows the existing classifier-agent LLM env so
the chat surface uses the model the team already pays for. Returns
the assistant's plain-text reply.
"""
from __future__ import annotations

import logging
from typing import Any

import httpx

from app.chat.models import ChatMessage
from app.config import Settings, get_settings

logger = logging.getLogger(__name__)


SYSTEM_PROMPT = (
    "You are VulnWatch's grounding assistant. Answer the user's "
    "question using ONLY the workspace context provided in the system "
    "message. If the context doesn't contain the answer, say so plainly "
    "and suggest which finding/scan/project the user could open to "
    "learn more. Be concise. Use Markdown. Cite specific CVE / rule "
    "IDs and finding IDs verbatim from the context."
)


def _provider_for_chat(settings: Settings) -> str:
    """Reuse the classifier-agent provider — it's the one tuned for
    summarising findings, which is exactly what chat does."""
    return (settings.classifier_agent_llm or "gemini").lower().strip()


async def chat_with_llm(
    knowledge_pack: str,
    messages: list[ChatMessage],
    settings: Settings | None = None,
) -> tuple[str, str]:
    """Returns (assistant_reply, provider_label)."""
    s = settings or get_settings()
    provider = _provider_for_chat(s)
    system = (
        SYSTEM_PROMPT
        + "\n\n## Workspace context\n\n"
        + knowledge_pack
    )
    if provider == "claude":
        return await _claude(system, messages, s), "claude"
    if provider == "gemini":
        return await _gemini(system, messages, s), "gemini"
    if provider == "azure_openai":
        return await _azure_openai(system, messages, s), "azure_openai"
    if provider == "ollama":
        return await _ollama(system, messages, s), "ollama"
    raise RuntimeError(f"Unsupported chat provider: {provider}")


# ─── Anthropic Claude ─────────────────────────────────────────────────────


async def _claude(system: str, messages: list[ChatMessage], s: Settings) -> str:
    if not s.anthropic_api_key:
        raise RuntimeError("ANTHROPIC_API_KEY not configured for chat")
    payload = {
        "model": "claude-3-5-sonnet-20241022",
        "max_tokens": 1024,
        "system": system,
        "messages": [{"role": m.role, "content": m.content} for m in messages],
    }
    headers = {
        "x-api-key": s.anthropic_api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    async with httpx.AsyncClient(timeout=60.0) as client:
        r = await client.post(
            "https://api.anthropic.com/v1/messages",
            json=payload,
            headers=headers,
        )
    if r.status_code >= 400:
        raise RuntimeError(f"Claude {r.status_code}: {r.text[:240]}")
    data = r.json()
    blocks = data.get("content") or []
    return "".join(b.get("text", "") for b in blocks if b.get("type") == "text").strip()


# ─── Google Gemini ────────────────────────────────────────────────────────


async def _gemini(system: str, messages: list[ChatMessage], s: Settings) -> str:
    if not s.google_api_key:
        raise RuntimeError("GOOGLE_API_KEY not configured for chat")
    # Gemini wants `contents[]` with role=user/model and a separate
    # `systemInstruction`.
    contents: list[dict[str, Any]] = []
    for m in messages:
        role = "user" if m.role == "user" else "model"
        contents.append({"role": role, "parts": [{"text": m.content}]})
    payload = {
        "systemInstruction": {"parts": [{"text": system}]},
        "contents": contents,
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1024},
    }
    model = "gemini-1.5-flash"
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        f"?key={s.google_api_key}"
    )
    async with httpx.AsyncClient(timeout=60.0) as client:
        r = await client.post(url, json=payload)
    if r.status_code >= 400:
        raise RuntimeError(f"Gemini {r.status_code}: {r.text[:240]}")
    data = r.json()
    cand = (data.get("candidates") or [{}])[0]
    parts = ((cand.get("content") or {}).get("parts") or [])
    return "".join(p.get("text", "") for p in parts).strip()


# ─── Azure OpenAI ─────────────────────────────────────────────────────────


async def _azure_openai(system: str, messages: list[ChatMessage], s: Settings) -> str:
    if not (s.azure_openai_endpoint and s.azure_openai_key and s.azure_openai_deployment):
        raise RuntimeError("Azure OpenAI not configured for chat")
    api_version = getattr(s, "azure_openai_api_version", "2024-02-15-preview")
    url = (
        f"{s.azure_openai_endpoint.rstrip('/')}/openai/deployments/"
        f"{s.azure_openai_deployment}/chat/completions?api-version={api_version}"
    )
    payload = {
        "messages": [{"role": "system", "content": system}]
        + [{"role": m.role, "content": m.content} for m in messages],
        "max_tokens": 1024,
        "temperature": 0.2,
    }
    async with httpx.AsyncClient(timeout=60.0) as client:
        r = await client.post(
            url, json=payload, headers={"api-key": s.azure_openai_key}
        )
    if r.status_code >= 400:
        raise RuntimeError(f"Azure OpenAI {r.status_code}: {r.text[:240]}")
    data = r.json()
    return ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "").strip()


# ─── Ollama (local) ───────────────────────────────────────────────────────


async def _ollama(system: str, messages: list[ChatMessage], s: Settings) -> str:
    base = (getattr(s, "ollama_base_url", None) or "http://localhost:11434").rstrip("/")
    model = getattr(s, "ollama_model", None) or "llama3"
    payload = {
        "model": model,
        "stream": False,
        "messages": [{"role": "system", "content": system}]
        + [{"role": m.role, "content": m.content} for m in messages],
    }
    async with httpx.AsyncClient(timeout=120.0) as client:
        r = await client.post(f"{base}/api/chat", json=payload)
    if r.status_code >= 400:
        raise RuntimeError(f"Ollama {r.status_code}: {r.text[:240]}")
    data = r.json()
    return (data.get("message") or {}).get("content", "").strip()

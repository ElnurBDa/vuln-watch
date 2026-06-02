import asyncio
from datetime import datetime, timezone
from typing import Any

from app.config import Settings
from app.database import get_database
from app.llm_settings.models import (
    EffectiveLLMConfig,
    GithubConnectionTestResponse,
    LLMSettingsGetResponse,
    LLMSettingsOverrides,
    LLMSettingsPutBody,
)

LLM_DOC_ID = "default"

_MERGE_KEYS = (
    "scanner_agent_llm",
    "classifier_agent_llm",
    "policy_agent_llm",
    "remediation_agent_llm",
    "gemini_model",
    "ollama_base_url",
    "ollama_model",
    "crew_agent_max_iter",
)


def apply_llm_overrides(base: Settings, doc: dict[str, Any] | None) -> Settings:
    """Merge Mongo `llm_settings` document onto env-backed Settings (non-destructive copy)."""
    if not doc:
        return base
    updates: dict[str, Any] = {}
    for k in _MERGE_KEYS:
        v = doc.get(k)
        if v is not None and v != "":
            updates[k] = v
    if not updates:
        return base
    return base.model_copy(update=updates)


def _effective_from(base: Settings) -> EffectiveLLMConfig:
    return EffectiveLLMConfig(
        scanner_agent_llm=base.scanner_agent_llm,
        classifier_agent_llm=base.classifier_agent_llm,
        policy_agent_llm=base.policy_agent_llm,
        remediation_agent_llm=base.remediation_agent_llm,
        gemini_model=base.gemini_model,
        ollama_base_url=base.ollama_base_url,
        ollama_model=base.ollama_model,
        crew_agent_max_iter=base.crew_agent_max_iter,
    )


def _overrides_from_doc(doc: dict[str, Any] | None) -> LLMSettingsOverrides:
    if not doc:
        return LLMSettingsOverrides()
    data = {k: doc[k] for k in _MERGE_KEYS if k in doc}
    return LLMSettingsOverrides.model_validate(data)


def _doc_has_merge_keys(doc: dict[str, Any] | None) -> bool:
    if not doc:
        return False
    return any(k in doc and doc.get(k) is not None for k in _MERGE_KEYS)


async def get_llm_settings_response(env: Settings) -> LLMSettingsGetResponse:
    db = get_database()
    doc = await db.llm_settings.find_one({"_id": LLM_DOC_ID})
    merged = apply_llm_overrides(env, doc)
    return LLMSettingsGetResponse(
        effective=_effective_from(merged),
        overrides=_overrides_from_doc(doc),
        has_database_overrides=_doc_has_merge_keys(doc),
        updated_at=doc.get("updated_at") if doc else None,
    )


async def put_llm_settings(body: LLMSettingsPutBody, env: Settings) -> LLMSettingsGetResponse:
    db = get_database()
    doc: dict[str, Any] = {"_id": LLM_DOC_ID, **body.model_dump(), "updated_at": datetime.now(timezone.utc)}
    await db.llm_settings.replace_one(
        {"_id": LLM_DOC_ID},
        doc,
        upsert=True,
    )
    return await get_llm_settings_response(env)


async def reset_llm_settings(env: Settings) -> LLMSettingsGetResponse:
    db = get_database()
    await db.llm_settings.delete_one({"_id": LLM_DOC_ID})
    return await get_llm_settings_response(env)


async def test_github_connection(env: Settings) -> GithubConnectionTestResponse:
    token = (env.github_app_token or "").strip()
    if not token:
        return GithubConnectionTestResponse(
            ok=False,
            message="GITHUB_APP_TOKEN is not set in the backend environment.",
        )

    def _run() -> str:
        from github import Github

        gh = Github(token, timeout=int(env.github_pygithub_timeout))
        return gh.get_user().login

    try:
        login = await asyncio.to_thread(_run)
        return GithubConnectionTestResponse(
            ok=True,
            message="GitHub API reachable.",
            github_login=login,
        )
    except Exception as exc:  # noqa: BLE001
        err = str(exc)[:800]
        return GithubConnectionTestResponse(ok=False, message=err)

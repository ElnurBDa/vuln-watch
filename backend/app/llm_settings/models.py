from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

LLMProvider = Literal["gemini", "claude", "azure_openai", "ollama"]


class EffectiveLLMConfig(BaseModel):
    """Per-agent provider and shared model knobs after merging env + DB."""

    scanner_agent_llm: str
    classifier_agent_llm: str
    policy_agent_llm: str
    remediation_agent_llm: str
    gemini_model: str
    ollama_base_url: str
    ollama_model: str
    crew_agent_max_iter: int


class LLMSettingsOverrides(BaseModel):
    """Subset of fields present in MongoDB (all optional for display)."""

    scanner_agent_llm: LLMProvider | None = None
    classifier_agent_llm: LLMProvider | None = None
    policy_agent_llm: LLMProvider | None = None
    remediation_agent_llm: LLMProvider | None = None
    gemini_model: str | None = Field(None, max_length=200)
    ollama_base_url: str | None = Field(None, max_length=500)
    ollama_model: str | None = Field(None, max_length=120)
    crew_agent_max_iter: int | None = Field(None, ge=1, le=120)


class LLMSettingsGetResponse(BaseModel):
    effective: EffectiveLLMConfig
    overrides: LLMSettingsOverrides
    has_database_overrides: bool
    updated_at: datetime | None


class GithubConnectionTestResponse(BaseModel):
    ok: bool
    message: str
    github_login: str | None = None


class LLMSettingsPutBody(BaseModel):
    """Persisted as the `llm_settings` document — becomes effective after merge with env (env fills gaps if we ever partial-store; PUT stores all keys)."""

    scanner_agent_llm: LLMProvider
    classifier_agent_llm: LLMProvider
    policy_agent_llm: LLMProvider
    remediation_agent_llm: LLMProvider
    gemini_model: str = Field(..., min_length=1, max_length=200)
    ollama_base_url: str = Field(..., min_length=1, max_length=500)
    ollama_model: str = Field(..., min_length=1, max_length=120)
    crew_agent_max_iter: int = Field(default=30, ge=1, le=120)

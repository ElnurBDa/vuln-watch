from typing import TYPE_CHECKING, Literal

from app.config import Settings, get_settings

if TYPE_CHECKING:
    from crewai import LLM

AgentRole = Literal["scanner", "classifier", "policy", "remediation"]


def _provider_for(role: AgentRole, settings: Settings) -> str:
    mapping: dict[AgentRole, str] = {
        "scanner": settings.scanner_agent_llm,
        "classifier": settings.classifier_agent_llm,
        "policy": settings.policy_agent_llm,
        "remediation": settings.remediation_agent_llm,
    }
    return mapping[role].lower().strip()


def crew_llm_credentials_configured(settings: Settings | None = None) -> bool:
    """True if the scanner role's LLM provider has minimal credentials (best-effort gate before kickoff)."""
    s = settings or get_settings()
    p = _provider_for("scanner", s)
    if p == "gemini":
        return bool(s.google_api_key)
    if p == "claude":
        return bool(s.anthropic_api_key)
    if p == "azure_openai":
        return bool(
            s.azure_openai_endpoint and s.azure_openai_key and s.azure_openai_deployment,
        )
    if p == "ollama":
        return True
    return False


def build_llm_for_agent(
    role: AgentRole,
    settings: Settings | None = None,
    temperature: float | None = None,
) -> "LLM":
    """Return a CrewAI LLM for the given agent role (env-driven provider)."""

    from crewai import LLM

    s = settings or get_settings()
    provider = _provider_for(role, s)
    temp_kw = {} if temperature is None else {"temperature": temperature}

    if provider == "gemini":
        # Slightly low temperature reduces edge-case empty completions after long tool loops.
        gemini_temp = 0.15 if temperature is None else temperature
        return LLM(
            model=s.gemini_model,
            api_key=s.google_api_key,
            temperature=gemini_temp,
        )
    if provider == "claude":
        return LLM(
            model="anthropic/claude-3-5-sonnet-20241022",
            api_key=s.anthropic_api_key,
            **temp_kw,
        )
    if provider == "azure_openai":
        if not s.azure_openai_deployment:
            raise ValueError("AZURE_OPENAI_DEPLOYMENT is required for azure_openai")
        return LLM(
            model=f"azure/{s.azure_openai_deployment}",
            api_key=s.azure_openai_key,
            base_url=s.azure_openai_endpoint,
            **temp_kw,
        )
    if provider == "ollama":
        return LLM(
            model=f"ollama/{s.ollama_model}",
            base_url=s.ollama_base_url,
            **temp_kw,
        )
    raise ValueError(f"Unknown LLM provider: {provider!r}")

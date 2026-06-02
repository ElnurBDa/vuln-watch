"""Persisted CrewAI agent personas + task prompts (admin-editable)."""

from datetime import datetime

from pydantic import BaseModel, Field, field_validator

AGENT_DOC_ID = "default"


class SingleAgentConfig(BaseModel):
    """One sequential crew member: persona + its task template."""

    title: str = Field(..., min_length=2, max_length=240, description="Short job title / role label shown to the LLM.")
    goal: str = Field(..., min_length=8, max_length=12_000, description="What success looks like for this agent.")
    backstory: str = Field(
        ...,
        min_length=8,
        max_length=12_000,
        description="Constraints, tone, and domain context.",
    )
    task_description: str = Field(
        ...,
        min_length=20,
        max_length=16_000,
        description="Task instructions; must include literal {scan_id} placeholder.",
    )
    task_expected_output: str = Field(
        ...,
        min_length=4,
        max_length=6000,
        description="What the final answer should look like.",
    )
    max_iter: int = Field(default=30, ge=8, le=55, description="Max tool+reasoning iterations for this agent.")
    temperature: float = Field(default=0.2, ge=0.0, le=2.0, description="LLM temperature for this agent.")
    verbose: bool = Field(default=True, description="CrewAI verbose logging for this agent.")
    allow_delegation: bool = Field(default=False, description="Whether the agent may delegate (keep false for linear crew).")

    @field_validator("task_description")
    @classmethod
    def _scan_placeholder(cls, v: str) -> str:
        if "{scan_id}" not in v:
            raise ValueError("task_description must contain the literal placeholder {scan_id}")
        return v


class CrewAgentConfigBundle(BaseModel):
    scanner: SingleAgentConfig
    classifier: SingleAgentConfig
    policy: SingleAgentConfig
    remediation: SingleAgentConfig


class CrewAgentSettingsGetResponse(BaseModel):
    effective: CrewAgentConfigBundle
    has_database_overrides: bool
    updated_at: datetime | None


class CrewAgentSettingsPutBody(CrewAgentConfigBundle):
    """Replace stored crew agent configuration (full document)."""

"""Pydantic models for runtime-editable automation settings."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class AutomationConfig(BaseModel):
    """Runtime-editable knobs for the auto-merge-agent cron.

    The env-sourced infra kill-switch (`PR_AUTO_MERGE_GLOBALLY_ENABLED`) and
    cron tick intervals (`AUTO_MERGE_AGENT_TICK_MINUTES`,
    `PR_STATE_SWEEP_TICK_MINUTES`) are NOT editable here — ARQ decides cron
    schedules at worker boot, and the kill-switch is intentionally
    infra-layer so it can't be flipped by a DB write. Those are surfaced
    read-only on the GET response."""

    merge_method: Literal["squash", "merge", "rebase"] = "squash"
    require_ci_success: bool = False
    """When False (default): allow merge when CI is success / neutral / no-CI.
    When True: only merge when CI is explicitly 'success' — stricter policy."""
    require_branch_protection: bool = True
    """NFR S-04 safety rail. When True (default): refuse to merge unless the
    base branch has protection with ≥1 required reviewer. When False: allow
    merge into unprotected branches — only do this for repos / orgs that
    accept no enforced code review.

    DB-overridable so admins can flip it from the Settings UI. The other two
    rails (`require_signed_commits`, `dry_run`) stay env-only — those are
    sensitive enough that we don't want a DB write to lower them."""
    max_prs_per_sweep: int = Field(50, ge=1, le=500)
    """Per project-sweep cap. Higher = more work per tick."""
    enable_update_branch_fallback: bool = True
    """When True and a merge fails with 'dirty', call update-branch and retry
    once per tick. Resolves peer-merge race conditions on the same file."""

    # PR CI gate timing — were env-only (PR_CI_*); promoted to DB so admins
    # can tune the wait without redeploys.
    pr_ci_wait_deadline_sec: int = Field(3600, ge=60, le=86400)
    """Hard deadline for the CI-gate poll loop. Past this, the finding is
    marked timeout and the PR is left open."""
    pr_ci_poll_min_sec: int = Field(30, ge=5, le=600)
    """Lower bound on the exponential-backoff poll interval."""
    pr_ci_poll_max_sec: int = Field(300, ge=30, le=3600)
    """Upper bound — the poll interval doubles toward this cap."""


class AutomationInfra(BaseModel):
    """Read-only view of env-controlled infra values."""

    pr_auto_merge_globally_enabled: bool
    auto_merge_agent_tick_minutes: int
    pr_state_sweep_tick_minutes: int


class AutomationSettingsResponse(BaseModel):
    effective: AutomationConfig
    infra: AutomationInfra
    has_database_overrides: bool
    updated_at: datetime | None = None

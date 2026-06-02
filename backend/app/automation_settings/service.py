"""Automation settings service: read + write runtime knobs; expose infra as read-only."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pymongo.database import Database

from app.automation_settings.models import (
    AutomationConfig,
    AutomationInfra,
    AutomationSettingsResponse,
)
from app.config import get_settings
from app.database import get_database

AUTOMATION_DOC_ID = "automation_settings"


def _infra_snapshot() -> AutomationInfra:
    s = get_settings()
    return AutomationInfra(
        pr_auto_merge_globally_enabled=bool(s.pr_auto_merge_globally_enabled),
        auto_merge_agent_tick_minutes=int(s.auto_merge_agent_tick_minutes),
        pr_state_sweep_tick_minutes=int(s.pr_state_sweep_tick_minutes),
    )


def _effective_from_doc(doc: dict[str, Any] | None) -> AutomationConfig:
    data = (doc or {}).get("data") or {}
    return AutomationConfig(**{k: v for k, v in data.items() if v is not None})


async def get_automation_settings() -> AutomationSettingsResponse:
    db = get_database()
    doc = await db.automation_settings.find_one({"_id": AUTOMATION_DOC_ID})
    return AutomationSettingsResponse(
        effective=_effective_from_doc(doc),
        infra=_infra_snapshot(),
        has_database_overrides=bool(doc),
        updated_at=doc.get("updated_at") if doc else None,
    )


async def put_automation_settings(body: AutomationConfig) -> AutomationSettingsResponse:
    db = get_database()
    now = datetime.now(timezone.utc)
    await db.automation_settings.update_one(
        {"_id": AUTOMATION_DOC_ID},
        {"$set": {"data": body.model_dump(), "updated_at": now}},
        upsert=True,
    )
    return await get_automation_settings()


async def reset_automation_settings() -> AutomationSettingsResponse:
    db = get_database()
    await db.automation_settings.delete_one({"_id": AUTOMATION_DOC_ID})
    return await get_automation_settings()


def load_automation_config_sync(db_sync: Database) -> AutomationConfig:
    """Sync reader used by the auto-merge-agent cron."""
    doc = db_sync.automation_settings.find_one({"_id": AUTOMATION_DOC_ID})
    return _effective_from_doc(doc)

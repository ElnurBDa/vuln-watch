"""Mongo persistence for crew agent personas + task prompts."""

from datetime import datetime, timezone
from typing import Any

from app.agent_settings.defaults import get_default_crew_agent_settings
from app.agent_settings.models import (
    AGENT_DOC_ID,
    CrewAgentConfigBundle,
    CrewAgentSettingsGetResponse,
    CrewAgentSettingsPutBody,
)

_CONFIG_KEY = "config"


def _doc_has_config(doc: dict[str, Any] | None) -> bool:
    if not doc:
        return False
    return isinstance(doc.get(_CONFIG_KEY), dict)


def _bundle_from_stored(raw: dict[str, Any] | None) -> CrewAgentConfigBundle | None:
    if not raw or not isinstance(raw, dict):
        return None
    try:
        return CrewAgentConfigBundle.model_validate(raw)
    except Exception:
        return None


async def get_crew_agent_settings() -> CrewAgentSettingsGetResponse:
    from app.database import get_database

    db = get_database()
    doc = await db.crew_agent_settings.find_one({"_id": AGENT_DOC_ID})
    cfg_raw = doc.get(_CONFIG_KEY) if doc else None
    merged = _bundle_from_stored(cfg_raw) if isinstance(cfg_raw, dict) else None
    effective = merged or get_default_crew_agent_settings()
    return CrewAgentSettingsGetResponse(
        effective=effective,
        has_database_overrides=_doc_has_config(doc),
        updated_at=doc.get("updated_at") if doc else None,
    )


async def put_crew_agent_settings(body: CrewAgentSettingsPutBody) -> CrewAgentSettingsGetResponse:
    from app.database import get_database

    db = get_database()
    now = datetime.now(timezone.utc)
    dump = body.model_dump()
    await db.crew_agent_settings.replace_one(
        {"_id": AGENT_DOC_ID},
        {"_id": AGENT_DOC_ID, _CONFIG_KEY: dump, "updated_at": now},
        upsert=True,
    )
    return await get_crew_agent_settings()


async def reset_crew_agent_settings() -> CrewAgentSettingsGetResponse:
    from app.database import get_database

    db = get_database()
    await db.crew_agent_settings.delete_one({"_id": AGENT_DOC_ID})
    return await get_crew_agent_settings()


def load_crew_bundle_sync(db: Any) -> CrewAgentConfigBundle:
    """Sync pymongo Database — used inside ARQ worker / run_scan_crew."""
    doc = db.crew_agent_settings.find_one({"_id": AGENT_DOC_ID})
    cfg_raw = doc.get(_CONFIG_KEY) if doc else None
    if isinstance(cfg_raw, dict):
        try:
            return CrewAgentConfigBundle.model_validate(cfg_raw)
        except Exception:
            pass
    return get_default_crew_agent_settings()

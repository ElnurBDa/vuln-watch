"""Service helpers for the SystemTuningConfig Mongo doc.

Two access patterns:

- ``get_/put_/reset_system_tuning`` — async, used by the REST router.
- ``get_effective_system_tuning_sync`` — short-TTL cache used by hot-path
  consumers (external-API rate-limiters, scan_tools.reachability,
  worker SLA computation). 30s TTL is fine for tuning knobs and avoids
  hammering Mongo on every external HTTP call.
"""
from __future__ import annotations

import threading
import time
from datetime import datetime, timezone
from typing import Any

from pymongo.database import Database

from app.config import get_settings
from app.database import get_database
from app.system_tuning.models import SystemTuningConfig, SystemTuningResponse

SYSTEM_TUNING_DOC_ID = "system_tuning"

# 30s TTL is well below typical scan duration but long enough that rate-limit
# tweaks take effect within a minute. Refreshed per-process; the next refresh
# picks up writes from the REST router.
_CACHE_TTL_SEC = 30.0
_cache_lock = threading.Lock()
_cache_value: SystemTuningConfig | None = None
_cache_expires_at: float = 0.0


def _env_defaults() -> SystemTuningConfig:
    """Fall-back defaults sourced from env Settings — keeps legacy
    deployments working before the doc is provisioned, and is what
    ``get_effective_system_tuning_sync`` returns on any DB lookup
    failure."""
    s = get_settings()
    return SystemTuningConfig(
        triage_sla_seconds=int(s.triage_sla_seconds),
        sbom_sla_seconds=int(s.sbom_sla_seconds),
        transitive_deadline_sec=int(s.transitive_deadline_sec),
        reachability_max_files_per_ecosystem=int(s.reachability_max_files_per_ecosystem),
        mass_scan_default_sequential=bool(s.mass_scan_default_sequential),
        crew_enabled=bool(s.crew_enabled),
        nvd_http_timeout=float(s.nvd_http_timeout),
        nvd_max_rpm=int(s.nvd_max_rpm),
        osv_http_timeout=float(s.osv_http_timeout),
        osv_max_rpm=int(s.osv_max_rpm),
        ghsa_http_timeout=float(s.ghsa_http_timeout),
        ghsa_max_rpm=int(s.ghsa_max_rpm),
    )


def _merge_with_doc(doc: dict[str, Any] | None) -> SystemTuningConfig:
    base = _env_defaults().model_dump()
    data = (doc or {}).get("data") or {}
    for k, v in data.items():
        if v is not None:
            base[k] = v
    return SystemTuningConfig(**base)


async def get_system_tuning() -> SystemTuningResponse:
    db = get_database()
    doc = await db.system_tuning.find_one({"_id": SYSTEM_TUNING_DOC_ID})
    return SystemTuningResponse(
        effective=_merge_with_doc(doc),
        has_database_overrides=bool(doc),
        updated_at=doc.get("updated_at") if doc else None,
    )


async def put_system_tuning(body: SystemTuningConfig) -> SystemTuningResponse:
    db = get_database()
    now = datetime.now(timezone.utc)
    await db.system_tuning.update_one(
        {"_id": SYSTEM_TUNING_DOC_ID},
        {"$set": {"data": body.model_dump(), "updated_at": now}},
        upsert=True,
    )
    _invalidate_cache()
    return await get_system_tuning()


async def reset_system_tuning() -> SystemTuningResponse:
    db = get_database()
    await db.system_tuning.delete_one({"_id": SYSTEM_TUNING_DOC_ID})
    _invalidate_cache()
    return await get_system_tuning()


# ─── sync hot-path readers ─────────────────────────────────────────────


def _invalidate_cache() -> None:
    global _cache_value, _cache_expires_at
    with _cache_lock:
        _cache_value = None
        _cache_expires_at = 0.0


def get_effective_system_tuning_sync(db_sync: Database | None = None) -> SystemTuningConfig:
    """Sync getter with 30s TTL cache. Pass an explicit ``db_sync`` to
    bypass the cache (worker boot pre-warm). Falls back to env defaults
    on any DB lookup error."""
    global _cache_value, _cache_expires_at
    now = time.monotonic()
    with _cache_lock:
        if db_sync is None and _cache_value is not None and now < _cache_expires_at:
            return _cache_value

    try:
        if db_sync is None:
            from app.db_per_actor import get_sync_db
            db_sync = get_sync_db("broker")
        doc = db_sync.system_tuning.find_one({"_id": SYSTEM_TUNING_DOC_ID})
        cfg = _merge_with_doc(doc)
    except Exception:
        cfg = _env_defaults()

    with _cache_lock:
        _cache_value = cfg
        _cache_expires_at = time.monotonic() + _CACHE_TTL_SEC
    return cfg


async def get_effective_system_tuning_async() -> SystemTuningConfig:
    """Async equivalent for request-handler consumers."""
    try:
        db = get_database()
        doc = await db.system_tuning.find_one({"_id": SYSTEM_TUNING_DOC_ID})
        return _merge_with_doc(doc)
    except Exception:
        return _env_defaults()

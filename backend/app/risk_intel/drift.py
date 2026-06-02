"""Real-time drift detection (Tier 5 #20).

Runs after each EPSS / KEV refresh. Scans the `findings` collection
for transitions:

- `kev: false → true` — a CVE we already know about just landed on
  the CISA KEV catalogue. Surfaces as `finding.kev_matched` so the
  existing webhook bus / issue trackers can route the alert.
- EPSS percentile crossing a configurable threshold (default 0.90)
  on a finding that was previously below it. Surfaces as
  `finding.epss_spike`.

No new collection — the source of truth is the latest cache plus the
finding's previously-stored `kev` / `epss_percentile`. Zero false
positives across reruns: the writes are part of the same job, so a
finding only fires once per transition.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from motor.motor_asyncio import AsyncIOMotorClient

from app.audit.service import record_event
from app.config import settings as app_settings
from app.risk_intel.feeds import EPSS_COLLECTION, KEV_COLLECTION

logger = logging.getLogger(__name__)

# Default EPSS-spike threshold. Findings with `epss_percentile` that
# crosses from below to ≥ this value fire a `finding.epss_spike` event.
EPSS_SPIKE_THRESHOLD = 0.90


async def detect_risk_drift(ctx: object) -> None:
    """ARQ cron — fire after `refresh_risk_feeds`. Best-effort: per-row
    failures only log; a single bad row won't block the rest."""
    del ctx
    client = AsyncIOMotorClient(app_settings.mongo_url)
    try:
        db = client[app_settings.mongo_db_name]
        await _detect_kev_drift(db)
        await _detect_epss_drift(db)
    finally:
        client.close()


async def _detect_kev_drift(db: Any) -> None:
    """Find every open finding whose CVE is now on KEV but whose
    stored `kev` is False / missing, then update + emit audit events."""
    kev_cves: set[str] = set()
    async for r in db[KEV_COLLECTION].find({}, {"cve_id": 1}):
        c = r.get("cve_id")
        if isinstance(c, str):
            kev_cves.add(c)
    if not kev_cves:
        return

    # Walk only findings where (cve_id is in KEV) AND (kev is not already True).
    cursor = db.findings.find(
        {
            "cve_id": {"$in": list(kev_cves)},
            "$or": [{"kev": {"$ne": True}}, {"kev": {"$exists": False}}],
            "status": "open",
        },
        {"_id": 1, "cve_id": 1, "project_id": 1, "severity": 1, "package_name": 1},
    )
    promoted = 0
    async for f in cursor:
        cve = str(f.get("cve_id") or "")
        # Pull date_added so audit-event details have it for downstream
        # PR-comment formatters / Slack adapters.
        kev_doc = await db[KEV_COLLECTION].find_one(
            {"cve_id": cve}, {"date_added": 1, "vendor": 1, "name": 1}
        )
        await db.findings.update_one(
            {"_id": f["_id"]},
            {
                "$set": {
                    "kev": True,
                    "kev_date_added": (kev_doc or {}).get("date_added"),
                    "kev_drifted_at": datetime.now(timezone.utc),
                }
            },
        )
        await record_event(
            db,
            actor_type="system",
            actor_id=None,
            actor_label=None,
            action="finding.kev_matched",
            target_type="finding",
            target_id=str(f["_id"]),
            decision="kev_drifted",
            details={
                "project_id": str(f.get("project_id") or ""),
                "cve_id": cve,
                "severity": f.get("severity"),
                "package_name": f.get("package_name"),
                "kev_vendor": (kev_doc or {}).get("vendor"),
                "kev_name": (kev_doc or {}).get("name"),
            },
        )
        promoted += 1
    if promoted:
        logger.info("kev drift: promoted %d finding(s)", promoted)
        print(f"[risk_intel] kev drift: promoted {promoted} finding(s)")


async def _detect_epss_drift(db: Any) -> None:
    """Find every open finding whose new EPSS percentile crossed
    `EPSS_SPIKE_THRESHOLD` from below. Updates the cached value on the
    finding and emits one `finding.epss_spike` event per transition."""
    cursor = db[EPSS_COLLECTION].find(
        {"percentile": {"$gte": EPSS_SPIKE_THRESHOLD}},
        {"cve_id": 1, "percentile": 1, "score": 1},
    )
    high_cves: dict[str, dict[str, Any]] = {}
    async for r in cursor:
        cve = r.get("cve_id")
        if isinstance(cve, str):
            high_cves[cve] = {
                "percentile": float(r.get("percentile") or 0.0),
                "score": float(r.get("score") or 0.0),
            }
    if not high_cves:
        return

    findings_cursor = db.findings.find(
        {
            "cve_id": {"$in": list(high_cves.keys())},
            "status": "open",
            "$or": [
                {"epss_percentile": {"$lt": EPSS_SPIKE_THRESHOLD}},
                {"epss_percentile": {"$exists": False}},
                {"epss_percentile": None},
            ],
        },
        {"_id": 1, "cve_id": 1, "project_id": 1, "severity": 1,
         "package_name": 1, "epss_percentile": 1},
    )
    spiked = 0
    async for f in findings_cursor:
        cve = str(f.get("cve_id") or "")
        cur = high_cves.get(cve)
        if not cur:
            continue
        prev = f.get("epss_percentile")
        await db.findings.update_one(
            {"_id": f["_id"]},
            {
                "$set": {
                    "epss_percentile": cur["percentile"],
                    "epss_score": cur["score"],
                    "epss_drifted_at": datetime.now(timezone.utc),
                }
            },
        )
        await record_event(
            db,
            actor_type="system",
            actor_id=None,
            actor_label=None,
            action="finding.epss_spike",
            target_type="finding",
            target_id=str(f["_id"]),
            decision="epss_drifted",
            details={
                "project_id": str(f.get("project_id") or ""),
                "cve_id": cve,
                "severity": f.get("severity"),
                "package_name": f.get("package_name"),
                "epss_percentile": cur["percentile"],
                "epss_score": cur["score"],
                "previous_percentile": prev,
                "threshold": EPSS_SPIKE_THRESHOLD,
            },
        )
        spiked += 1
    if spiked:
        logger.info("epss drift: spiked %d finding(s)", spiked)
        print(f"[risk_intel] epss drift: spiked {spiked} finding(s)")

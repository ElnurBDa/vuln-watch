"""Auto-trigger scans on per-project intervals (FR-01: continuous monitoring).

Wired as an ARQ cron job in `WorkerSettings.cron_jobs`. Wakes every
`SCHEDULER_TICK_MINUTES`, finds projects with `scan_interval_hours` set whose
last scan started ≥ that many hours ago, enqueues a default-pipeline scan, and
records `last_auto_scan_at` to keep the next tick from re-firing immediately.

Manually-triggered scans (via API) do not update `last_auto_scan_at`, which is
intentional — the schedule cadence is independent of ad-hoc runs so the project
still gets a guaranteed periodic baseline.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorClient

from app.config import settings


async def auto_trigger_scheduled_scans(ctx: object) -> None:
    """ARQ cron: enqueue scans for projects whose interval has elapsed."""
    pool = ctx.get("redis") if isinstance(ctx, dict) else None  # type: ignore[union-attr]
    client = AsyncIOMotorClient(settings.mongo_url)
    triggered: list[str] = []
    try:
        db = client[settings.mongo_db_name]
        now = datetime.now(timezone.utc)

        cursor = db.projects.find(
            {"scan_interval_hours": {"$gt": 0}},
            {
                "_id": 1,
                "scan_interval_hours": 1,
                "last_auto_scan_at": 1,
                "created_by": 1,
                "name": 1,
            },
        )
        async for proj in cursor:
            interval_h = int(proj.get("scan_interval_hours") or 0)
            if interval_h <= 0:
                continue
            last = proj.get("last_auto_scan_at")
            if isinstance(last, datetime) and (now - last) < timedelta(hours=interval_h):
                continue

            # Don't pile on if a scan is already in flight for this project.
            in_flight = await db.scans.count_documents(
                {"project_id": proj["_id"], "status": {"$in": ["pending", "running"]}}
            )
            if in_flight:
                continue

            scan_doc = {
                "project_id": proj["_id"],
                "status": "pending",
                "triggered_by": proj.get("created_by") or ObjectId(),
                "created_at": now,
                "started_at": None,
                "completed_at": None,
                "sbom_path": None,
                "total_components": 0,
                "total_findings": 0,
                "critical_count": 0,
                "high_count": 0,
                "medium_count": 0,
                "low_count": 0,
                "agent_log": [
                    {
                        "ts": now.isoformat(),
                        "message": (
                            f"Auto-scheduled scan (interval={interval_h}h)."
                        ),
                    }
                ],
                "error_message": None,
                "pipeline": None,
                "cancel_requested": False,
                "scheduled": True,
            }
            res = await db.scans.insert_one(scan_doc)
            sid = str(res.inserted_id)
            await db.projects.update_one(
                {"_id": proj["_id"]},
                {"$set": {"last_auto_scan_at": now, "updated_at": now}},
            )

            if pool is not None:
                await pool.enqueue_job("trigger_scan", sid)
                triggered.append(sid)

        if triggered:
            print(
                f"[scheduler] enqueued {len(triggered)} auto scan(s): "
                f"{', '.join(triggered)}"
            )
    finally:
        client.close()


def scheduler_diag_payload() -> str:
    """Compact JSON for /api/health-style introspection (debug only)."""
    return json.dumps(
        {"interval_minutes": settings.scheduler_tick_minutes},
        ensure_ascii=False,
    )

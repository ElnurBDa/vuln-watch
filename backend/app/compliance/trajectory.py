"""Longitudinal compliance coverage (Track H2).

Periodically snapshots per-(project, framework) coverage into a new
collection ``compliance_coverage_snapshots`` so we can plot per-control
coverage over time.

Each snapshot doc carries:

- ``project_id``     — None for workspace-wide
- ``framework``      — the framework id
- ``snapshot_date``  — UTC midnight of the day the cron ran
- ``controls_total`` / ``controls_covered``
- ``coverage``       — list of ``{control_id, finding_count}`` so we can
  render per-control series, not just the aggregate

Snapshot is idempotent on ``(project_id, framework, snapshot_date)`` —
re-running on the same UTC day overwrites instead of duplicating, which
keeps the read API simple.

Cron registration lives in :mod:`app.worker`. Read API lives in
:mod:`app.compliance.router` (``GET /trajectory/{framework}``).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId

from app.compliance.mappings import CONTROL_CATALOGUES, FRAMEWORK_LABELS, Framework
from app.compliance.service import build_report
from app.database import get_database

logger = logging.getLogger(__name__)


def _utc_midnight(now: datetime | None = None) -> datetime:
    n = now or datetime.now(timezone.utc)
    return n.replace(hour=0, minute=0, second=0, microsecond=0)


async def _ensure_indexes() -> None:
    db = get_database()
    await db.compliance_coverage_snapshots.create_index(
        [("project_id", 1), ("framework", 1), ("snapshot_date", -1)],
    )
    # Idempotency: one row per (project, framework, day).
    await db.compliance_coverage_snapshots.create_index(
        [("project_id", 1), ("framework", 1), ("snapshot_date", 1)],
        unique=True,
        name="uniq_project_framework_day",
    )


async def _snapshot_one(
    framework: Framework,
    project_id: str | None,
    snapshot_date: datetime,
) -> str:
    """Build a coverage report and persist a thin snapshot row."""
    db = get_database()
    rep = await build_report(framework, project_id)
    coverage = [
        {"control_id": c.control_id, "finding_count": c.finding_count}
        for c in rep.coverage
    ]
    doc = {
        "project_id": project_id,
        "framework": framework,
        "snapshot_date": snapshot_date,
        "controls_total": rep.controls_total,
        "controls_covered": rep.controls_covered,
        "total_open_findings": rep.total_open_findings,
        "coverage": coverage,
        "generated_at": datetime.now(timezone.utc),
    }
    res = await db.compliance_coverage_snapshots.update_one(
        {
            "project_id": project_id,
            "framework": framework,
            "snapshot_date": snapshot_date,
        },
        {"$set": doc},
        upsert=True,
    )
    return str(res.upserted_id) if res.upserted_id else "updated"


async def take_snapshots() -> dict[str, Any]:
    """Run a snapshot cycle: every framework × (workspace + each
    project). Idempotent per UTC day. Returns a counters dict so the
    cron's log line is informative.
    """
    db = get_database()
    await _ensure_indexes()

    snapshot_date = _utc_midnight()
    fw_ids = list(CONTROL_CATALOGUES.keys())

    counters = {"frameworks": len(fw_ids), "workspace_ok": 0, "project_ok": 0, "errors": 0}

    # Workspace snapshots first.
    for fw in fw_ids:
        try:
            await _snapshot_one(fw, None, snapshot_date)
            counters["workspace_ok"] += 1
        except Exception as exc:  # noqa: BLE001
            counters["errors"] += 1
            logger.warning("compliance trajectory workspace snapshot failed framework=%s: %s", fw, exc)

    # Per-project snapshots.
    project_ids: list[str] = []
    async for p in db.projects.find({}, {"_id": 1}):
        project_ids.append(str(p["_id"]))
    counters["projects"] = len(project_ids)

    for pid in project_ids:
        for fw in fw_ids:
            try:
                await _snapshot_one(fw, pid, snapshot_date)
                counters["project_ok"] += 1
            except Exception as exc:  # noqa: BLE001
                counters["errors"] += 1
                logger.warning(
                    "compliance trajectory project snapshot failed project=%s framework=%s: %s",
                    pid, fw, exc,
                )

    return counters


async def take_snapshots_job(ctx: object) -> None:
    """ARQ cron entry point — wraps :func:`take_snapshots` with a
    short-lived Mongo client (mirrors ``generate_scheduled_reports``)."""
    del ctx
    from motor.motor_asyncio import AsyncIOMotorClient

    from app.config import settings

    client = AsyncIOMotorClient(settings.mongo_url)
    try:
        import app.database as _db

        original = _db._client
        _db._client = client
        try:
            counters = await take_snapshots()
            logger.info("compliance trajectory snapshots ok: %s", counters)
            print(f"[compliance trajectory] snapshots: {counters}")
        except Exception as exc:  # noqa: BLE001
            logger.warning("compliance trajectory snapshot run failed: %s", exc)
            print(f"[compliance trajectory] failed: {exc!s}"[:500])
        finally:
            _db._client = original
    finally:
        client.close()


# ─── Read API helpers ─────────────────────────────────────────────────────


async def fetch_trajectory(
    framework: Framework,
    *,
    project_id: str | None = None,
    days: int = 90,
) -> dict[str, Any]:
    """Read the time series for one framework × scope.

    Returns headline coverage % over time + per-control series. Only
    controls that ever became covered (≥1 finding in any snapshot) are
    included to keep the response small.
    """
    db = get_database()
    proj_filter: dict[str, Any] = {"framework": framework}
    if project_id:
        try:
            ObjectId(project_id)  # validate shape only
        except Exception:  # noqa: BLE001
            return {"error": "invalid project_id"}
        proj_filter["project_id"] = project_id
    else:
        proj_filter["project_id"] = None

    cursor = (
        db.compliance_coverage_snapshots.find(proj_filter)
        .sort("snapshot_date", -1)
        .limit(max(1, days))
    )
    rows = [doc async for doc in cursor]
    rows.reverse()  # oldest → newest

    if not rows:
        return {
            "framework": framework,
            "framework_label": FRAMEWORK_LABELS[framework],
            "project_id": project_id,
            "n_snapshots": 0,
            "headline": [],
            "per_control": {},
            "note": "no snapshots yet — the weekly cron will populate this",
        }

    headline = [
        {
            "snapshot_date": r["snapshot_date"].isoformat(),
            "controls_covered": r.get("controls_covered", 0),
            "controls_total": r.get("controls_total", 0),
            "total_open_findings": r.get("total_open_findings", 0),
            "coverage_pct": round(
                100.0 * r.get("controls_covered", 0) / max(1, r.get("controls_total", 1)),
                2,
            ),
        }
        for r in rows
    ]

    # Per-control time series — only emit controls with non-zero
    # finding_count somewhere in the window so the JSON stays small.
    per_control: dict[str, list[dict[str, Any]]] = {}
    interesting: set[str] = set()
    for r in rows:
        for c in r.get("coverage", []):
            if c.get("finding_count", 0) > 0:
                interesting.add(c["control_id"])
    for cid in sorted(interesting):
        series: list[dict[str, Any]] = []
        for r in rows:
            d = r["snapshot_date"].isoformat()
            count = next(
                (
                    c.get("finding_count", 0)
                    for c in r.get("coverage", [])
                    if c.get("control_id") == cid
                ),
                0,
            )
            series.append({"snapshot_date": d, "finding_count": count})
        per_control[cid] = series

    return {
        "framework": framework,
        "framework_label": FRAMEWORK_LABELS[framework],
        "project_id": project_id,
        "n_snapshots": len(rows),
        "headline": headline,
        "per_control": per_control,
    }

"""List in-flight scans (Mongo-backed; worker updates status)."""

from __future__ import annotations

from typing import Any

from app.database import get_database
from app.jobs.models import JobQueueSummaryOut, PendingScanJobOut


async def queue_summary(limit: int = 30) -> JobQueueSummaryOut:
    db = get_database()
    lim = max(1, min(100, limit))
    q: dict[str, Any] = {"status": {"$in": ["pending", "running"]}}
    pending = await db.scans.count_documents({"status": "pending"})
    running = await db.scans.count_documents({"status": "running"})
    cursor = db.scans.find(q).sort([("created_at", -1)]).limit(lim)
    items: list[PendingScanJobOut] = []
    async for s in cursor:
        pid = s.get("project_id")
        pname = ""
        if pid:
            p = await db.projects.find_one({"_id": pid})
            if p:
                pname = str(p.get("name") or "")
        items.append(
            PendingScanJobOut(
                scan_id=str(s["_id"]),
                project_id=str(pid) if pid else "",
                project_name=pname,
                status=str(s.get("status", "")),
                created_at=s["created_at"],
                started_at=s.get("started_at"),
            )
        )
    return JobQueueSummaryOut(pending=pending, running=running, items=items)

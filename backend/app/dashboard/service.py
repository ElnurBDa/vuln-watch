from datetime import datetime, timedelta, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.config import settings
from app.database import get_database
from app.dashboard.models import (
    BurndownPoint,
    DashboardBurndownOut,
    DashboardMttrOut,
    DashboardRecentItem,
    DashboardRecentOut,
    DashboardStatsOut,
    DashboardTrendOut,
    MttrBucket,
    TrendPoint,
    TriageSlaSummary,
)

SEVERITY_KEYS = ("critical", "high", "medium", "low", "info")
STATUS_KEYS = ("open", "accepted", "resolved", "false_positive", "remediated")

_DEDUPED = {"dedupe_key": {"$exists": True}}

# Normalize grouped severities/statuses into API buckets (handles HIGH vs high, nulls, typos).
_SEV_SWITCH = {
    "branches": [
        {"case": {"$eq": ["$_norm", "critical"]}, "then": "critical"},
        {"case": {"$eq": ["$_norm", "high"]}, "then": "high"},
        {"case": {"$eq": ["$_norm", "medium"]}, "then": "medium"},
        {"case": {"$eq": ["$_norm", "low"]}, "then": "low"},
        {"case": {"$eq": ["$_norm", "info"]}, "then": "info"},
    ],
    "default": "info",
}

_ST_SWITCH = {
    "branches": [
        {"case": {"$eq": ["$_norm", "open"]}, "then": "open"},
        {"case": {"$eq": ["$_norm", "accepted"]}, "then": "accepted"},
        {"case": {"$eq": ["$_norm", "resolved"]}, "then": "resolved"},
        {"case": {"$eq": ["$_norm", "false_positive"]}, "then": "false_positive"},
        {"case": {"$eq": ["$_norm", "false positive"]}, "then": "false_positive"},
        {"case": {"$eq": ["$_norm", "remediated"]}, "then": "remediated"},
    ],
    "default": "open",
}

# Coerce any BSON type to trimmed lowercase string (avoids $toLower errors on non-strings).
_STR = {
    "$trim": {
        "input": {
            "$convert": {"input": "$severity", "to": "string", "onError": "", "onNull": ""}
        }
    }
}
_ST_STR = {
    "$trim": {
        "input": {
            "$convert": {"input": "$status", "to": "string", "onError": "", "onNull": ""}
        }
    }
}


async def get_dashboard_stats() -> DashboardStatsOut:
    db = get_database()
    total_findings = await db.findings.count_documents(_DEDUPED)
    open_findings = await db.findings.count_documents({**_DEDUPED, "status": "open"})
    projects_count = await db.projects.count_documents({})
    scans_count = await db.scans.count_documents({})

    sev: dict[str, int] = {k: 0 for k in SEVERITY_KEYS}
    st: dict[str, int] = {k: 0 for k in STATUS_KEYS}

    sev_cur = db.findings.aggregate(
        [
            {"$match": _DEDUPED},
            {"$addFields": {"_norm": {"$toLower": _STR}}},
            {"$addFields": {"sev_bucket": {"$switch": _SEV_SWITCH}}},
            {"$group": {"_id": "$sev_bucket", "c": {"$sum": 1}}},
        ]
    )
    async for row in sev_cur:
        key = row.get("_id")
        if isinstance(key, str) and key in sev:
            sev[key] = int(row.get("c", 0))

    st_cur = db.findings.aggregate(
        [
            {"$match": _DEDUPED},
            {"$addFields": {"_norm": {"$toLower": _ST_STR}}},
            {"$addFields": {"st_bucket": {"$switch": _ST_SWITCH}}},
            {"$group": {"_id": "$st_bucket", "c": {"$sum": 1}}},
        ]
    )
    async for row in st_cur:
        key = row.get("_id")
        if isinstance(key, str) and key in st:
            st[key] = int(row.get("c", 0))

    return DashboardStatsOut(
        total_findings=total_findings,
        open_findings=open_findings,
        projects_count=projects_count,
        scans_count=scans_count,
        severity=sev,
        status=st,
        triage_sla=await _get_triage_sla_summary(db),
    )


async def _get_triage_sla_summary(db: Any, *, window: int = 50) -> TriageSlaSummary:
    """FR-12: roll up the last `window` terminal scans for SLA breach reporting."""
    cur = (
        db.scans.find(
            {
                "status": {"$in": ["completed", "failed"]},
                "triage_duration_sec": {"$type": "number"},
            },
            {"triage_duration_sec": 1, "triage_sla_breached": 1, "completed_at": 1},
        )
        .sort("completed_at", -1)
        .limit(window)
    )
    durations: list[float] = []
    breached = 0
    last_breach: datetime | None = None
    async for doc in cur:
        d = doc.get("triage_duration_sec")
        if isinstance(d, (int, float)):
            durations.append(float(d))
        if doc.get("triage_sla_breached"):
            breached += 1
            ts = doc.get("completed_at")
            if isinstance(ts, datetime) and (last_breach is None or ts > last_breach):
                last_breach = ts

    def _percentile(values: list[float], pct: float) -> float | None:
        if not values:
            return None
        s = sorted(values)
        k = max(0, min(len(s) - 1, int(round((pct / 100.0) * (len(s) - 1)))))
        return round(s[k], 2)

    return TriageSlaSummary(
        sla_seconds=int(settings.triage_sla_seconds),
        window_scans=len(durations),
        breached_scans=breached,
        p50_seconds=_percentile(durations, 50),
        p95_seconds=_percentile(durations, 95),
        last_breach_at=last_breach,
    )


async def get_recent_findings(limit: int) -> DashboardRecentOut:
    db = get_database()
    cursor = (
        db.findings.find(_DEDUPED)
        .sort([("last_seen_at", -1), ("updated_at", -1)])
        .limit(limit)
    )
    items: list[DashboardRecentItem] = []
    async for f in cursor:
        sid_disp = f.get("last_seen_scan_id") or f.get("scan_id")
        scan_id_str = str(sid_disp) if sid_disp is not None else ""
        items.append(
            DashboardRecentItem(
                id=str(f["_id"]),
                scan_id=scan_id_str,
                cve_id=f.get("cve_id"),
                severity=f.get("severity"),
                status=str(f.get("status", "open")),
                created_at=f.get("created_at"),
            )
        )
    return DashboardRecentOut(items=items)


async def get_findings_trend(days: int) -> DashboardTrendOut:
    db = get_database()
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=days)

    pipeline: list[dict[str, Any]] = [
        {"$match": _DEDUPED},
        {
            "$addFields": {
                "trend_ts": {"$ifNull": ["$first_seen_at", "$created_at"]},
            }
        },
        {"$match": {"trend_ts": {"$gte": start}}},
        {
            "$group": {
                "_id": {
                    "$dateToString": {"format": "%Y-%m-%d", "date": "$trend_ts"},
                },
                "count": {"$sum": 1},
            }
        },
        {"$sort": {"_id": 1}},
    ]

    counts_by_day: dict[str, int] = {}
    cur = db.findings.aggregate(pipeline)
    async for row in cur:
        d = row.get("_id")
        if isinstance(d, str):
            counts_by_day[d] = int(row.get("count", 0))

    points: list[TrendPoint] = []
    for i in range(days):
        day = (start.date() + timedelta(days=i)).isoformat()
        points.append(TrendPoint(date=day, count=counts_by_day.get(day, 0)))

    return DashboardTrendOut(days=days, points=points)


# ─── Tier 4 #17: MTTR + burn-down ─────────────────────────────────────────


_NORM_SEV = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
}


def _norm_severity(raw: Any) -> str:
    return _NORM_SEV.get(str(raw or "info").strip().lower(), "info")


def _project_oid_or_400(project_id: str | None) -> ObjectId | None:
    if not project_id:
        return None
    try:
        return ObjectId(project_id)
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail="Invalid project_id") from exc


def _percentile(values: list[float], q: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    if len(s) == 1:
        return float(s[0])
    k = (len(s) - 1) * q
    lo = int(k)
    hi = min(lo + 1, len(s) - 1)
    return float(s[lo] + (s[hi] - s[lo]) * (k - lo))


async def get_findings_mttr(
    days: int, project_id: str | None
) -> DashboardMttrOut:
    """Mean Time To Remediate, computed over findings whose
    `remediated_at` falls within the trailing window. Time-to-remediate
    is `remediated_at - first_seen_at` (clamped to ≥ 0).

    Findings without a `first_seen_at` are skipped — they were created
    before that field was added and don't contribute meaningful data.
    """
    db = get_database()
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, min(days, 365)))
    q: dict[str, Any] = {
        "remediated_at": {"$gte": cutoff},
        "first_seen_at": {"$exists": True, "$ne": None},
    }
    poid = _project_oid_or_400(project_id)
    if poid is not None:
        q["project_id"] = poid

    by_sev: dict[str, list[float]] = {k: [] for k in ("critical", "high", "medium", "low", "info")}
    overall: list[float] = []

    cursor = db.findings.find(
        q,
        {"severity": 1, "first_seen_at": 1, "remediated_at": 1},
    )
    async for f in cursor:
        first = f.get("first_seen_at")
        rem = f.get("remediated_at")
        if not isinstance(first, datetime) or not isinstance(rem, datetime):
            continue
        if first.tzinfo is None:
            first = first.replace(tzinfo=timezone.utc)
        if rem.tzinfo is None:
            rem = rem.replace(tzinfo=timezone.utc)
        secs = max(0.0, (rem - first).total_seconds())
        sev = _norm_severity(f.get("severity"))
        by_sev[sev].append(secs)
        overall.append(secs)

    buckets: list[MttrBucket] = []
    for sev_key in ("critical", "high", "medium", "low", "info"):
        v = by_sev[sev_key]
        if not v:
            buckets.append(
                MttrBucket(
                    severity=sev_key,
                    sample_size=0,
                    mean_seconds=None,
                    median_seconds=None,
                    p95_seconds=None,
                )
            )
            continue
        buckets.append(
            MttrBucket(
                severity=sev_key,
                sample_size=len(v),
                mean_seconds=round(sum(v) / len(v), 2),
                median_seconds=round(_percentile(v, 0.5) or 0.0, 2),
                p95_seconds=round(_percentile(v, 0.95) or 0.0, 2),
            )
        )

    return DashboardMttrOut(
        days=days,
        project_id=project_id,
        overall_mean_seconds=(round(sum(overall) / len(overall), 2) if overall else None),
        overall_median_seconds=(round(_percentile(overall, 0.5) or 0.0, 2) if overall else None),
        overall_sample_size=len(overall),
        by_severity=buckets,
    )


async def get_findings_burndown(
    days: int, project_id: str | None
) -> DashboardBurndownOut:
    """Daily count of OPEN findings split by severity, for the trailing
    `days` window. Open at day D means
    ``first_seen_at <= D AND (remediated_at is null OR remediated_at > D)``.

    Computed in Python rather than via the aggregation pipeline because
    we already have to walk every relevant finding once and then bucket
    over D days; doing N day-shaped pipelines would be N× the round
    trips for no gain.
    """
    days = max(1, min(days, 90))
    db = get_database()
    today = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    start = today - timedelta(days=days - 1)
    end_inclusive = today + timedelta(days=1)

    poid = _project_oid_or_400(project_id)
    q: dict[str, Any] = {
        "first_seen_at": {"$exists": True, "$ne": None, "$lt": end_inclusive},
        "$or": [
            {"remediated_at": None},
            {"remediated_at": {"$exists": False}},
            {"remediated_at": {"$gt": start}},
        ],
    }
    if poid is not None:
        q["project_id"] = poid

    cursor = db.findings.find(
        q, {"severity": 1, "first_seen_at": 1, "remediated_at": 1}
    )

    buckets: list[dict[str, Any]] = []
    async for f in cursor:
        first = f.get("first_seen_at")
        rem = f.get("remediated_at")
        if not isinstance(first, datetime):
            continue
        if first.tzinfo is None:
            first = first.replace(tzinfo=timezone.utc)
        if isinstance(rem, datetime) and rem.tzinfo is None:
            rem = rem.replace(tzinfo=timezone.utc)
        buckets.append(
            {
                "first": first,
                "rem": rem if isinstance(rem, datetime) else None,
                "sev": _norm_severity(f.get("severity")),
            }
        )

    points: list[BurndownPoint] = []
    for i in range(days):
        d = start + timedelta(days=i)
        d_end = d + timedelta(days=1)
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for b in buckets:
            if b["first"] >= d_end:
                continue
            r = b["rem"]
            if r is not None and r < d_end:
                continue
            counts[b["sev"]] += 1
        points.append(
            BurndownPoint(
                date=d.date().isoformat(),
                critical=counts["critical"],
                high=counts["high"],
                medium=counts["medium"],
                low=counts["low"],
                info=counts["info"],
            )
        )
    return DashboardBurndownOut(days=days, project_id=project_id, points=points)

"""B3: does the reachability heuristic actually add signal?

Walks the production findings collection, splits it by ``reachability``
bucket, and computes — within each bucket — the rate of "things that
later turned out to be real risk":

* fraction with KEV (CISA Known-Exploited)
* fraction with KEV added *after* the finding was first seen
  (post-hoc escalation — strongest evidence the demote was wrong)
* fraction whose human-triage status is ``resolved`` / ``remediated`` /
  ``accepted`` (real)
* fraction whose status is ``false_positive``
* mean / median EPSS percentile

The interesting comparison is reachable-bucket-rate vs
unreachable-bucket-rate. If the rates are similar, the heuristic is
adding zero signal — that itself is a publishable result.
"""

from __future__ import annotations

from datetime import datetime
from statistics import mean, median
from typing import Any

from bson import ObjectId

from app.database import get_database


_BUCKETS = ("reachable", "unreachable", "unknown")
_REAL_STATUSES = {"resolved", "remediated", "accepted"}


def _project_filter(project_id: str | None) -> dict[str, Any]:
    if not project_id:
        return {}
    try:
        return {"project_id": ObjectId(project_id)}
    except Exception:  # noqa: BLE001
        return {"_no_match_": True}


async def compute_followup(project_id: str | None = None) -> dict[str, Any]:
    db = get_database()
    base = _project_filter(project_id)
    total = await db.findings.count_documents(base)

    bucket_stats: dict[str, dict[str, Any]] = {}
    for bucket in _BUCKETS:
        f: dict[str, Any] = {**base, "reachability": bucket}
        n = await db.findings.count_documents(f)
        if n == 0:
            bucket_stats[bucket] = {
                "n": 0,
                "kev_rate": 0.0,
                "kev_added_after_seen_rate": 0.0,
                "real_status_rate": 0.0,
                "false_positive_rate": 0.0,
                "mean_epss_percentile": None,
                "median_epss_percentile": None,
            }
            continue

        n_kev = await db.findings.count_documents({**f, "kev": True})

        # KEV added after first_seen — boolean field set in collect_risk_rows;
        # here we do the comparison server-side via $expr.
        n_kev_after = await db.findings.count_documents(
            {
                **f,
                "kev": True,
                "kev_date_added": {"$ne": None},
                "first_seen_at": {"$ne": None},
                "$expr": {"$gt": ["$kev_date_added", "$first_seen_at"]},
            }
        )

        n_real = await db.findings.count_documents(
            {**f, "status": {"$in": list(_REAL_STATUSES)}}
        )
        n_fp = await db.findings.count_documents(
            {**f, "status": "false_positive"}
        )

        # EPSS — pull only the percentile, average client-side. Bound the
        # cursor at 50k to keep the route bounded.
        epss_vals: list[float] = []
        cursor = db.findings.find(
            {**f, "epss_percentile": {"$ne": None}},
            {"epss_percentile": 1},
        ).limit(50_000)
        async for d in cursor:
            try:
                epss_vals.append(float(d["epss_percentile"]))
            except (KeyError, TypeError, ValueError):
                continue

        bucket_stats[bucket] = {
            "n": n,
            "kev_count": n_kev,
            "kev_rate": round(n_kev / n, 4) if n else 0.0,
            "kev_added_after_seen_count": n_kev_after,
            "kev_added_after_seen_rate": round(n_kev_after / n, 4) if n else 0.0,
            "real_status_count": n_real,
            "real_status_rate": round(n_real / n, 4) if n else 0.0,
            "false_positive_count": n_fp,
            "false_positive_rate": round(n_fp / n, 4) if n else 0.0,
            "mean_epss_percentile": (
                round(mean(epss_vals), 4) if epss_vals else None
            ),
            "median_epss_percentile": (
                round(median(epss_vals), 4) if epss_vals else None
            ),
        }

    # Headline: ratio of real-evidence rates between unreachable and reachable.
    r = bucket_stats.get("reachable") or {}
    u = bucket_stats.get("unreachable") or {}
    interp_lines: list[str] = []

    def _ratio(num: float, denom: float) -> float | None:
        if denom <= 0:
            return None
        return round(num / denom, 4)

    headline = {
        "kev_rate_ratio_unreachable_over_reachable": _ratio(
            float(u.get("kev_rate") or 0), float(r.get("kev_rate") or 0)
        ),
        "kev_added_after_seen_ratio_unreachable_over_reachable": _ratio(
            float(u.get("kev_added_after_seen_rate") or 0),
            float(r.get("kev_added_after_seen_rate") or 0),
        ),
        "real_status_ratio_unreachable_over_reachable": _ratio(
            float(u.get("real_status_rate") or 0),
            float(r.get("real_status_rate") or 0),
        ),
    }
    if (r.get("n") or 0) and (u.get("n") or 0):
        interp_lines.append(
            "If unreachable / reachable ratios are near 1, the demote-on-"
            "unreachable lever isn't separating signal from noise."
        )
        interp_lines.append(
            "If real_status_ratio is well below 1 but kev_rate_ratio is "
            "near 1, the heuristic helps human triage but not exploit-"
            "evidence prediction (or vice versa)."
        )
    else:
        interp_lines.append(
            "Need both reachable and unreachable buckets populated for the "
            "headline ratios to be meaningful."
        )

    return {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "scope_project_id": project_id,
        "n_findings_in_scope": total,
        "buckets": bucket_stats,
        "headline_unreachable_vs_reachable": headline,
        "interpretation": interp_lines,
    }

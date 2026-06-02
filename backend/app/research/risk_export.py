"""Per-finding research export (Track A1).

Streams one row per finding with every input that feeds
``compute_risk_score``, the resulting ``risk_score_breakdown`` components,
and the human-triage outcome — the source data for risk-formula
calibration / ablation / learned-weight experiments.

Designed to be downloadable directly as CSV for off-platform analysis,
and consumed in-process by :mod:`app.research.risk_ablation` and
:mod:`app.research.risk_logreg` (one query, three uses).
"""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId

from app.database import get_database


_REAL_STATUSES = {"resolved", "remediated", "accepted"}
_FP_STATUSES = {"false_positive"}


def _outcome_label(status: str | None) -> str:
    s = (status or "").strip().lower()
    if s in _REAL_STATUSES:
        return "real"
    if s in _FP_STATUSES:
        return "false_positive"
    return "open"


def _sec_between(later: datetime | None, earlier: datetime | None) -> float | None:
    if not later or not earlier:
        return None
    try:
        return round((later - earlier).total_seconds(), 2)
    except TypeError:
        return None


async def collect_risk_rows(
    *,
    project_id: str | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Pull every finding (optionally project-scoped) and emit a flat
    research row per finding. ``risk_score_breakdown`` is unpacked into
    discrete columns so the CSV is rectangular.

    Heavy queries are bounded by ``limit`` (max rows). Project metadata
    (exposure / criticality) is loaded once into a lookup.
    """
    db = get_database()
    now = datetime.now(timezone.utc)

    proj_filter: dict[str, Any] = {}
    if project_id:
        try:
            proj_filter = {"_id": ObjectId(project_id)}
        except Exception:  # noqa: BLE001
            return []
    proj_meta: dict[str, dict[str, Any]] = {}
    async for p in db.projects.find(
        proj_filter, {"exposure": 1, "business_criticality": 1, "name": 1}
    ):
        proj_meta[str(p["_id"])] = p

    f_filter: dict[str, Any] = {}
    if project_id:
        try:
            f_filter["project_id"] = ObjectId(project_id)
        except Exception:  # noqa: BLE001
            return []

    cursor = db.findings.find(
        f_filter,
        {
            "_id": 1,
            "project_id": 1,
            "last_seen_scan_id": 1,
            "cve_id": 1,
            "kind": 1,
            "package_name": 1,
            "severity": 1,
            "cvss_score": 1,
            "reachability": 1,
            "epss_score": 1,
            "epss_percentile": 1,
            "kev": 1,
            "kev_date_added": 1,
            "risk_score": 1,
            "risk_score_breakdown": 1,
            "risk_scored_at": 1,
            "status": 1,
            "first_seen_at": 1,
            "last_seen_at": 1,
            "remediated_at": 1,
            "created_at": 1,
            "updated_at": 1,
            "dependency_depth": 1,
            "finding_source": 1,
        },
    )

    rows: list[dict[str, Any]] = []
    async for f in cursor:
        if limit is not None and len(rows) >= limit:
            break
        proj = proj_meta.get(str(f.get("project_id"))) or {}
        b = f.get("risk_score_breakdown") or {}
        first_seen = f.get("first_seen_at")
        kev_added = f.get("kev_date_added")
        rows.append(
            {
                "finding_id": str(f["_id"]),
                "project_id": str(f.get("project_id") or ""),
                "project_name": str(proj.get("name") or ""),
                "scan_id": (
                    str(f["last_seen_scan_id"])
                    if f.get("last_seen_scan_id")
                    else ""
                ),
                "cve_id": f.get("cve_id"),
                "kind": f.get("kind") or "vulnerability",
                "package_name": f.get("package_name"),
                "finding_source": f.get("finding_source"),
                "dependency_depth": f.get("dependency_depth"),
                # Inputs to the formula
                "severity": f.get("severity"),
                "cvss_score": f.get("cvss_score"),
                "reachability": f.get("reachability"),
                "epss_score": f.get("epss_score"),
                "epss_percentile": f.get("epss_percentile"),
                "kev": bool(f.get("kev")) if f.get("kev") is not None else None,
                "kev_date_added": kev_added,
                "exposure": proj.get("exposure"),
                "criticality": proj.get("business_criticality"),
                # Output + breakdown
                "risk_score": f.get("risk_score"),
                "breakdown_base": b.get("base"),
                "breakdown_severity_key": b.get("severity_key"),
                "breakdown_reach_mult": b.get("reach_mult"),
                "breakdown_reach_key": b.get("reach_key"),
                "breakdown_epss_mult": b.get("epss_mult"),
                "breakdown_kev_mult": b.get("kev_mult"),
                "breakdown_exposure_mult": b.get("exposure_mult"),
                "breakdown_exposure_key": b.get("exposure_key"),
                "breakdown_crit_mult": b.get("crit_mult"),
                "breakdown_raw": b.get("raw"),
                "breakdown_kev_floor_applied": b.get("kev_floor_applied"),
                "risk_scored_at": f.get("risk_scored_at"),
                # Outcome
                "status": f.get("status"),
                "outcome_label": _outcome_label(f.get("status")),
                "first_seen_at": first_seen,
                "last_seen_at": f.get("last_seen_at"),
                "remediated_at": f.get("remediated_at"),
                "created_at": f.get("created_at"),
                "updated_at": f.get("updated_at"),
                # Derived
                "age_seconds": _sec_between(now, first_seen),
                "ttr_seconds": _sec_between(f.get("remediated_at"), first_seen),
                "kev_added_after_seen": (
                    bool(kev_added and first_seen and kev_added > first_seen)
                    if (kev_added and first_seen)
                    else None
                ),
            }
        )
    return rows


def rows_to_csv(rows: list[dict[str, Any]]) -> str:
    if not rows:
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["message"])
        w.writerow(["no findings matched"])
        return buf.getvalue()
    # Stable column order from first row's keys.
    fieldnames = list(rows[0].keys())
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fieldnames)
    w.writeheader()
    for r in rows:
        flat = {}
        for k, v in r.items():
            if isinstance(v, datetime):
                flat[k] = v.isoformat()
            else:
                flat[k] = v
        w.writerow(flat)
    return buf.getvalue()

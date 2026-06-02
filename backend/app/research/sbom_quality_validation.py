"""Track F3 — SBOM-quality score validation.

The ``scans.sbom_quality`` field is computed by
:func:`app.scan_tools.quality.assess_sbom_quality` and stamped on every
completed scan. It's a 3-level coarse signal (``ok`` / ``warn`` /
``bad``); this module checks what it actually correlates with on the
production data:

* component count distribution per quality bucket
* finding count distribution per quality bucket
* per-pipeline-flag relationship (full_git_clone / transitive_enabled)
* per-ecosystem skew (which ecosystems consistently land in ``warn``
  or ``bad``)

Endpoint: ``GET /api/research/sbom-quality-validation[?project_id=…]``.
"""

from __future__ import annotations

from collections import Counter
from statistics import mean, median, pstdev
from typing import Any

from bson import ObjectId

from app.database import get_database


_BUCKETS = ("ok", "warn", "bad")


def _summarise(xs: list[float]) -> dict[str, Any]:
    if not xs:
        return {"n": 0, "mean": None, "median": None, "stdev": None, "min": None, "max": None}
    return {
        "n": len(xs),
        "mean": round(mean(xs), 2),
        "median": round(median(xs), 2),
        "stdev": round(pstdev(xs), 2) if len(xs) > 1 else 0.0,
        "min": round(min(xs), 2),
        "max": round(max(xs), 2),
    }


async def compute_sbom_quality_validation(
    project_id: str | None = None,
) -> dict[str, Any]:
    db = get_database()
    base: dict[str, Any] = {"status": "completed", "sbom_quality": {"$ne": None}}
    if project_id:
        try:
            base["project_id"] = ObjectId(project_id)
        except Exception:  # noqa: BLE001
            return {"error": "invalid project_id"}

    proj = {
        "_id": 1,
        "project_id": 1,
        "sbom_quality": 1,
        "total_components": 1,
        "total_findings": 1,
        "critical_count": 1,
        "high_count": 1,
        "medium_count": 1,
        "low_count": 1,
        "pipeline": 1,
    }
    cursor = db.scans.find(base, proj)

    by_bucket: dict[str, dict[str, list[float]]] = {
        b: {
            "components": [],
            "findings": [],
            "criticals": [],
            "highs": [],
        }
        for b in _BUCKETS
    }
    flag_counts: dict[str, dict[str, Counter]] = {
        b: {"full_git_clone": Counter(), "transitive_enabled": Counter()}
        for b in _BUCKETS
    }
    n_scans_by_bucket: Counter = Counter()

    async for s in cursor:
        bucket = s.get("sbom_quality")
        if bucket not in _BUCKETS:
            continue
        n_scans_by_bucket[bucket] += 1
        by_bucket[bucket]["components"].append(float(s.get("total_components") or 0))
        by_bucket[bucket]["findings"].append(float(s.get("total_findings") or 0))
        by_bucket[bucket]["criticals"].append(float(s.get("critical_count") or 0))
        by_bucket[bucket]["highs"].append(float(s.get("high_count") or 0))

        pl = s.get("pipeline") or {}
        for flag in ("full_git_clone", "transitive_enabled"):
            v = bool(pl.get(flag)) if pl.get(flag) is not None else False
            flag_counts[bucket][flag][str(v)] += 1

    # Per-ecosystem skew — derive ecosystem from the components
    # collection (most-populous purl ecosystem per scan), so we don't
    # need to materialise the whole SBOM here.
    ecosystem_skew: dict[str, dict[str, int]] = {b: {} for b in _BUCKETS}
    for bucket in _BUCKETS:
        if n_scans_by_bucket.get(bucket, 0) == 0:
            continue
        # Sample at most 200 scans per bucket — enough to characterise
        # the distribution without materialising every SBOM.
        sample_cursor = db.scans.find(
            {**base, "sbom_quality": bucket}, {"_id": 1}
        ).limit(200)
        sample_ids: list[Any] = [s["_id"] async for s in sample_cursor]
        if not sample_ids:
            continue
        eco_pipeline = [
            {"$match": {"scan_id": {"$in": sample_ids}, "purl": {"$ne": None}}},
            {
                "$project": {
                    "ecosystem": {
                        "$arrayElemAt": [
                            {"$split": [{"$substrCP": ["$purl", 4, 256]}, "/"]},
                            0,
                        ]
                    }
                }
            },
            {"$group": {"_id": "$ecosystem", "n": {"$sum": 1}}},
        ]
        async for row in db.sbom_components.aggregate(eco_pipeline):
            eco = (row.get("_id") or "").lower()
            if not eco:
                continue
            ecosystem_skew[bucket][eco] = (
                ecosystem_skew[bucket].get(eco, 0) + int(row.get("n", 0))
            )

    out: dict[str, Any] = {
        "scope_project_id": project_id,
        "n_scans_by_bucket": dict(n_scans_by_bucket),
        "components": {b: _summarise(by_bucket[b]["components"]) for b in _BUCKETS},
        "findings": {b: _summarise(by_bucket[b]["findings"]) for b in _BUCKETS},
        "criticals": {b: _summarise(by_bucket[b]["criticals"]) for b in _BUCKETS},
        "highs": {b: _summarise(by_bucket[b]["highs"]) for b in _BUCKETS},
        "pipeline_flag_distribution": {
            b: {f: dict(c) for f, c in flag_counts[b].items()} for b in _BUCKETS
        },
        "ecosystem_skew": ecosystem_skew,
        "interpretation": (
            "Compare components.{bad,warn,ok} means — bad-bucket scans "
            "should have meaningfully smaller SBOMs (the heuristic flags "
            "zero-component or shallow-clone outcomes). If bad-bucket "
            "scans are tied to specific ecosystems or to "
            "full_git_clone=false, that's an actionable lever."
        ),
    }
    return out

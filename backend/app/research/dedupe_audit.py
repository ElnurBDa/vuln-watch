"""Dedupe efficacy audit (Track G2).

Quantifies what the project-level dedupe pipeline (master ``findings`` +
post-sync ``_consolidate_duplicate_findings``) actually does on real data.

Two angles:

1. **Compression ratio.** ``scans.total_findings_raw`` is the raw row
   count Trivy / OSV emitted; ``scans.total_findings`` is the deduped
   count this scan contributed to the project's master rows. The ratio
   ``raw / distinct`` is a workspace-wide signal of how much noise the
   dedupe layer is removing.

2. **Candidate false-merges.** A master finding is "suspicious" if the
   per-scan rows it groups disagree on values that should be stable — in
   particular ``severity`` and ``fixed_version``. Disagreement here is
   the strong signal that two genuinely-different vulns got collapsed
   into one row, or that scanner drift lost data.

We don't claim "this IS a false merge" — that needs human review. We
hand the auditor a ranked list of candidates (most disagreement first)
plus the raw values, so they can spot-check.

Pure aggregation; runs against the existing collections.
"""

from __future__ import annotations

import statistics
from typing import Any

from bson import ObjectId

from app.database import get_database


def _safe_ratio(num: float, den: float) -> float | None:
    if den <= 0:
        return None
    return round(num / den, 4)


async def _summary_for_scope(
    *,
    project_id: str | None,
) -> dict[str, Any]:
    """Workspace-wide or per-project compression numbers from
    ``scans.total_findings_raw`` vs ``scans.total_findings``."""
    db = get_database()
    match: dict[str, Any] = {
        "status": "completed",
        "total_findings_raw": {"$exists": True, "$type": "number"},
    }
    if project_id:
        try:
            match["project_id"] = ObjectId(project_id)
        except Exception:  # noqa: BLE001
            return {"n_scans": 0, "note": "invalid project_id"}

    raws: list[int] = []
    distincts: list[int] = []
    ratios: list[float] = []
    async for s in db.scans.find(
        match, {"total_findings_raw": 1, "total_findings": 1}
    ):
        r = s.get("total_findings_raw")
        d = s.get("total_findings")
        if not isinstance(r, (int, float)) or not isinstance(d, (int, float)):
            continue
        raws.append(int(r))
        distincts.append(int(d))
        if d > 0:
            ratios.append(r / d)

    if not raws:
        return {"n_scans": 0, "note": "no scans with total_findings_raw recorded"}

    total_raw = sum(raws)
    total_distinct = sum(distincts)
    return {
        "n_scans": len(raws),
        "raw_rows_total": total_raw,
        "distinct_rows_total": total_distinct,
        "compression_ratio": _safe_ratio(total_raw, total_distinct),
        "rows_collapsed": max(total_raw - total_distinct, 0),
        "per_scan_ratio_mean": round(statistics.fmean(ratios), 4) if ratios else None,
        "per_scan_ratio_median": (
            round(statistics.median(ratios), 4) if ratios else None
        ),
        "per_scan_ratio_max": round(max(ratios), 4) if ratios else None,
    }


async def _candidate_false_merges(
    *,
    project_id: str | None,
    limit: int,
) -> list[dict[str, Any]]:
    """Find master ``findings`` whose ``scan_findings`` rows disagree on
    severity or fixed_version. Ranked by number of distinct severities
    seen, then by occurrence count."""
    db = get_database()

    match: dict[str, Any] = {}
    if project_id:
        try:
            match["project_id"] = ObjectId(project_id)
        except Exception:  # noqa: BLE001
            return []

    # Pull master findings in batches; for each, check the
    # scan_findings rows that share the dedupe_key. Limit how many we
    # inspect to keep the endpoint cheap (200 worst suspects is plenty
    # for an auditor pass).
    inspect_cap = 5_000
    candidates: list[dict[str, Any]] = []
    seen = 0
    async for f in db.findings.find(
        match,
        {
            "_id": 1,
            "project_id": 1,
            "dedupe_key": 1,
            "cve_id": 1,
            "package_name": 1,
            "kind": 1,
            "severity": 1,
            "fixed_version": 1,
        },
    ):
        if seen >= inspect_cap:
            break
        dk = f.get("dedupe_key")
        if not dk:
            continue
        seen += 1

        sf_match = {"project_id": f.get("project_id"), "dedupe_key": dk}
        sevs: set[str] = set()
        fixes: set[str] = set()
        scans_seen: set[str] = set()
        async for sf in db.scan_findings.find(
            sf_match, {"severity": 1, "fixed_version": 1, "scan_id": 1}
        ):
            sev = (sf.get("severity") or "").strip().lower()
            if sev:
                sevs.add(sev)
            fx = (sf.get("fixed_version") or "").strip()
            if fx:
                fixes.add(fx)
            sid = sf.get("scan_id")
            if sid:
                scans_seen.add(str(sid))

        n_sev = len(sevs)
        n_fix = len(fixes)
        if n_sev <= 1 and n_fix <= 1:
            continue
        candidates.append(
            {
                "finding_id": str(f["_id"]),
                "project_id": str(f.get("project_id") or ""),
                "dedupe_key": dk,
                "cve_id": f.get("cve_id"),
                "package_name": f.get("package_name"),
                "kind": f.get("kind") or "vulnerability",
                "master_severity": f.get("severity"),
                "master_fixed_version": f.get("fixed_version"),
                "distinct_severities_observed": sorted(sevs),
                "distinct_fixed_versions_observed": sorted(fixes),
                "n_scans_grouped": len(scans_seen),
                "disagreement_rank": n_sev * 10 + n_fix,
            }
        )

    candidates.sort(
        key=lambda c: (
            -c["disagreement_rank"],
            -c["n_scans_grouped"],
        )
    )
    return candidates[:limit]


async def run_dedupe_audit(
    *,
    project_id: str | None = None,
    candidate_limit: int = 50,
) -> dict[str, Any]:
    summary = await _summary_for_scope(project_id=project_id)
    candidates = await _candidate_false_merges(
        project_id=project_id, limit=candidate_limit
    )
    return {
        "scope_project_id": project_id,
        "summary": summary,
        "candidate_false_merges": {
            "n": len(candidates),
            "items": candidates,
        },
        "interpretation": (
            "compression_ratio = raw_rows_total / distinct_rows_total. "
            "1.0 means the dedupe pass collapsed nothing; values > 1.0 "
            "mean the pipeline is removing noise. "
            "candidate_false_merges lists master findings whose underlying "
            "per-scan rows disagree on severity or fixed_version — strong "
            "signal that scanner drift or an over-broad dedupe key is "
            "merging things that should stay separate. Treat as triage "
            "input, not ground truth."
        ),
    }

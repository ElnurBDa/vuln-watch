"""Composite risk scoring (Tier 1 #1, PR2).

Combines severity + reachability + EPSS percentile + CISA KEV listing +
project asset exposure + business criticality into a single 0..100
``risk_score`` per finding row. Mutates rows in place — same shape as
``vendor_advisories.enrich_with_vendor_advisories``.

Defaults are calibrated for "web service running on the public
internet"; admins re-weight every input via the ``system_tuning``
collection without redeploying.

The formula is intentionally explicit and side-effect-free so the
"why this score" panel (PR3) can render the breakdown verbatim.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from app.risk_intel.service import get_bulk_async
from app.system_tuning.models import SystemTuningConfig

logger = logging.getLogger(__name__)

DEFAULT_CRITICALITY = 3
DEFAULT_EXPOSURE = "internal"


def _crit_mult(criticality: int | None) -> float:
    """1→0.76, 3→1.08, 5→1.40. Linear: floor 0.6, slope 0.16."""
    if isinstance(criticality, int) and 1 <= criticality <= 5:
        c = criticality
    else:
        c = DEFAULT_CRITICALITY
    return round(0.6 + (c / 5.0) * 0.8, 4)


def _epss_mult(percentile: float | None, *, lo: float, hi: float) -> float:
    """Linear lerp from `lo` (percentile=0) to `hi` (percentile=1.0).

    Unknown EPSS → neutral 1.0 (don't penalize the unknown; don't lift it)."""
    if percentile is None:
        return 1.0
    p = max(0.0, min(1.0, float(percentile)))
    return round(lo + p * (hi - lo), 4)


def compute_risk_score(
    *,
    severity: str | None,
    reachability: str | None,
    epss_percentile: float | None,
    kev: bool,
    exposure: str | None,
    criticality: int | None,
    cfg: SystemTuningConfig,
) -> tuple[float, dict[str, Any]]:
    """Returns ``(score, breakdown)``. Score is clamped to [0, 100]."""
    sev_key = (severity or "unknown").strip().lower() or "unknown"
    sev_weights = cfg.risk_severity_weights
    base = float(sev_weights.get(sev_key, sev_weights.get("unknown", 30.0)))

    reach_key = (reachability or "unknown").strip().lower() or "unknown"
    reach_mult = float(cfg.risk_reachability_weights.get(reach_key, 1.0))

    epss_mult = _epss_mult(
        epss_percentile,
        lo=float(cfg.risk_epss_min_mult),
        hi=float(cfg.risk_epss_max_mult),
    )

    kev_mult = float(cfg.risk_kev_multiplier) if kev else 1.0

    expo_key = (exposure or DEFAULT_EXPOSURE).strip().lower() or DEFAULT_EXPOSURE
    expo_mult = float(cfg.risk_exposure_weights.get(expo_key, 1.0))

    crit_mult = _crit_mult(criticality)

    raw = base * reach_mult * epss_mult * kev_mult * expo_mult * crit_mult
    floor = float(cfg.risk_kev_floor) if kev else 0.0
    floor_applied = bool(kev and raw < floor)
    score = max(raw, floor) if kev else raw
    score = round(max(0.0, min(100.0, score)), 2)

    breakdown = {
        "base": base,
        "severity_key": sev_key,
        "reach_mult": reach_mult,
        "reach_key": reach_key,
        "epss_mult": epss_mult,
        "epss_percentile": epss_percentile,
        "kev_mult": kev_mult,
        "kev": kev,
        "exposure_mult": expo_mult,
        "exposure_key": expo_key,
        "crit_mult": crit_mult,
        "criticality": criticality if isinstance(criticality, int) else DEFAULT_CRITICALITY,
        "raw": round(raw, 2),
        "floor": floor,
        "kev_floor_applied": floor_applied,
    }
    return score, breakdown


async def enrich_with_risk_score(
    rows: list[dict[str, Any]],
    *,
    db: Any,
    project_doc: dict[str, Any] | None,
    cfg: SystemTuningConfig,
) -> int:
    """Mutates ``rows`` in place. Returns the number of rows scored.

    Bulk-fetches EPSS + KEV for every distinct CVE on the row set (two
    ``$in`` queries) — beats per-row round-trips at any nontrivial scan
    size. Rows with no CVE still get a score (treated as epss=None,
    kev=False) so the column is never null on a fresh scan.
    """
    if not rows:
        return 0
    cve_ids = [str(r.get("cve_id") or "") for r in rows if r.get("cve_id")]
    epss_map, kev_map = await get_bulk_async(db, cve_ids)
    now = datetime.now(timezone.utc)

    project_doc = project_doc or {}
    exposure = project_doc.get("exposure")
    criticality = project_doc.get("business_criticality")

    touched = 0
    for row in rows:
        cve = (str(row.get("cve_id") or "")).strip().upper()
        epss = epss_map.get(cve) if cve else None
        kev_row = kev_map.get(cve) if cve else None

        epss_pct = (
            float(epss["percentile"])
            if epss and epss.get("percentile") is not None
            else None
        )
        epss_score = (
            float(epss["score"]) if epss and epss.get("score") is not None else None
        )
        kev_flag = kev_row is not None
        kev_date = kev_row.get("date_added") if kev_row else None

        score, breakdown = compute_risk_score(
            severity=row.get("severity"),
            reachability=row.get("reachability"),
            epss_percentile=epss_pct,
            kev=kev_flag,
            exposure=exposure,
            criticality=criticality,
            cfg=cfg,
        )

        row["epss_score"] = epss_score
        row["epss_percentile"] = epss_pct
        row["kev"] = kev_flag
        row["kev_date_added"] = kev_date
        row["risk_score"] = score
        row["risk_score_breakdown"] = breakdown
        row["risk_scored_at"] = now
        touched += 1
    return touched


# ─── Backfill (one-shot ARQ job) ────────────────────────────────────────


async def backfill_risk_scores_job(
    ctx: object,
    *,
    project_id: str | None = None,
    batch_size: int = 500,
) -> dict[str, int]:
    """ARQ job — re-score existing findings using the current EPSS / KEV
    caches and project metadata. Iterates the ``findings`` collection in
    deterministic batches; safe to interrupt and re-run (each row is an
    independent UpdateOne).

    Pass ``project_id`` to scope to one project; omit for full-workspace
    backfill. Returns counts for logging / API response.
    """
    del ctx
    from bson import ObjectId
    from motor.motor_asyncio import AsyncIOMotorClient
    from pymongo import UpdateOne

    from app.config import settings
    from app.system_tuning.service import get_effective_system_tuning_async

    cfg = await get_effective_system_tuning_async()
    client = AsyncIOMotorClient(settings.mongo_url)
    try:
        db = client[settings.mongo_db_name]

        # Pre-cache project metadata; the same project doc is reused
        # across every finding it owns, so this avoids N×project lookups.
        proj_filter: dict[str, Any] = {}
        if project_id:
            try:
                proj_filter = {"_id": ObjectId(project_id)}
            except Exception:  # noqa: BLE001
                logger.warning("backfill: invalid project_id %r — aborting", project_id)
                return {"scanned": 0, "scored": 0}
        proj_meta: dict[str, dict[str, Any]] = {}
        async for p in db.projects.find(
            proj_filter, {"exposure": 1, "business_criticality": 1}
        ):
            proj_meta[str(p["_id"])] = p

        finding_filter: dict[str, Any] = {}
        if project_id:
            finding_filter["project_id"] = ObjectId(project_id)

        cursor = db.findings.find(
            finding_filter,
            {
                "_id": 1,
                "project_id": 1,
                "cve_id": 1,
                "severity": 1,
                "reachability": 1,
            },
        )
        scanned = 0
        scored = 0
        ops: list[UpdateOne] = []

        async def _flush(ops_local: list[UpdateOne]) -> int:
            if not ops_local:
                return 0
            res = await db.findings.bulk_write(ops_local, ordered=False)
            return int(res.modified_count or 0)

        # Batch over findings; for each batch, do one bulk EPSS/KEV lookup
        # so we don't burn N round-trips at the upstream cache.
        batch: list[dict[str, Any]] = []
        async for f in cursor:
            batch.append(f)
            if len(batch) >= batch_size:
                scored += await _process_backfill_batch(
                    db, batch, proj_meta, cfg, ops
                )
                scanned += len(batch)
                batch.clear()
                if len(ops) >= batch_size:
                    scored_apply = await _flush(ops)
                    logger.info("backfill batch flushed: %d modified", scored_apply)
                    ops = []
        if batch:
            scored += await _process_backfill_batch(db, batch, proj_meta, cfg, ops)
            scanned += len(batch)
        if ops:
            await _flush(ops)

        return {"scanned": scanned, "scored": scored}
    finally:
        client.close()


async def _process_backfill_batch(
    db: Any,
    batch: list[dict[str, Any]],
    proj_meta: dict[str, dict[str, Any]],
    cfg: SystemTuningConfig,
    ops: list[Any],
) -> int:
    """Per-batch: bulk EPSS/KEV lookup, then queue an UpdateOne per row.

    Mutates ``ops`` in place; flushed by the caller. Returns the number
    of rows queued (not yet written)."""
    from pymongo import UpdateOne

    cves = [str(f.get("cve_id") or "") for f in batch if f.get("cve_id")]
    epss_map, kev_map = await get_bulk_async(db, cves)
    queued = 0
    for f in batch:
        cve = (str(f.get("cve_id") or "")).strip().upper()
        epss = epss_map.get(cve) if cve else None
        kev_row = kev_map.get(cve) if cve else None

        epss_pct = (
            float(epss["percentile"])
            if epss and epss.get("percentile") is not None
            else None
        )
        epss_score_v = (
            float(epss["score"]) if epss and epss.get("score") is not None else None
        )
        kev_flag = kev_row is not None
        kev_date = kev_row.get("date_added") if kev_row else None

        proj_doc = proj_meta.get(str(f.get("project_id"))) or {}
        score, breakdown = compute_risk_score(
            severity=f.get("severity"),
            reachability=f.get("reachability"),
            epss_percentile=epss_pct,
            kev=kev_flag,
            exposure=proj_doc.get("exposure"),
            criticality=proj_doc.get("business_criticality"),
            cfg=cfg,
        )
        ops.append(
            UpdateOne(
                {"_id": f["_id"]},
                {
                    "$set": {
                        "epss_score": epss_score_v,
                        "epss_percentile": epss_pct,
                        "kev": kev_flag,
                        "kev_date_added": kev_date,
                        "risk_score": score,
                        "risk_score_breakdown": breakdown,
                        "risk_scored_at": datetime.now(timezone.utc),
                    }
                },
            )
        )
        queued += 1
    return queued

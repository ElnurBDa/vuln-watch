"""Hot-path lookups against the EPSS + KEV cache collections.

Used by the per-scan risk_score enrichment (PR2) and the finding-detail
"why this score" panel (PR3). All reads are by `cve_id` against the
unique index — sub-millisecond on a populated cache.
"""
from __future__ import annotations

from typing import Any

from app.risk_intel.feeds import EPSS_COLLECTION, KEV_COLLECTION


def _normalize(cve_id: str | None) -> str | None:
    if not cve_id:
        return None
    cve = cve_id.strip().upper()
    return cve if cve.startswith("CVE-") else None


async def get_epss_async(db: Any, cve_id: str) -> dict[str, Any] | None:
    cve = _normalize(cve_id)
    if cve is None:
        return None
    return await db[EPSS_COLLECTION].find_one(
        {"cve_id": cve},
        {"_id": 0, "score": 1, "percentile": 1, "fetched_at": 1},
    )


async def get_kev_async(db: Any, cve_id: str) -> dict[str, Any] | None:
    cve = _normalize(cve_id)
    if cve is None:
        return None
    return await db[KEV_COLLECTION].find_one(
        {"cve_id": cve},
        {
            "_id": 0,
            "date_added": 1,
            "due_date": 1,
            "vendor": 1,
            "product": 1,
            "name": 1,
        },
    )


async def get_bulk_async(
    db: Any, cve_ids: list[str]
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Bulk fetch — preferred for the per-scan enrichment path.

    Returns `(epss_by_cve, kev_by_cve)` keyed by uppercase CVE ID.
    Two `$in` queries beat N round-trips for any scan with more than a
    handful of unique CVEs.
    """
    cves = sorted({c for c in (_normalize(x) for x in cve_ids) if c})
    if not cves:
        return {}, {}
    epss: dict[str, dict[str, Any]] = {}
    kev: dict[str, dict[str, Any]] = {}
    async for r in db[EPSS_COLLECTION].find(
        {"cve_id": {"$in": cves}},
        {"_id": 0, "cve_id": 1, "score": 1, "percentile": 1},
    ):
        epss[r["cve_id"]] = {
            "score": r.get("score"),
            "percentile": r.get("percentile"),
        }
    async for r in db[KEV_COLLECTION].find(
        {"cve_id": {"$in": cves}},
        {
            "_id": 0,
            "cve_id": 1,
            "date_added": 1,
            "vendor": 1,
            "product": 1,
            "name": 1,
        },
    ):
        kev[r["cve_id"]] = {
            "date_added": r.get("date_added"),
            "vendor": r.get("vendor"),
            "product": r.get("product"),
            "name": r.get("name"),
        }
    return epss, kev

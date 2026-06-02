"""EPSS + CISA KEV feed refresh.

EPSS  : https://epss.cyentia.com/epss_scores-current.csv.gz  (~250k rows, daily)
KEV   : https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json

Both endpoints are unauthenticated. Refresh runs as an ARQ cron job + a
worker-startup bootstrap if the cache is empty. All writes go through
`pymongo.UpdateOne` bulk upserts so a re-run is cheap and idempotent.

Failures are logged but never re-raised — a missing feed must never break
the scan pipeline. The risk-score enrichment (PR2) treats absent rows as
"unknown" and falls back to severity-only scoring.
"""
from __future__ import annotations

import csv
import gzip
import io
import logging
from datetime import datetime, timezone
from typing import Any

import httpx
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo import ASCENDING, UpdateOne

from app.config import settings

logger = logging.getLogger(__name__)

EPSS_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

EPSS_COLLECTION = "epss_cache"
KEV_COLLECTION = "kev_cache"


async def ensure_indexes(db: Any) -> None:
    """Idempotent — Motor's create_index is a no-op if it already exists."""
    await db[EPSS_COLLECTION].create_index([("cve_id", ASCENDING)], unique=True)
    await db[KEV_COLLECTION].create_index([("cve_id", ASCENDING)], unique=True)


def _parse_epss_csv(blob: bytes) -> list[dict[str, Any]]:
    """EPSS CSV layout: a `#model_version,...` comment line, then a header
    row `cve,epss,percentile`, then ~250k data rows."""
    text = blob.decode("utf-8", errors="replace")
    rows: list[dict[str, Any]] = []
    reader = csv.reader(io.StringIO(text))
    header_seen = False
    for row in reader:
        if not row:
            continue
        if row[0].startswith("#"):
            continue
        if not header_seen:
            header_seen = True
            continue
        if len(row) < 3:
            continue
        cve = (row[0] or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        try:
            score = float(row[1])
            pct = float(row[2])
        except ValueError:
            continue
        rows.append({"cve_id": cve, "score": score, "percentile": pct})
    return rows


def _parse_kev_json(payload: dict[str, Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in payload.get("vulnerabilities") or []:
        cve = (item.get("cveID") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue
        out.append(
            {
                "cve_id": cve,
                "date_added": _parse_date(item.get("dateAdded")),
                "due_date": _parse_date(item.get("dueDate")),
                "vendor": (item.get("vendorProject") or None),
                "product": (item.get("product") or None),
                "name": (item.get("vulnerabilityName") or None),
            }
        )
    return out


def _parse_date(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


async def _fetch_epss() -> bytes:
    async with httpx.AsyncClient(timeout=120.0, follow_redirects=True) as client:
        r = await client.get(EPSS_URL)
        r.raise_for_status()
        body = r.content
        # httpx auto-decompresses Content-Encoding: gzip; the CDN may still
        # serve a raw .gz body with a generic content-type. Detect via magic.
        if body[:2] == b"\x1f\x8b":
            body = gzip.decompress(body)
        return body


async def _fetch_kev() -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=60.0, follow_redirects=True) as client:
        r = await client.get(KEV_URL)
        r.raise_for_status()
        return r.json()


async def refresh_epss(db: Any) -> int:
    blob = await _fetch_epss()
    rows = _parse_epss_csv(blob)
    if not rows:
        logger.warning("EPSS feed returned 0 parseable rows")
        return 0
    now = datetime.now(timezone.utc)
    ops = [
        UpdateOne(
            {"cve_id": r["cve_id"]},
            {"$set": {**r, "fetched_at": now}},
            upsert=True,
        )
        for r in rows
    ]
    res = await db[EPSS_COLLECTION].bulk_write(ops, ordered=False)
    return int(res.upserted_count + res.modified_count)


async def refresh_kev(db: Any) -> int:
    payload = await _fetch_kev()
    rows = _parse_kev_json(payload)
    if not rows:
        logger.warning("KEV feed returned 0 parseable rows")
        return 0
    now = datetime.now(timezone.utc)
    ops = [
        UpdateOne(
            {"cve_id": r["cve_id"]},
            {"$set": {**r, "fetched_at": now}},
            upsert=True,
        )
        for r in rows
    ]
    res = await db[KEV_COLLECTION].bulk_write(ops, ordered=False)
    return int(res.upserted_count + res.modified_count)


async def refresh_risk_feeds(ctx: object) -> None:
    """ARQ cron: refresh both caches. Each feed fails independently."""
    del ctx
    client = AsyncIOMotorClient(settings.mongo_url)
    try:
        db = client[settings.mongo_db_name]
        await ensure_indexes(db)
        try:
            n = await refresh_epss(db)
            logger.info("EPSS refresh: upserted/modified %d rows", n)
            print(f"[risk_intel] EPSS refresh: {n} rows")
        except Exception as exc:  # noqa: BLE001 — feed must not break worker
            logger.warning("EPSS refresh failed: %s", exc)
            print(f"[risk_intel] EPSS refresh failed: {exc!s}"[:500])
        try:
            n = await refresh_kev(db)
            logger.info("KEV refresh: upserted/modified %d rows", n)
            print(f"[risk_intel] KEV refresh: {n} rows")
        except Exception as exc:  # noqa: BLE001
            logger.warning("KEV refresh failed: %s", exc)
            print(f"[risk_intel] KEV refresh failed: {exc!s}"[:500])
    finally:
        client.close()


async def bootstrap_risk_feeds_if_empty() -> None:
    """Worker startup hook — kick a refresh now if either cache is empty.

    Keeps a freshly-deployed stack from waiting until tomorrow's cron tick
    to have data. No-op once both collections are populated.
    """
    client = AsyncIOMotorClient(settings.mongo_url)
    try:
        db = client[settings.mongo_db_name]
        await ensure_indexes(db)
        epss_n = await db[EPSS_COLLECTION].estimated_document_count()
        kev_n = await db[KEV_COLLECTION].estimated_document_count()
        if epss_n == 0 or kev_n == 0:
            logger.info(
                "risk_intel cold-start: epss=%d kev=%d — refreshing now",
                epss_n,
                kev_n,
            )
            print(
                f"[risk_intel] cold-start refresh (epss={epss_n}, kev={kev_n})"
            )
            await refresh_risk_feeds(None)
    finally:
        client.close()

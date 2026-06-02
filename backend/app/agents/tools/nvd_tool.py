"""NVD REST API v2 — single-CVE lookup for enrichment."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone

from crewai.tools import tool

from app.config import get_settings
from app.limits.external_http import run_limited_nvd


def _nvd_cache_get(cve_id: str) -> dict | None:
    """Return cached raw NVD vulnerability object if present (TTL index expires stale rows)."""
    rid = (cve_id or "").strip().upper()
    if not rid.startswith("CVE-"):
        return None
    try:
        from pymongo import MongoClient

        s = get_settings()
        cl = MongoClient(s.mongo_url, serverSelectionTimeoutMS=8000)
        try:
            doc = cl[s.mongo_db_name].nvd_cache.find_one({"cve_id": rid})
        finally:
            cl.close()
    except Exception:
        return None
    if not doc:
        return None
    rec = doc.get("record")
    return rec if isinstance(rec, dict) else None


def _nvd_cache_put(cve_id: str, record: dict) -> None:
    rid = (cve_id or "").strip().upper()
    if not rid.startswith("CVE-"):
        return
    try:
        from pymongo import MongoClient

        s = get_settings()
        cl = MongoClient(s.mongo_url, serverSelectionTimeoutMS=8000)
        try:
            cl[s.mongo_db_name].nvd_cache.update_one(
                {"cve_id": rid},
                {
                    "$set": {
                        "cve_id": rid,
                        "record": record,
                        "fetched_at": datetime.now(timezone.utc),
                    }
                },
                upsert=True,
            )
        finally:
            cl.close()
    except Exception:
        pass


def _cvss_hint(metrics: object) -> dict | None:
    if not isinstance(metrics, dict):
        return None
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        block = metrics.get(key)
        if not isinstance(block, list) or not block:
            continue
        m0 = block[0]
        if not isinstance(m0, dict):
            continue
        data = m0.get("cvssData")
        base = None
        sev = m0.get("baseSeverity")
        if isinstance(data, dict):
            base = data.get("baseScore")
            sev = sev or data.get("baseSeverity")
        if base is not None:
            return {"family": key, "base_score": base, "severity": sev}
    return None


def fetch_nvd_cve_record(cve_id: str, *, timeout: float | None = None, use_cache: bool = True) -> dict | None:
    """Return the first vulnerability object from NVD CVE 2.0 JSON, or None on error/miss."""
    rid = (cve_id or "").strip().upper()
    if not rid.startswith("CVE-"):
        return None
    if use_cache:
        cached = _nvd_cache_get(rid)
        if cached is not None:
            return cached
    from app.system_tuning.service import get_effective_system_tuning_sync as _st

    to = float(timeout if timeout is not None else _st().nvd_http_timeout)
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={rid}"
    req = urllib.request.Request(url, headers={"User-Agent": "VulnWatch/0.1"})

    def _http() -> dict | None:
        try:
            with urllib.request.urlopen(req, timeout=to) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return None

    try:
        payload = run_limited_nvd(_http)
    except Exception:
        return None
    if payload is None:
        return None
    vulns = payload.get("vulnerabilities") if isinstance(payload, dict) else None
    if not isinstance(vulns, list) or not vulns:
        return None
    first = vulns[0]
    if isinstance(first, dict):
        _nvd_cache_put(rid, first)
        return first
    return None


@tool
def nvd_lookup_cve(cve_id: str) -> str:
    """Official NVD CVE 2.0 lookup (HTTPS). Pass CVE-* only. Returns compact JSON: description excerpt, available metric families, primary CVSS base score when present. Returns the string \"null\" on miss/network error—do not invent CVSS."""
    rec = fetch_nvd_cve_record(cve_id.strip())
    if not rec:
        return "null"
    try:
        cve = rec.get("cve") or {}
        desc_block = cve.get("descriptions") or [{}]
        desc = ""
        if desc_block and isinstance(desc_block[0], dict):
            desc = str(desc_block[0].get("value") or "")[:2400]
        metrics = cve.get("metrics") or {}
        cvss = _cvss_hint(metrics)
        out = {
            "cve_id": cve_id.strip().upper(),
            "description_excerpt": desc,
            "metric_families": list(metrics.keys()) if isinstance(metrics, dict) else [],
            "primary_cvss": cvss,
        }
        return json.dumps(out, ensure_ascii=False)[:4000]
    except Exception:
        return json.dumps(rec, ensure_ascii=False)[:4000]

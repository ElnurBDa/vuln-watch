"""GitHub Security Advisories (GHSA) — vendor advisory connector for FR-04.

Complements NVD (which is sometimes lagging) and OSV (which mirrors GHSA but
without GitHub-specific fix metadata). Also covers vendor-issued advisories that
NVD doesn't carry (e.g. ecosystem-specific GHSA-* with no CVE assignment yet).

Public REST endpoint `/advisories` is anonymous-callable but rate-limited; if a
`GITHUB_APP_TOKEN` is set the client uses it transparently to lift the cap.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from crewai.tools import tool

from app.config import get_settings
from app.limits.external_http import run_limited_ghsa


def _gh_request(url: str, *, timeout: float, token: str | None) -> dict | list | None:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "VulnWatch/0.1",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)

    def _http() -> dict | list | None:
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return None

    try:
        return run_limited_ghsa(_http)
    except Exception:
        return None


def fetch_ghsa_by_cve(cve_id: str) -> dict | None:
    """Look up the GHSA for a CVE. Returns the first matching advisory or None."""
    rid = (cve_id or "").strip().upper()
    if not rid.startswith("CVE-"):
        return None
    s = get_settings()
    from app.system_tuning.service import get_effective_system_tuning_sync as _st

    token = (s.github_app_token or "").strip() or None
    qs = urllib.parse.urlencode({"cve_id": rid, "per_page": "1"})
    url = f"https://api.github.com/advisories?{qs}"
    payload = _gh_request(url, timeout=float(_st().ghsa_http_timeout), token=token)
    if isinstance(payload, list) and payload and isinstance(payload[0], dict):
        return payload[0]
    return None


def fetch_ghsa_by_id(ghsa_id: str) -> dict | None:
    """Look up a single advisory by its GHSA-* id."""
    gid = (ghsa_id or "").strip()
    if not gid.upper().startswith("GHSA-"):
        return None
    s = get_settings()
    from app.system_tuning.service import get_effective_system_tuning_sync as _st

    token = (s.github_app_token or "").strip() or None
    url = f"https://api.github.com/advisories/{urllib.parse.quote(gid, safe='-')}"
    payload = _gh_request(url, timeout=float(_st().ghsa_http_timeout), token=token)
    if isinstance(payload, dict):
        return payload
    return None


def _summarize_advisory(adv: dict) -> dict:
    """Reduce GHSA payload to fields the Classifier actually uses."""
    cvss = adv.get("cvss") or {}
    cvss_score = cvss.get("score") if isinstance(cvss, dict) else None
    affected: list[dict] = []
    for v in adv.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        pkg = v.get("package") or {}
        affected.append(
            {
                "ecosystem": (pkg.get("ecosystem") if isinstance(pkg, dict) else None),
                "package": (pkg.get("name") if isinstance(pkg, dict) else None),
                "vulnerable_range": v.get("vulnerable_version_range"),
                "first_patched_version": (
                    (v.get("first_patched_version") or {}).get("identifier")
                    if isinstance(v.get("first_patched_version"), dict)
                    else v.get("first_patched_version")
                ),
            }
        )
    return {
        "ghsa_id": adv.get("ghsa_id"),
        "cve_id": adv.get("cve_id"),
        "summary": (adv.get("summary") or "")[:600],
        "severity": adv.get("severity"),
        "cvss_score": cvss_score,
        "html_url": adv.get("html_url"),
        "published_at": adv.get("published_at"),
        "withdrawn_at": adv.get("withdrawn_at"),
        "affected": affected[:10],
    }


@tool
def ghsa_lookup_cve(cve_id: str) -> str:
    """GitHub Security Advisory lookup by CVE id (vendor advisory cross-reference).

    Returns compact JSON: ghsa_id, summary, severity, cvss_score, html_url, plus a
    short list of affected (ecosystem, package, vulnerable_range, first_patched_version).
    Returns the literal string "null" on miss/network error — do NOT invent data.
    Use when NVD is silent or you want first_patched_version from the vendor.
    """
    adv = fetch_ghsa_by_cve(cve_id)
    if not adv:
        return "null"
    return json.dumps(_summarize_advisory(adv), ensure_ascii=False)[:4000]


@tool
def ghsa_lookup_id(ghsa_id: str) -> str:
    """GitHub Security Advisory lookup by GHSA-* id. Returns compact JSON or "null"."""
    adv = fetch_ghsa_by_id(ghsa_id)
    if not adv:
        return "null"
    return json.dumps(_summarize_advisory(adv), ensure_ascii=False)[:4000]

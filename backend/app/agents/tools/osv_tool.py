"""OSV API — package/version vulnerability lookup (complements NVD for ecosystem context)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request

from crewai.tools import tool

from app.config import get_settings
from app.limits.external_http import run_limited_osv


def osv_query_package_version(
    package_name: str,
    version: str,
    ecosystem: str = "npm",
    *,
    timeout: float | None = None,
) -> dict | None:
    """POST api.osv.dev/v1/query — returns OSV vuln list or None on error."""
    pkg = (package_name or "").strip()
    ver = (version or "").strip()
    eco = (ecosystem or "npm").strip().lower()
    if not pkg or not ver:
        return None
    body = json.dumps(
        {"package": {"name": pkg, "ecosystem": eco}, "version": ver}
    ).encode("utf-8")
    from app.system_tuning.service import get_effective_system_tuning_sync as _st

    to = float(timeout if timeout is not None else _st().osv_http_timeout)
    req = urllib.request.Request(
        "https://api.osv.dev/v1/query",
        data=body,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "VulnWatch/0.1",
        },
        method="POST",
    )

    def _http() -> dict | None:
        try:
            with urllib.request.urlopen(req, timeout=to) as resp:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return None

    try:
        return run_limited_osv(_http)
    except Exception:
        return None


@tool
def osv_lookup_package(package_name: str, installed_version: str, ecosystem: str = "npm") -> str:
    """Query OSV for known vulnerabilities affecting this package at the installed version (npm/pypi/go/etc.). Pass package name as in the lockfile (e.g. lodash, @scope/pkg). Returns compact JSON or \"null\"."""
    raw = osv_query_package_version(package_name, installed_version, ecosystem)
    if not raw:
        return "null"
    vulns = raw.get("vulns")
    if not isinstance(vulns, list):
        vulns = []
    ids = []
    for v in vulns[:15]:
        if isinstance(v, dict) and v.get("id"):
            ids.append(str(v["id"]))
    out = {
        "package": package_name.strip(),
        "version": installed_version.strip(),
        "ecosystem": ecosystem.strip().lower(),
        "vuln_ids_sample": ids,
        "total": len(vulns),
    }
    return json.dumps(out, ensure_ascii=False)[:4000]

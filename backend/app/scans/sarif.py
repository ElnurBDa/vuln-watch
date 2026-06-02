"""SARIF 2.1.0 serializer for a scan's findings (Tier 2 #7).

SARIF (Static Analysis Results Interchange Format) is the format
GitHub's code-scanning UI consumes — uploading the file lights up the
**Security** tab next to CodeQL / Dependabot for free.

We map every finding kind:
- vulnerability rows → SARIF result with `level=error|warning|note`
  derived from severity, plus PURL + CVE + CVSS in `properties`.
- misconfig rows → SARIF result keyed by Trivy rule_id with
  file_path:start_line.
- secret rows → SARIF result with file:line; the matched literal is
  not stored, so SARIF carries only the rule + location.

The serializer is a pure function of the scan + findings, so it can be
generated on demand without a DB write.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.database import get_database


_SEV_TO_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "unknown": "warning",
}


def _level_for(sev: str | None) -> str:
    return _SEV_TO_LEVEL.get((sev or "unknown").strip().lower(), "warning")


def _scan_oid(scan_id: str) -> ObjectId:
    try:
        return ObjectId(scan_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc


def _short_message(f: dict[str, Any]) -> str:
    cve = f.get("cve_id")
    pkg = f.get("package_name")
    if cve and pkg:
        return f"{cve} in {pkg}"
    if cve:
        return str(cve)
    if f.get("title"):
        return str(f["title"])
    return str(f.get("rule_id") or f.get("_id"))


def _full_description(f: dict[str, Any]) -> str:
    parts: list[str] = []
    if f.get("title"):
        parts.append(str(f["title"]))
    if f.get("description"):
        parts.append(str(f["description"]))
    if f.get("resolution"):
        parts.append(f"Resolution: {f['resolution']}")
    if f.get("fixed_version"):
        parts.append(f"Fixed in: {f['fixed_version']}")
    return "\n\n".join(parts) or _short_message(f)


def _location_for(f: dict[str, Any]) -> dict[str, Any] | None:
    fp = f.get("file_path")
    if not fp:
        # vulnerability rows don't carry file_path; SARIF allows results
        # with no `locations` for project-level findings, but we synthesize
        # a logicalLocation pointing at the package so consumers like
        # GitHub still surface them in the security tab.
        pkg = f.get("package_name")
        if pkg:
            return {"logicalLocations": [{"name": str(pkg), "kind": "package"}]}
        return None
    region: dict[str, Any] = {}
    if isinstance(f.get("start_line"), int) and f["start_line"] > 0:
        region["startLine"] = int(f["start_line"])
    if isinstance(f.get("end_line"), int) and f["end_line"] > 0:
        region["endLine"] = int(f["end_line"])
    loc: dict[str, Any] = {
        "physicalLocation": {
            "artifactLocation": {"uri": str(fp)},
        }
    }
    if region:
        loc["physicalLocation"]["region"] = region
    return loc


def _rule_id(f: dict[str, Any]) -> str:
    """Stable per-(kind,rule) identifier so SARIF dedupes consumers."""
    if f.get("cve_id"):
        return str(f["cve_id"])
    if f.get("rule_id"):
        return str(f["rule_id"])
    return f"vw-{f.get('_id')}"


async def build_sarif(scan_id: str) -> dict[str, Any]:
    db = get_database()
    sid = _scan_oid(scan_id)
    scan = await db.scans.find_one({"_id": sid})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    pid = scan.get("project_id")
    project = await db.projects.find_one({"_id": pid}) if pid else None
    project_name = (project or {}).get("name") or str(pid)
    repo_url = (project or {}).get("repo_url") or ""

    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    cursor = db.findings.find(
        {
            "$or": [{"last_seen_scan_id": sid}, {"scan_id": sid}],
        }
    )
    async for f in cursor:
        rule_id = _rule_id(f)
        sev = f.get("severity")
        level = _level_for(sev)

        # Rule descriptor (one per unique rule_id; latest wins on
        # collisions, fine for SARIF metadata).
        if rule_id not in rules_by_id:
            help_uri = f.get("vendor_advisory_url")
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id.replace("/", "-"),
                "shortDescription": {"text": _short_message(f)},
                "fullDescription": {"text": _full_description(f)},
                "defaultConfiguration": {"level": level},
                **({"helpUri": help_uri} if help_uri else {}),
                "properties": {
                    "kind": str(f.get("kind") or "vulnerability"),
                    **({"severity": sev} if sev else {}),
                    **({"tags": ["security", str(f.get("kind") or "vulnerability")]}),
                },
            }

        result_props: dict[str, Any] = {}
        for k_dst, k_src in (
            ("cve_id", "cve_id"),
            ("ghsa_id", "ghsa_id"),
            ("kind", "kind"),
            ("cvss_score", "cvss_score"),
            ("risk_score", "risk_score"),
            ("epss_percentile", "epss_percentile"),
            ("kev", "kev"),
            ("package_name", "package_name"),
            ("fixed_version", "fixed_version"),
            ("status", "status"),
            ("reachability", "reachability"),
        ):
            v = f.get(k_src)
            if v is not None:
                result_props[k_dst] = v

        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": _short_message(f)},
            "properties": result_props,
        }
        loc = _location_for(f)
        if loc is not None:
            result["locations"] = [loc]
        results.append(result)

    timestamp = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

    sarif: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnWatch",
                        "informationUri": "https://github.com/elnur/vulnwatch",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "automationDetails": {
                    "id": f"vulnwatch/{project_name}/{scan_id}",
                    "description": {"text": f"Scan {scan_id} of {project_name}"},
                },
                "invocations": [
                    {
                        "executionSuccessful": (scan.get("status") == "completed"),
                        "endTimeUtc": timestamp,
                    }
                ],
                "results": results,
                **(
                    {
                        "versionControlProvenance": [
                            {"repositoryUri": repo_url}
                        ]
                    }
                    if repo_url
                    else {}
                ),
            }
        ],
    }
    return sarif

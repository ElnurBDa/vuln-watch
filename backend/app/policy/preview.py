"""Dry-run policy evaluation against findings for a scan (no writes)."""

from __future__ import annotations

from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.database import get_database
from app.policy.models import PolicyPreviewMatchOut, PolicyPreviewOut

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 99}


def _rank(sev: str | None) -> int:
    if not sev:
        return 99
    return _SEV_RANK.get(str(sev).lower().strip(), 99)


def _below_threshold(severity: str | None, threshold: str) -> bool:
    """True if finding severity is strictly less severe than threshold (e.g. low/info below medium)."""
    return _rank(severity) > _rank(threshold)


async def preview_policy_for_scan(scan_id: str) -> PolicyPreviewOut:
    try:
        sid = ObjectId(scan_id)
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail="Invalid scan_id") from exc

    db = get_database()
    scan = await db.scans.find_one({"_id": sid})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    rules: list[dict[str, Any]] = []
    async for r in db.policy_rules.find({"is_active": True}).sort("name", 1):
        rules.append(r)

    findings: list[dict[str, Any]] = []
    async for f in db.findings.find({"last_seen_scan_id": sid, "status": "open"}).limit(5000):
        findings.append(f)

    matches: list[PolicyPreviewMatchOut] = []

    for f in findings:
        fid = str(f["_id"])
        sev = f.get("severity")
        pkg = (f.get("package_name") or "").strip()
        for rule in rules:
            rt = rule.get("rule_type")
            cfg = dict(rule.get("config") or {})
            rid = str(rule["_id"])
            name = str(rule.get("name") or rid)

            if rt == "severity_threshold":
                th = str(cfg.get("threshold") or "")
                if th not in _SEV_RANK:
                    continue
                if not _below_threshold(sev, th):
                    continue
                action = str(cfg.get("action", "flag"))
                if action == "auto-close":
                    proposed = "false_positive"
                    note = f'Rule "{name}" (severity below {th}) would set status to false_positive.'
                elif action == "flag":
                    proposed = "open"
                    note = f'Rule "{name}" would flag this finding (below {th}); status unchanged in dry-run.'
                else:
                    proposed = "open"
                    note = f'Rule "{name}" (block-pr) would apply governance review; no auto status in dry-run.'
                matches.append(
                    PolicyPreviewMatchOut(
                        rule_id=rid,
                        rule_name=name,
                        rule_type=str(rt),
                        finding_id=fid,
                        cve_id=f.get("cve_id"),
                        severity=sev if isinstance(sev, str) else None,
                        package_name=f.get("package_name"),
                        current_status="open",
                        proposed_status=proposed,
                        note=note,
                    )
                )

            elif rt == "component_blocklist":
                needle = str(cfg.get("package_name", "")).strip()
                if not needle or not pkg:
                    continue
                if needle.lower() not in pkg.lower():
                    continue
                action = str(cfg.get("action", "flag"))
                proposed = "false_positive" if action == "auto-close" else "open"
                matches.append(
                    PolicyPreviewMatchOut(
                        rule_id=rid,
                        rule_name=name,
                        rule_type=str(rt),
                        finding_id=fid,
                        cve_id=f.get("cve_id"),
                        severity=sev if isinstance(sev, str) else None,
                        package_name=f.get("package_name"),
                        current_status="open",
                        proposed_status=proposed,
                        note=f'Rule "{name}" matches package for component_blocklist.',
                    )
                )

    return PolicyPreviewOut(scan_id=scan_id, findings_examined=len(findings), matches=matches)

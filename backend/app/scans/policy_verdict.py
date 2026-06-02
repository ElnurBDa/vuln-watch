"""Push-mode CI policy verdict (Tier 2 #5).

Combines the project's existing `policy_rules` with the configurable
severity / risk-score / KEV gates passed by the `vulnwatch ci` CLI and
returns a structured pass/fail decision. The CLI reads `blocked` to set
its exit code; the rest of the payload is for human PR comments.
"""
from __future__ import annotations

from typing import Any, Literal

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException
from pydantic import BaseModel

from app.database import get_database

_SEV_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
    "unknown": -1,
}


class BlockingFindingOut(BaseModel):
    id: str
    cve_id: str | None
    rule_id: str | None = None
    kind: str | None = None
    severity: str | None
    risk_score: float | None = None
    package_name: str | None = None
    file_path: str | None = None
    reason: str
    """Why *this* finding triggered the block — e.g. ``severity>=high``,
    ``kev_listed``, ``risk_score>=70``, ``rule:Block GPL`` (with rule
    name)."""


class PolicyVerdictOut(BaseModel):
    scan_id: str
    scan_status: str
    blocked: bool
    blocking_count: int
    blocking_findings: list[BlockingFindingOut]
    summary: str
    gates: dict[str, Any]


def _scan_oid(scan_id: str) -> ObjectId:
    try:
        return ObjectId(scan_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc


def _meets_severity(severity: str | None, threshold: str) -> bool:
    """True if ``severity`` is *at or above* ``threshold`` (the CI block
    direction). ``unknown`` never blocks on severity alone."""
    s = (severity or "unknown").strip().lower()
    return _SEV_RANK.get(s, -1) >= _SEV_RANK.get(threshold, 99)


async def build_policy_verdict(
    scan_id: str,
    *,
    min_severity: str | None,
    min_risk_score: float,
    block_on_kev: bool,
) -> PolicyVerdictOut:
    db = get_database()
    sid = _scan_oid(scan_id)
    scan = await db.scans.find_one({"_id": sid}, {"project_id": 1, "status": 1})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    pid = scan["project_id"]
    scan_status = str(scan.get("status") or "unknown")

    # Gather block-pr policy rules for this workspace.
    block_rule_pkgs: list[tuple[str, str]] = []  # (rule_name, package_substring)
    block_rule_severity: list[tuple[str, str]] = []  # (rule_name, threshold)
    async for r in db.policy_rules.find({"is_active": True}):
        cfg = dict(r.get("config") or {})
        if str(cfg.get("action", "flag")) != "block-pr":
            continue
        rt = r.get("rule_type")
        rn = str(r.get("name") or r["_id"])
        if rt == "severity_threshold":
            th = str(cfg.get("threshold") or "")
            if th in _SEV_RANK:
                block_rule_severity.append((rn, th))
        elif rt == "component_blocklist":
            pkg = str(cfg.get("package_name") or "").strip().lower()
            if pkg:
                block_rule_pkgs.append((rn, pkg))

    # Walk this scan's open findings (master rows reachable via last_seen_scan_id).
    cursor = db.findings.find(
        {
            "project_id": pid,
            "$or": [{"last_seen_scan_id": sid}, {"scan_id": sid}],
            "status": "open",
        },
        {
            "_id": 1,
            "cve_id": 1,
            "rule_id": 1,
            "kind": 1,
            "severity": 1,
            "risk_score": 1,
            "package_name": 1,
            "file_path": 1,
            "kev": 1,
        },
    )

    blocking: list[BlockingFindingOut] = []
    seen_ids: set[str] = set()

    def _push(finding: dict[str, Any], reason: str) -> None:
        fid = str(finding["_id"])
        if fid in seen_ids:
            # Same finding may trip multiple gates — keep first reason
            # (most-specific wins by ordering below).
            return
        seen_ids.add(fid)
        risk = finding.get("risk_score")
        blocking.append(
            BlockingFindingOut(
                id=fid,
                cve_id=finding.get("cve_id"),
                rule_id=finding.get("rule_id"),
                kind=finding.get("kind"),
                severity=finding.get("severity"),
                risk_score=float(risk) if isinstance(risk, (int, float)) else None,
                package_name=finding.get("package_name"),
                file_path=finding.get("file_path"),
                reason=reason,
            )
        )

    async for f in cursor:
        sev = f.get("severity")
        # 1. KEV — strongest signal: an open finding actively exploited in the wild.
        if block_on_kev and bool(f.get("kev")):
            _push(f, "kev_listed")
            continue
        # 2. Risk score floor — composite signal that already includes KEV/EPSS/reachability.
        risk = f.get("risk_score")
        if isinstance(risk, (int, float)) and min_risk_score > 0 and risk >= min_risk_score:
            _push(f, f"risk_score>={int(min_risk_score)}")
            continue
        # 3. block-pr policy rules from the workspace.
        matched_rule = False
        pkg = (f.get("package_name") or "").strip().lower()
        for rn, th in block_rule_severity:
            if _meets_severity(sev, th):
                _push(f, f'rule:"{rn}" (severity>={th})')
                matched_rule = True
                break
        if matched_rule:
            continue
        for rn, needle in block_rule_pkgs:
            if needle and pkg and needle in pkg:
                _push(f, f'rule:"{rn}" (component blocklist)')
                matched_rule = True
                break
        if matched_rule:
            continue
        # 4. CLI severity gate — applied last so per-rule reasons win.
        if min_severity and _meets_severity(sev, min_severity):
            _push(f, f"severity>={min_severity}")

    blocked = bool(blocking)
    if scan_status not in {"completed", "failed", "cancelled"}:
        # Verdict is only meaningful on terminal scans. Don't pretend
        # 'pending' = green.
        summary = (
            f"Scan still {scan_status}; no verdict yet. The CLI will keep polling."
        )
        return PolicyVerdictOut(
            scan_id=scan_id,
            scan_status=scan_status,
            blocked=False,
            blocking_count=0,
            blocking_findings=[],
            summary=summary,
            gates={
                "min_severity": min_severity,
                "min_risk_score": min_risk_score,
                "block_on_kev": block_on_kev,
            },
        )

    if blocked:
        summary = (
            f"BLOCKED: {len(blocking)} open finding(s) violate the CI policy. "
            "Inspect blocking_findings for details."
        )
    else:
        summary = "PASS: no open findings violate the configured CI policy."

    return PolicyVerdictOut(
        scan_id=scan_id,
        scan_status=scan_status,
        blocked=blocked,
        blocking_count=len(blocking),
        blocking_findings=blocking,
        summary=summary,
        gates={
            "min_severity": min_severity,
            "min_risk_score": min_risk_score,
            "block_on_kev": block_on_kev,
        },
    )

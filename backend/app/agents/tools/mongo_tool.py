"""MongoDB tools for CrewAI (sync pymongo; scan-scoped writes)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from crewai.tools import tool
from pymongo.database import Database

from app.audit.service import record_event_sync
from app.pipeline.models import parse_pipeline

_SEVERITY_ORDER: dict[str, int] = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}


def build_mongo_scan_tools(scan_id: str, db: Database) -> list[Any]:
    """Build tools that operate only on the given scan_id."""
    sid = ObjectId(scan_id)

    def _fid(hex_id: str) -> ObjectId:
        return ObjectId(hex_id)

    @tool
    def mongo_get_scan_snapshot() -> str:
        """Scan overview for the current scan_id: status, SBOM path, component/finding totals, severity bucket counts (JSON). Call first to anchor every other tool on real numbers."""
        doc = db.scans.find_one({"_id": sid})
        if not doc:
            return json.dumps({"error": "scan not found"})
        out = {
            "status": doc.get("status"),
            "sbom_path": doc.get("sbom_path"),
            "total_components": doc.get("total_components", 0),
            "total_findings": doc.get("total_findings", 0),
            "critical_count": doc.get("critical_count", 0),
            "high_count": doc.get("high_count", 0),
            "medium_count": doc.get("medium_count", 0),
            "low_count": doc.get("low_count", 0),
        }
        return json.dumps(out)

    @tool
    def mongo_list_sbom_sample(limit: int = 25) -> str:
        """Sample CycloneDX components persisted for this scan: name, version, purl (JSON array, capped). Use to sanity-check SBOM coverage vs. an empty or tiny SBOM."""
        cap = max(1, min(80, int(limit)))
        cur = db.sbom_components.find({"scan_id": sid}).limit(cap)
        rows = [
            {"name": d.get("name"), "version": d.get("version"), "purl": d.get("purl")}
            for d in cur
        ]
        return json.dumps(rows)

    @tool
    def mongo_list_findings_brief(limit: int = 15) -> str:
        """List findings tied to this scan (last_seen_scan_id): id, CVE, severity, status, CVSS, package_name, affected_versions, fixed_version (JSON array). Use package_name + fixed_version for remediation; id is required for updates and github_try_remediation_pr."""
        cap = max(1, min(40, int(limit)))
        scan_doc = db.scans.find_one({"_id": sid})
        pl = parse_pipeline((scan_doc or {}).get("pipeline"))
        q: dict[str, Any] = {"last_seen_scan_id": sid}
        if not pl.crew_include_nested_findings:
            q["$or"] = [
                {"finding_source": {"$ne": "nested_osv"}},
                {"finding_source": {"$exists": False}},
            ]
        # Cap fetch then sort so worst severities appear first when the agent uses a small limit.
        docs = list(db.findings.find(q).limit(max(cap * 4, 80)))
        docs.sort(
            key=lambda d: (
                _SEVERITY_ORDER.get(str(d.get("severity") or "").lower(), 99),
                str(d.get("cve_id") or ""),
            )
        )
        rows: list[dict[str, Any]] = []
        for d in docs[:cap]:
            rows.append(
                {
                    "id": str(d["_id"]),
                    "cve_id": d.get("cve_id"),
                    "severity": d.get("severity"),
                    "status": d.get("status", "open"),
                    "cvss_score": d.get("cvss_score"),
                    "package_name": d.get("package_name"),
                    "affected_versions": d.get("affected_versions"),
                    "fixed_version": d.get("fixed_version"),
                    "analysis_scope": d.get("analysis_scope"),
                    "dependency_depth": d.get("dependency_depth"),
                    "finding_source": d.get("finding_source"),
                    # FR-04 vendor advisory pointers + FR-06 reachability hint.
                    "ghsa_id": d.get("ghsa_id"),
                    "vendor_advisory_url": d.get("vendor_advisory_url"),
                    "reachability": d.get("reachability") or "unknown",
                    # Same-package PR consolidation. The pipeline computes the
                    # MAX fixed_version across all CVEs on this package so the
                    # agent can open ONE PR that closes every co-located CVE.
                    # Only the lead finding should trigger github_try_remediation_pr;
                    # non-leads get remediation text only. The PR tool enforces
                    # this too — calls on non-leads short-circuit with a stub.
                    "package_target_version": d.get("package_target_version"),
                    "pr_lead_for_package": bool(d.get("pr_lead_for_package")),
                    "package_covered_cves": list(d.get("package_covered_cves") or []),
                }
            )
        return json.dumps(rows)

    @tool
    def mongo_update_finding_enrichment(
        finding_id: str,
        agent_summary: str,
        reachability: str = "",
    ) -> str:
        """Persist classifier output: agent_summary (always) and reachability (only if
        you have concrete evidence: 'reachable' when the vulnerable code path is
        exercised, 'unreachable' when it isn't). Leave empty / omit to preserve the
        static analyzer's value. Passing 'unknown' is treated as leave-empty — the
        static analyzer's result is authoritative and must not be overwritten by an
        LLM guess. Only updates rows tied to the current scan."""
        try:
            fid = _fid(finding_id.strip())
        except InvalidId:
            return "error: invalid finding_id"
        r = (reachability or "").strip().lower()
        set_doc: dict[str, Any] = {
            "agent_summary": agent_summary.strip()[:8000],
            "updated_at": datetime.now(timezone.utc),
        }
        # Only accept reachable / unreachable as explicit evidence. 'unknown' or
        # empty → do not touch the field (preserves FR-06 analyzer output).
        if r in ("reachable", "unreachable"):
            set_doc["reachability"] = r
        res = db.findings.update_one(
            {"_id": fid, "last_seen_scan_id": sid},
            {"$set": set_doc},
        )
        return "updated" if res.modified_count else ("noop" if res.matched_count else "not_found")

    @tool
    def mongo_list_active_policy_rules() -> str:
        """Load enabled governance rules (name, rule_type, config). Empty list means do not auto-change finding statuses."""
        cur = db.policy_rules.find({"is_active": True}).limit(50)
        rules = []
        for d in cur:
            rules.append(
                {
                    "id": str(d["_id"]),
                    "name": d.get("name"),
                    "rule_type": d.get("rule_type"),
                    "config": d.get("config") or {},
                }
            )
        return json.dumps(rules)

    @tool
    def mongo_apply_policy_decision(
        finding_id: str,
        new_status: str,
        policy_note: str,
    ) -> str:
        """Apply a policy outcome: set status (open|accepted|resolved|false_positive|remediated) and append [Policy] note to agent_summary. Use after confirming rule match."""
        try:
            fid = _fid(finding_id.strip())
        except InvalidId:
            return "error: invalid finding_id"
        st = new_status.strip().lower()
        if st not in ("open", "accepted", "resolved", "false_positive", "remediated"):
            return "error: invalid status"
        doc = db.findings.find_one({"_id": fid, "last_seen_scan_id": sid})
        if not doc:
            return "not_found"
        prev = (doc.get("agent_summary") or "").strip()
        note = policy_note.strip()[:4000]
        merged = f"{prev}\n\n[Policy] {note}".strip() if note else prev
        now = datetime.now(timezone.utc)
        # Extract rule name when the note follows the "Rule: <name>" convention; falls
        # back to storing the full note as the rule label so the Agents view counter works.
        rule_label = note[:200] if note else None
        if note:
            for prefix in ("Rule:", "Policy rule:", "Rule "):
                if note.lower().startswith(prefix.lower()):
                    rule_label = note[len(prefix):].strip().split("\n", 1)[0][:200]
                    break
        db.findings.update_one(
            {"_id": fid},
            {
                "$set": {
                    "status": st,
                    "agent_summary": merged[:8000],
                    "policy_rule_name": rule_label,
                    "policy_decided_at": now,
                    "updated_at": now,
                }
            },
        )
        record_event_sync(
            db,
            actor_type="agent",
            actor_id="policy",
            actor_label="Crew Policy Agent",
            action="finding.policy_decision",
            target_type="finding",
            target_id=str(fid),
            decision=st,
            details={
                "scan_id": str(sid),
                "previous_status": doc.get("status"),
                "policy_note": note[:240],
            },
        )
        return "ok"

    @tool
    def mongo_save_remediation_suggestion(finding_id: str, remediation_markdown: str) -> str:
        """Write remediation_suggestion markdown on a finding (package, versions, files to edit, validation). finding_id must be the hex id from mongo_list_findings_brief."""
        try:
            fid = _fid(finding_id.strip())
        except InvalidId:
            return "error: invalid finding_id"
        now = datetime.now(timezone.utc)
        res = db.findings.update_one(
            {"_id": fid, "last_seen_scan_id": sid},
            {"$set": {"remediation_suggestion": remediation_markdown.strip()[:8000], "updated_at": now}},
        )
        result = "updated" if res.modified_count else ("noop" if res.matched_count else "not_found")
        if result == "updated":
            record_event_sync(
                db,
                actor_type="agent",
                actor_id="remediation",
                actor_label="Crew Remediation Agent",
                action="finding.remediation_suggested",
                target_type="finding",
                target_id=str(fid),
                details={
                    "scan_id": str(sid),
                    "suggestion_excerpt": remediation_markdown.strip()[:240],
                },
            )
        return result

    @tool
    def mongo_update_finding_pr_stub(finding_id: str, message: str) -> str:
        """Append a short [Remediation] note to agent_summary when PR automation failed or needs human follow-up."""
        try:
            fid = _fid(finding_id.strip())
        except InvalidId:
            return "error: invalid finding_id"
        doc = db.findings.find_one({"_id": fid, "last_seen_scan_id": sid})
        if not doc:
            return "not_found"
        prev = (doc.get("agent_summary") or "").strip()
        msg = message.strip()[:2000]
        merged = f"{prev}\n\n[Remediation] {msg}".strip()
        now = datetime.now(timezone.utc)
        db.findings.update_one(
            {"_id": fid},
            {"$set": {"agent_summary": merged[:8000], "updated_at": now}},
        )
        return "ok"

    return [
        mongo_get_scan_snapshot,
        mongo_list_sbom_sample,
        mongo_list_findings_brief,
        mongo_update_finding_enrichment,
        mongo_list_active_policy_rules,
        mongo_apply_policy_decision,
        mongo_save_remediation_suggestion,
        mongo_update_finding_pr_stub,
    ]

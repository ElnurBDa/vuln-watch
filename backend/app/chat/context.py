"""Build a "knowledge pack" from Mongo for the requested scope.

The pack is rendered as a structured Markdown blob that the LLM
consumes as a system message. We deliberately keep it compact and
cite collection names / IDs so the LLM can reference them precisely
in its answer.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId

from app.chat.models import ChatContextSummary, ChatScope
from app.database import get_database


_MAX_CHARS = 18_000  # ample for an 8k–32k context window


def _safe_oid(s: str | None) -> ObjectId | None:
    if not s:
        return None
    try:
        return ObjectId(s)
    except InvalidId:
        return None


def _trunc(text: str, n: int = 240) -> str:
    text = (text or "").strip().replace("\n", " ")
    return text if len(text) <= n else text[: n - 1] + "…"


async def build_knowledge_pack(scope: ChatScope) -> tuple[str, ChatContextSummary]:
    """Return (markdown_blob, summary). Blob is capped at ~18k chars."""
    db = get_database()
    parts: list[str] = []
    counts: dict[str, int] = {}
    label_bits: list[str] = []

    # Workspace stats — always included.
    open_total = await db.findings.count_documents({"status": "open"})
    proj_total = await db.projects.count_documents({})
    counts["projects"] = proj_total
    counts["findings_open"] = open_total
    parts.append(
        f"## Workspace stats\n\n"
        f"- Projects: {proj_total}\n"
        f"- Open findings (workspace): {open_total}\n"
    )

    project_oid = _safe_oid(scope.project_id)
    scan_oid = _safe_oid(scope.scan_id)
    finding_oid = _safe_oid(scope.finding_id)

    project_doc: dict[str, Any] | None = None
    if project_oid is not None:
        project_doc = await db.projects.find_one({"_id": project_oid})

    if scan_oid and not project_oid:
        scan_doc = await db.scans.find_one({"_id": scan_oid}, {"project_id": 1})
        if scan_doc and scan_doc.get("project_id"):
            project_oid = scan_doc["project_id"]
            project_doc = await db.projects.find_one({"_id": project_oid})

    if finding_oid and not project_oid:
        f_doc = await db.findings.find_one({"_id": finding_oid}, {"project_id": 1})
        if f_doc and f_doc.get("project_id"):
            project_oid = f_doc["project_id"]
            project_doc = await db.projects.find_one({"_id": project_oid})

    # Project context
    if project_doc is not None:
        label_bits.append(f"project={project_doc.get('name')}")
        parts.append(
            f"## Project: {project_doc.get('name')}\n\n"
            f"- ID: `{project_doc['_id']}`\n"
            f"- Repo: `{project_doc.get('repo_url')}`\n"
            f"- Exposure: `{project_doc.get('exposure') or 'unset (treated as internal)'}`\n"
            f"- Business criticality: `{project_doc.get('business_criticality') or 'unset (treated as 3)'}`\n"
        )

        # Top 15 highest-risk OPEN findings on this project
        top_cursor = db.findings.find(
            {"project_id": project_oid, "status": "open"},
            {"cve_id": 1, "rule_id": 1, "kind": 1, "severity": 1, "risk_score": 1,
             "package_name": 1, "kev": 1, "epss_percentile": 1,
             "agent_summary": 1, "remediation_suggestion": 1, "fixed_version": 1},
            sort=[("risk_score", -1)],
            limit=15,
        )
        rows: list[dict[str, Any]] = [r async for r in top_cursor]
        counts["top_risk"] = len(rows)
        if rows:
            parts.append("## Top open findings by risk score\n")
            for r in rows:
                ident = r.get("cve_id") or r.get("rule_id") or str(r.get("_id"))
                sev = (r.get("severity") or "?").upper()
                rs = r.get("risk_score")
                rs_s = f"risk={int(rs):3d}" if isinstance(rs, (int, float)) else "risk=?"
                kev = " 🔥KEV" if r.get("kev") else ""
                pkg = f" pkg={r.get('package_name')}" if r.get("package_name") else ""
                fix = f" → fix={r['fixed_version']}" if r.get("fixed_version") else ""
                summary = ""
                if r.get("agent_summary"):
                    summary = f"\n  summary: {_trunc(str(r['agent_summary']), 200)}"
                parts.append(
                    f"- **[{sev:<8}]** `{ident}` — {rs_s}{kev}{pkg}{fix}{summary}"
                )
            parts.append("")

        # Last scan summary
        last_scan = await db.scans.find_one(
            {"project_id": project_oid},
            sort=[("created_at", -1)],
        )
        if last_scan:
            parts.append(
                f"## Last scan\n\n"
                f"- ID: `{last_scan['_id']}` · status: `{last_scan.get('status')}` ·"
                f" components: {last_scan.get('total_components', 0)} ·"
                f" findings: {last_scan.get('total_findings', 0)}\n"
                f"- Severity counts:"
                f" critical={last_scan.get('critical_count', 0)}"
                f" high={last_scan.get('high_count', 0)}"
                f" medium={last_scan.get('medium_count', 0)}"
                f" low={last_scan.get('low_count', 0)}\n"
            )

    # Scan zoom — top findings on this exact scan
    if scan_oid is not None:
        scan_doc = await db.scans.find_one({"_id": scan_oid})
        if scan_doc:
            label_bits.append(f"scan={scan_oid}")
            parts.append(
                f"## Scan focus: `{scan_oid}`\n\n"
                f"- Status: `{scan_doc.get('status')}` ·"
                f" total findings: {scan_doc.get('total_findings', 0)}\n"
            )
            f_cursor = db.findings.find(
                {"$or": [{"last_seen_scan_id": scan_oid}, {"scan_id": scan_oid}],
                 "status": "open"},
                {"cve_id": 1, "rule_id": 1, "severity": 1, "risk_score": 1,
                 "package_name": 1},
                sort=[("risk_score", -1)],
                limit=20,
            )
            sub: list[str] = []
            async for r in f_cursor:
                ident = r.get("cve_id") or r.get("rule_id") or str(r.get("_id"))
                sev = (r.get("severity") or "?").upper()
                rs = r.get("risk_score")
                rs_s = f"risk={int(rs):3d}" if isinstance(rs, (int, float)) else ""
                pkg = f" pkg={r['package_name']}" if r.get("package_name") else ""
                sub.append(f"- **[{sev}]** `{ident}` {rs_s}{pkg}")
            if sub:
                parts.append("Open findings on this scan:")
                parts.extend(sub)
                parts.append("")

    # Finding zoom — full detail of one finding
    if finding_oid is not None:
        f = await db.findings.find_one({"_id": finding_oid})
        if f:
            label_bits.append(f"finding={finding_oid}")
            parts.append(
                f"## Finding focus: `{finding_oid}`\n\n"
                f"- CVE: `{f.get('cve_id')}` · severity: `{f.get('severity')}`"
                f" · risk_score: `{f.get('risk_score')}`\n"
                f"- Package: `{f.get('package_name')}` · fixed: `{f.get('fixed_version')}`\n"
                f"- Status: `{f.get('status')}` · reachability: `{f.get('reachability')}`"
                f" · KEV: `{bool(f.get('kev'))}` · EPSS pct: `{f.get('epss_percentile')}`\n"
                f"- Description: {_trunc(f.get('description') or '', 600)}\n"
                f"- Agent summary: {_trunc(f.get('agent_summary') or '', 600)}\n"
                f"- Remediation: {_trunc(f.get('remediation_suggestion') or '', 600)}\n"
            )

    # Recent audit events for the resolved scope
    audit_q: dict[str, Any] = {}
    if finding_oid is not None:
        audit_q = {"target_type": "finding", "target_id": str(finding_oid)}
    elif scan_oid is not None:
        audit_q = {"target_type": "scan", "target_id": str(scan_oid)}
    elif project_oid is not None:
        audit_q = {"$or": [
            {"target_type": "project", "target_id": str(project_oid)},
            {"details.project_id": str(project_oid)},
        ]}
    cursor = db.audit_events.find(
        audit_q, {"ts": 1, "action": 1, "decision": 1, "target_type": 1, "target_id": 1, "details": 1},
        sort=[("ts", -1)],
        limit=15,
    )
    audit_rows = [a async for a in cursor]
    counts["recent_audit_events"] = len(audit_rows)
    if audit_rows:
        parts.append("## Recent audit events\n")
        for a in audit_rows:
            parts.append(
                f"- `{a.get('ts').isoformat() if isinstance(a.get('ts'), datetime) else a.get('ts')}`"
                f" — **{a.get('action')}** `{a.get('decision') or ''}`"
                f" (target {a.get('target_type')}/{a.get('target_id')})"
            )
        parts.append("")

    blob = "\n".join(parts)
    if len(blob) > _MAX_CHARS:
        blob = blob[:_MAX_CHARS] + "\n\n*[knowledge pack truncated]*\n"

    label = ", ".join(label_bits) or "workspace"
    return blob, ChatContextSummary(label=label, counts=counts)

"""DB → canonical VEX statements for a given project.

Reads `findings` and the project doc, applies the status mapping rules,
returns a `VexDocument`. Caller decides which serializer to invoke on
the result.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.database import get_database
from app.vex.models import VexDocument, VexJustification, VexProduct, VexStatement, VexStatus


# Internal triage status → VEX status. Misconfigs / secrets are skipped
# entirely (VEX is for CVE-shaped findings only).
_STATUS_MAP: dict[str, VexStatus] = {
    "open": "under_investigation",
    "accepted": "affected",
    "false_positive": "not_affected",
    "resolved": "fixed",
    "remediated": "fixed",
}


def _justification_for(status: VexStatus, reachability: str | None) -> VexJustification | None:
    """`not_affected` REQUIRES a justification per OpenVEX spec. We pick
    one based on the reachability classifier output:

    - `unreachable` → `vulnerable_code_not_in_execute_path` (the import-grep
      pass found no call site).
    - anything else → `vulnerable_code_cannot_be_controlled_by_adversary`
      (defensible default for human "false positive" triage decisions).

    Other statuses don't require justifications; we return None so the
    serializer can omit the field."""
    if status != "not_affected":
        return None
    r = (reachability or "").strip().lower()
    if r == "unreachable":
        return "vulnerable_code_not_in_execute_path"
    return "vulnerable_code_cannot_be_controlled_by_adversary"


def _impact_statement(doc: dict[str, Any]) -> str | None:
    """Use the agent_summary or remediation_suggestion as the human-
    readable impact note when present. Falls back to None."""
    summary = (doc.get("agent_summary") or "").strip()
    if summary:
        return summary[:1000]
    notes = doc.get("notes") or []
    if isinstance(notes, list) and notes:
        last = notes[-1]
        if isinstance(last, dict):
            t = (last.get("text") or "").strip()
            if t:
                return t[:1000]
    return None


def _action_statement(doc: dict[str, Any]) -> str | None:
    rem = (doc.get("remediation_suggestion") or "").strip()
    if rem:
        return rem[:1000]
    fix = (doc.get("fixed_version") or "").strip()
    if fix:
        return f"Upgrade to {fix} or later."
    return None


def _oid(s: str) -> ObjectId:
    try:
        return ObjectId(s)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Project not found") from exc


async def build_vex_document(
    project_id: str,
    *,
    include_under_investigation: bool = False,
) -> VexDocument:
    """Walk this project's findings, return a `VexDocument` ready for
    serialization. Skips:

    - non-CVE kinds (misconfig / secret) — VEX is for CVEs only
    - findings with `status="open"` unless `include_under_investigation=True`
      (most consumers don't want to see in-flight triage)
    """
    db = get_database()
    pid = _oid(project_id)
    project = await db.projects.find_one({"_id": pid})
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")

    project_name = str(project.get("name") or project_id)
    repo_url = project.get("repo_url") or None

    cursor = db.findings.find(
        {"project_id": pid},
        sort=[("updated_at", -1)],
    )

    statements: list[VexStatement] = []
    seen: set[tuple[str, str | None]] = set()
    async for f in cursor:
        if (f.get("kind") or "vulnerability") != "vulnerability":
            continue
        cve = (f.get("cve_id") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue

        internal_status = (f.get("status") or "open").strip().lower()
        if internal_status == "open" and not include_under_investigation:
            continue
        vex_status = _STATUS_MAP.get(internal_status)
        if vex_status is None:
            continue

        purl = None
        component = None
        cid = f.get("component_id")
        if cid:
            cdoc = await db.sbom_components.find_one({"_id": cid})
            if cdoc:
                purl = cdoc.get("purl")
                component = cdoc

        # Dedupe per (cve, purl) — multiple master findings for the same
        # (cve, package) shouldn't double-count in the VEX document.
        key = (cve, purl or f.get("package_name"))
        if key in seen:
            continue
        seen.add(key)

        product = VexProduct(
            project_id=project_id,
            project_name=project_name,
            repo_url=repo_url,
            component_name=(component or {}).get("name") if component else f.get("package_name"),
            component_version=(component or {}).get("version") if component else f.get("affected_versions"),
            purl=purl,
        )

        ts = f.get("updated_at") or f.get("last_seen_at") or datetime.now(timezone.utc)
        if isinstance(ts, datetime) and ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        statements.append(
            VexStatement(
                cve_id=cve,
                status=vex_status,
                justification=_justification_for(vex_status, f.get("reachability")),
                impact_statement=_impact_statement(f),
                action_statement=_action_statement(f),
                product=product,
                timestamp=ts,
            )
        )

    now = datetime.now(timezone.utc)
    doc_id = f"vulnwatch:{project_id}:{int(now.timestamp())}"
    return VexDocument(
        document_id=doc_id,
        project_id=project_id,
        project_name=project_name,
        project_repo_url=repo_url,
        timestamp=now,
        statements=statements,
    )

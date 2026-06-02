"""Finding read helpers and document mapping."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException
from pymongo import MongoClient

from app.agents.tools.github_tool import try_remediation_pr_for_finding
from app.audit.service import record_event
from app.config import settings as app_settings
from app.database import get_database
from app.findings.models import FindingDetailOut, FindingNoteOut, FindingPrTriggerOut, SBOMComponentBrief


def _oid(s: str) -> ObjectId:
    try:
        return ObjectId(s)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Finding not found") from exc


def _normalize_notes(raw: Any) -> list[FindingNoteOut]:
    if not isinstance(raw, list):
        return []
    out: list[FindingNoteOut] = []
    for n in raw:
        if not isinstance(n, dict):
            continue
        text = n.get("text")
        if not isinstance(text, str) or not text.strip():
            continue
        aid = n.get("author_id")
        if aid is not None and not isinstance(aid, str):
            aid = str(aid)
        em = n.get("author_email")
        if em is not None and not isinstance(em, str):
            em = str(em)
        ca = n.get("created_at")
        if not isinstance(ca, datetime):
            continue
        out.append(
            FindingNoteOut(
                text=text.strip()[:8000],
                author_id=aid or "",
                author_email=em or "",
                created_at=ca,
            )
        )
    return out


async def get_finding_detail(finding_id: str) -> FindingDetailOut:
    db = get_database()
    fid = _oid(finding_id)
    doc = await db.findings.find_one({"_id": fid})
    if not doc:
        raise HTTPException(status_code=404, detail="Finding not found")

    component: SBOMComponentBrief | None = None
    cid = doc.get("component_id")
    if cid:
        cdoc = await db.sbom_components.find_one({"_id": cid})
        if cdoc:
            component = SBOMComponentBrief(
                id=str(cdoc["_id"]),
                name=cdoc.get("name") or "",
                version=cdoc.get("version"),
                purl=cdoc.get("purl"),
            )
    sid_ref = doc.get("last_seen_scan_id") or doc.get("scan_id")
    scan = await db.scans.find_one({"_id": sid_ref}) if sid_ref else None
    project_id = str(scan["project_id"]) if scan else ""

    pr_num = doc.get("pr_number")
    pr_int: int | None
    if pr_num is None:
        pr_int = None
    elif isinstance(pr_num, int):
        pr_int = pr_num
    else:
        try:
            pr_int = int(pr_num)
        except (TypeError, ValueError):
            pr_int = None

    assign = doc.get("assigned_to")
    assigned_s: str | None
    if assign is None:
        assigned_s = None
    elif isinstance(assign, ObjectId):
        assigned_s = str(assign)
    else:
        assigned_s = str(assign)

    sid_disp = doc.get("last_seen_scan_id") or doc.get("scan_id")
    scan_id_str = str(sid_disp) if sid_disp is not None else ""

    pr_trig = doc.get("pr_triggered_by")
    pr_trig_s: str | None
    if pr_trig is None:
        pr_trig_s = None
    elif isinstance(pr_trig, ObjectId):
        pr_trig_s = str(pr_trig)
    else:
        pr_trig_s = str(pr_trig)

    return FindingDetailOut(
        id=str(doc["_id"]),
        scan_id=scan_id_str,
        project_id=project_id,
        package_name=doc.get("package_name"),
        dedupe_key=doc.get("dedupe_key"),
        component=component,
        cve_id=doc.get("cve_id"),
        severity=doc.get("severity"),
        cvss_score=doc.get("cvss_score"),
        description=doc.get("description"),
        affected_versions=doc.get("affected_versions"),
        fixed_version=doc.get("fixed_version"),
        status=str(doc.get("status", "open")),
        reachability=doc.get("reachability"),
        exploit_maturity=doc.get("exploit_maturity"),
        pr_url=doc.get("pr_url"),
        pr_number=pr_int,
        pr_triggered_at=doc.get("pr_triggered_at"),
        pr_triggered_by=pr_trig_s,
        pr_head_sha=doc.get("pr_head_sha"),
        pr_ci_status=doc.get("pr_ci_status"),
        pr_ci_status_at=doc.get("pr_ci_status_at"),
        pr_ci_checks=list(doc.get("pr_ci_checks") or []),
        pr_merge_commit_sha=doc.get("pr_merge_commit_sha"),
        pr_auto_merged_at=doc.get("pr_auto_merged_at"),
        pr_state=doc.get("pr_state"),
        pr_merged=doc.get("pr_merged"),
        pr_merged_at=doc.get("pr_merged_at"),
        pr_closed_at=doc.get("pr_closed_at"),
        pr_merged_by=doc.get("pr_merged_by"),
        pr_merged_externally=doc.get("pr_merged_externally"),
        pr_closed_without_merge=doc.get("pr_closed_without_merge"),
        pr_state_checked_at=doc.get("pr_state_checked_at"),
        agent_summary=doc.get("agent_summary"),
        remediation_suggestion=doc.get("remediation_suggestion"),
        assigned_to=assigned_s,
        notes=_normalize_notes(doc.get("notes")),
        created_at=doc.get("created_at"),
        updated_at=doc.get("updated_at"),
        first_seen_at=doc.get("first_seen_at"),
        last_seen_at=doc.get("last_seen_at"),
        remediated_at=doc.get("remediated_at"),
        analysis_scope=doc.get("analysis_scope"),
        dependency_depth=doc.get("dependency_depth"),
        dependency_chain=list(doc["dependency_chain"]) if isinstance(doc.get("dependency_chain"), list) else None,
        finding_source=doc.get("finding_source"),
        epss_score=doc.get("epss_score"),
        epss_percentile=doc.get("epss_percentile"),
        kev=doc.get("kev"),
        kev_date_added=doc.get("kev_date_added"),
        risk_score=doc.get("risk_score"),
        risk_score_breakdown=doc.get("risk_score_breakdown"),
        risk_scored_at=doc.get("risk_scored_at"),
        kind=doc.get("kind"),
        rule_id=doc.get("rule_id"),
        title=doc.get("title"),
        resolution=doc.get("resolution"),
        file_path=doc.get("file_path"),
        start_line=doc.get("start_line"),
        end_line=doc.get("end_line"),
    )


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def refresh_finding_pr_state(finding_id: str) -> dict[str, Any]:
    """On-demand re-check of a single finding's GitHub PR state."""
    from app.agents.ci_gate import _apply_pr_state_update, _fetch_pr_state_sync

    db = get_database()
    fid = _oid(finding_id)
    doc = await db.findings.find_one({"_id": fid})
    if not doc:
        raise HTTPException(status_code=404, detail="Finding not found")
    pr_number = doc.get("pr_number")
    pr_url = doc.get("pr_url")
    if not pr_number or not pr_url:
        return {"outcome": "no_pr"}
    pid = doc.get("project_id")
    project = await db.projects.find_one({"_id": pid}) if pid else None
    if not project:
        raise HTTPException(status_code=404, detail="Project missing")
    from app.agents.tools.github_tool import _decrypt_project_token, parse_github_owner_repo

    slug = parse_github_owner_repo(project.get("repo_url") or "")
    if not slug:
        raise HTTPException(status_code=400, detail="Could not parse repo owner/repo")
    owner, repo_name = slug
    token = _decrypt_project_token(
        project.get("github_token_enc"), app_settings.fernet_key
    ) or (app_settings.github_app_token or "").strip()
    if not token:
        raise HTTPException(status_code=400, detail="No GitHub token on project")
    info = await asyncio.to_thread(
        _fetch_pr_state_sync, token, owner, repo_name, int(pr_number)
    )
    if info is None:
        return {"outcome": "github_unreachable"}
    outcome = await _apply_pr_state_update(db, fid=fid, state_info=info, pr_url=pr_url)
    return {"outcome": outcome, "state": info.get("state"), "merged": info.get("merged")}


async def consolidate_project_findings(
    project_id: str, *, acting_user_id: str | None = None
) -> int:
    """Admin-triggered duplicate-findings sweep for a project."""
    from app.findings.finding_sync import _consolidate_duplicate_findings

    db = get_database()
    try:
        pid = ObjectId(project_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Project not found") from exc
    proj = await db.projects.find_one({"_id": pid})
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")
    removed = await _consolidate_duplicate_findings(db, project_id=pid, now=utcnow())
    await record_event(
        db,
        actor_type="user",
        actor_id=acting_user_id,
        actor_label=None,
        action="project.findings_consolidated",
        target_type="project",
        target_id=project_id,
        decision=str(removed),
        details={"removed": removed},
    )
    return int(removed)


async def trigger_finding_remediation_pr(
    finding_id: str,
    *,
    triggered_by_user_id: str | None = None,
) -> FindingPrTriggerOut:
    """Run GitHub remediation flow (sync PyGithub + pymongo) in a thread pool."""
    _oid(finding_id)

    def _run() -> str:
        client = MongoClient(app_settings.mongo_url, serverSelectionTimeoutMS=60000)
        try:
            db = client[app_settings.mongo_db_name]
            return try_remediation_pr_for_finding(db, finding_id, app_settings)
        finally:
            client.close()

    message = await asyncio.to_thread(_run)
    adb = get_database()
    now = utcnow()
    trig_set: dict[str, object] = {"pr_triggered_at": now}
    if triggered_by_user_id:
        try:
            trig_set["pr_triggered_by"] = ObjectId(triggered_by_user_id)
        except InvalidId:
            trig_set["pr_triggered_by"] = None
    await adb.findings.update_one({"_id": _oid(finding_id)}, {"$set": trig_set})
    doc = await adb.findings.find_one({"_id": _oid(finding_id)})
    pr_num = doc.get("pr_number") if doc else None
    pr_int: int | None
    if pr_num is None:
        pr_int = None
    elif isinstance(pr_num, int):
        pr_int = pr_num
    else:
        try:
            pr_int = int(pr_num)
        except (TypeError, ValueError):
            pr_int = None
    await record_event(
        adb,
        actor_type="user",
        actor_id=triggered_by_user_id,
        actor_label=None,
        action="finding.pr_triggered",
        target_type="finding",
        target_id=finding_id,
        decision="opened" if (doc and doc.get("pr_url")) else "no_pr",
        details={
            "pr_url": doc.get("pr_url") if doc else None,
            "pr_number": pr_int,
            "result_message": message[:240],
        },
    )
    return FindingPrTriggerOut(
        message=message,
        pr_url=doc.get("pr_url") if doc else None,
        pr_number=pr_int,
    )

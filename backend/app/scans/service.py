import shutil
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.audit.service import record_event
from app.auth.models import CurrentUser
from app.database import get_database
from app.pipeline.models import parse_pipeline
from app.scans.models import (
    AgentActivityOut,
    AgentLogEntryOut,
    AgentPipelineStepOut,
    FindingListOut,
    PaginatedComponents,
    PaginatedFindings,
    SBOMComponentOut,
    ScanAgentSummaryOut,
    ScanDetailOut,
    ScanIntelRow,
    ScanPrLink,
    SbomQualityOut,
)


def _oid(s: str) -> ObjectId:
    try:
        return ObjectId(s)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Invalid id") from exc


def _scan_detail(doc: dict[str, Any]) -> ScanDetailOut:
    sq_raw = doc.get("sbom_quality")
    sq: SbomQualityOut | None = None
    if isinstance(sq_raw, dict):
        lvl = sq_raw.get("level")
        w = sq_raw.get("warnings")
        if isinstance(lvl, str) and lvl in ("ok", "warn", "bad") and isinstance(w, list):
            sq = SbomQualityOut(level=lvl, warnings=[str(x) for x in w[:20]])

    pl = parse_pipeline(doc["pipeline"]) if doc.get("pipeline") is not None else None

    return ScanDetailOut(
        id=str(doc["_id"]),
        project_id=str(doc["project_id"]),
        status=doc["status"],
        triggered_by=str(doc["triggered_by"]),
        created_at=doc["created_at"],
        started_at=doc.get("started_at"),
        completed_at=doc.get("completed_at"),
        sbom_path=doc.get("sbom_path"),
        sbom_spdx_path=doc.get("sbom_spdx_path"),
        total_components=int(doc.get("total_components", 0)),
        total_findings_raw=(
            int(doc["total_findings_raw"])
            if isinstance(doc.get("total_findings_raw"), (int, float))
            else None
        ),
        total_findings=int(doc.get("total_findings", 0)),
        critical_count=int(doc.get("critical_count", 0)),
        high_count=int(doc.get("high_count", 0)),
        medium_count=int(doc.get("medium_count", 0)),
        low_count=int(doc.get("low_count", 0)),
        error_message=doc.get("error_message"),
        crew_summary_text=doc.get("crew_summary_text"),
        crew_finished_at=doc.get("crew_finished_at"),
        crew_started_at=doc.get("crew_started_at"),
        crew_error=doc.get("crew_error"),
        sbom_quality=sq,
        slsa_attestations=(doc.get("slsa_attestations") if isinstance(doc.get("slsa_attestations"), dict) else None),
        pipeline=pl,
        nested_finding_count=int(doc.get("nested_finding_count", 0)),
        cancel_requested=bool(doc.get("cancel_requested")),
        triage_duration_sec=doc.get("triage_duration_sec"),
        triage_sla_seconds=doc.get("triage_sla_seconds"),
        triage_sla_breached=doc.get("triage_sla_breached"),
        stage_durations=dict(doc.get("stage_durations") or {}),
        sbom_duration_sec=doc.get("sbom_duration_sec"),
        sbom_sla_seconds=doc.get("sbom_sla_seconds"),
        sbom_sla_breached=doc.get("sbom_sla_breached"),
    )


async def request_scan_cancellation(
    scan_id: str, user: CurrentUser, *, force: bool = False
) -> None:
    """Cancel a scan.

    - `force=False` (cooperative): pending → cancelled; running → sets
      `cancel_requested=True` and the worker exits at the next checkpoint.
    - `force=True` (hard): flips status to `cancelled` immediately regardless
      of current stage. The worker watcher sees the status flip and SIGKILLs
      the active subprocess group (git / Syft / Trivy).
    """
    db = get_database()
    sid = _oid(scan_id)
    doc = await db.scans.find_one({"_id": sid})
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")
    st = doc.get("status")
    now = datetime.now(timezone.utc)

    if force:
        if st in ("completed", "failed", "cancelled"):
            raise HTTPException(
                status_code=400,
                detail="Scan already finished — nothing to force-cancel.",
            )
        await db.scans.update_one(
            {"_id": sid},
            {
                "$set": {
                    "status": "cancelled",
                    "completed_at": now,
                    "error_message": "Force-cancelled by user.",
                    "cancel_requested": True,
                }
            },
        )
        await record_event(
            db,
            actor_type="user",
            actor_id=user.id,
            actor_label=user.email,
            action="scan.force_cancelled",
            target_type="scan",
            target_id=scan_id,
            decision="cancelled",
            details={"previous_status": st},
        )
        return

    if st == "pending":
        res = await db.scans.update_one(
            {"_id": sid, "status": "pending"},
            {
                "$set": {
                    "status": "cancelled",
                    "completed_at": now,
                    "error_message": "Cancelled before the worker started.",
                    "cancel_requested": False,
                }
            },
        )
        if res.modified_count == 0:
            raise HTTPException(status_code=409, detail="Scan already started or finished.")
        await record_event(
            db,
            actor_type="user",
            actor_id=user.id,
            actor_label=user.email,
            action="scan.cancelled",
            target_type="scan",
            target_id=scan_id,
            decision="cancelled",
            details={"previous_status": "pending"},
        )
        return

    if st == "running":
        await db.scans.update_one(
            {"_id": sid, "status": "running"},
            {"$set": {"cancel_requested": True}},
        )
        await record_event(
            db,
            actor_type="user",
            actor_id=user.id,
            actor_label=user.email,
            action="scan.cancel_requested",
            target_type="scan",
            target_id=scan_id,
            decision="cooperative",
        )
        return

    raise HTTPException(
        status_code=400,
        detail="Only pending or running scans can be cancelled.",
    )


async def delete_scan(scan_id: str, user: CurrentUser) -> dict[str, Any]:
    """Hard-delete a terminal scan and everything that belonged to it.

    Cascades:

    * ``sbom_components`` rows for this scan,
    * ``scan_findings`` rows for this scan,
    * master ``findings`` whose ``last_seen_scan_id`` was this scan
      — re-pointed to the latest other scan that saw the same
      finding, OR deleted outright if no other scan covered them.

    Also fixes up the parent project's ``last_scan_id`` if we just
    removed its newest scan, and best-effort wipes the
    ``/tmp/vw_scan_<id>`` workdir for in-progress artefacts.

    Refuses to delete a ``pending``/``running`` scan — cancel first.
    Records a ``scan.deleted`` audit event with the cleanup tally.
    """
    db = get_database()
    sid = _oid(scan_id)
    scan = await db.scans.find_one({"_id": sid})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    st = scan.get("status")
    if st in ("pending", "running"):
        raise HTTPException(
            status_code=409,
            detail=(
                "Cannot delete a pending/running scan — cancel it first "
                "(POST /api/scans/{id}/cancel?force=true)."
            ),
        )
    project_id = scan.get("project_id")

    # ── 1. Master findings touched by this scan ───────────────────────
    affected_cursor = db.findings.find(
        {"last_seen_scan_id": sid},
        {"_id": 1, "introduced_in_scan_id": 1},
    )
    repointed = 0
    deleted_master = 0
    async for f in affected_cursor:
        prior = await db.scan_findings.find_one(
            {"finding_id": f["_id"], "scan_id": {"$ne": sid}},
            sort=[("scan_id", -1)],  # ObjectId is monotonic by creation time.
        )
        if prior:
            other_scan = await db.scans.find_one(
                {"_id": prior["scan_id"]},
                {"completed_at": 1, "started_at": 1},
            )
            new_last_seen_at = (
                other_scan.get("completed_at") or other_scan.get("started_at")
                if other_scan
                else None
            )
            update_doc: dict[str, Any] = {
                "last_seen_scan_id": prior["scan_id"],
                "scan_id": prior["scan_id"],
            }
            if new_last_seen_at:
                update_doc["last_seen_at"] = new_last_seen_at
            # If we just deleted the introducing scan, repoint that too.
            if f.get("introduced_in_scan_id") == sid:
                update_doc["introduced_in_scan_id"] = prior["scan_id"]
            await db.findings.update_one({"_id": f["_id"]}, {"$set": update_doc})
            repointed += 1
        else:
            await db.findings.delete_one({"_id": f["_id"]})
            deleted_master += 1

    # ── 2. Bulk-delete per-scan rows ──────────────────────────────────
    sf_res = await db.scan_findings.delete_many({"scan_id": sid})
    sc_res = await db.sbom_components.delete_many({"scan_id": sid})

    # ── 3. The scan doc itself ────────────────────────────────────────
    await db.scans.delete_one({"_id": sid})

    # ── 4. Repoint project.last_scan_id when we removed the most recent scan
    if project_id is not None:
        proj = await db.projects.find_one(
            {"_id": project_id}, {"last_scan_id": 1}
        )
        if proj and proj.get("last_scan_id") == sid:
            latest = await db.scans.find_one(
                {"project_id": project_id},
                sort=[("created_at", -1)],
                projection={"_id": 1},
            )
            await db.projects.update_one(
                {"_id": project_id},
                {"$set": {"last_scan_id": (latest or {}).get("_id")}},
            )

    # ── 5. Best-effort artefact cleanup (only present for in-flight runs)
    work_root = Path(f"/tmp/vw_scan_{scan_id}")
    if work_root.exists():
        shutil.rmtree(work_root, ignore_errors=True)

    summary = {
        "scan_id": scan_id,
        "sbom_components_deleted": int(sc_res.deleted_count or 0),
        "scan_findings_deleted": int(sf_res.deleted_count or 0),
        "master_findings_repointed": repointed,
        "master_findings_deleted": deleted_master,
    }
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="scan.deleted",
        target_type="scan",
        target_id=scan_id,
        decision="deleted",
        details={
            "project_id": str(project_id) if project_id else None,
            "previous_status": st,
            **summary,
        },
    )
    return summary


_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "unknown": 5}


async def get_scan_agent_summary(scan_id: str) -> ScanAgentSummaryOut:
    db = get_database()
    sid = _oid(scan_id)
    scan = await db.scans.find_one({"_id": sid})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    narrative = scan.get("crew_summary_text")
    finished = scan.get("crew_finished_at")

    pull_requests: list[ScanPrLink] = []
    intel_list: list[ScanIntelRow] = []

    cursor = db.findings.find({"last_seen_scan_id": sid})
    async for f in cursor:
        fid = str(f["_id"])
        pr_url = f.get("pr_url")
        pr_num = f.get("pr_number")
        pr_int: int | None
        if isinstance(pr_num, int):
            pr_int = pr_num
        elif pr_num is not None:
            try:
                pr_int = int(pr_num)
            except (TypeError, ValueError):
                pr_int = None
        else:
            pr_int = None
        if pr_url:
            pull_requests.append(
                ScanPrLink(
                    finding_id=fid,
                    cve_id=f.get("cve_id"),
                    package_name=f.get("package_name"),
                    pr_url=pr_url,
                    pr_number=pr_int,
                )
            )
        agent_s = (f.get("agent_summary") or "").strip() or None
        rem_s = (f.get("remediation_suggestion") or "").strip() or None
        intel_list.append(
            ScanIntelRow(
                finding_id=fid,
                cve_id=f.get("cve_id"),
                severity=f.get("severity"),
                status=str(f.get("status", "open")),
                package_name=f.get("package_name"),
                pr_url=pr_url,
                pr_number=pr_int,
                agent_summary_excerpt=agent_s[:360] + ("…" if agent_s and len(agent_s) > 360 else "") if agent_s else None,
                remediation_excerpt=rem_s[:280] + ("…" if rem_s and len(rem_s) > 280 else "") if rem_s else None,
            )
        )

    def _rank(s: str | None) -> int:
        return _SEV_RANK.get((s or "unknown").lower(), 5)

    intel_list.sort(key=lambda r: (_rank(r.severity), r.cve_id or ""))

    return ScanAgentSummaryOut(
        crew_narrative=narrative,
        crew_finished_at=finished,
        pull_requests=pull_requests,
        finding_intel=intel_list,
    )


async def get_scan(scan_id: str) -> ScanDetailOut:
    db = get_database()
    doc = await db.scans.find_one({"_id": _oid(scan_id)})
    if not doc:
        raise HTTPException(status_code=404, detail="Scan not found")
    return _scan_detail(doc)


_ROLE_TOKENS = {
    "scanner": "scanner",
    "classifier": "classifier",
    "policy": "policy",
    "remediation": "remediation",
}


def _role_for_log_line(msg: str) -> str | None:
    m = (msg or "").lower()
    for role in _ROLE_TOKENS:
        if f"agent {role}" in m or f"crew.{role}" in m or f"{role} agent" in m:
            return role
    if "crew" in m and "kickoff" in m:
        return "scanner"
    return None


async def get_scan_agent_activity(scan_id: str) -> AgentActivityOut:
    """Structured view of crew progress: one card per role + filtered log."""
    db = get_database()
    sid = _oid(scan_id)
    scan = await db.scans.find_one({"_id": sid})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    raw_steps = scan.get("agent_pipeline_steps") or []
    steps_out: list[AgentPipelineStepOut] = []
    # Pair running/completed for duration.
    starts: dict[str, datetime] = {}
    for entry in raw_steps:
        if not isinstance(entry, dict):
            continue
        role = str(entry.get("role") or "")
        status = str(entry.get("status") or "")
        ts = entry.get("ts") if isinstance(entry.get("ts"), datetime) else None
        if status == "running" and role and ts is not None:
            starts[role] = ts
        duration: float | None = None
        if status in ("completed", "failed") and role in starts and ts is not None:
            try:
                duration = round((ts - starts[role]).total_seconds(), 2)
            except Exception:
                duration = None
        steps_out.append(
            AgentPipelineStepOut(
                role=role,
                status=status,
                ts=ts,
                output_excerpt=entry.get("output_excerpt"),
                error=entry.get("error"),
                duration_sec=duration,
            )
        )

    log_entries = scan.get("agent_log") or []
    log_out: list[AgentLogEntryOut] = []
    for e in log_entries:
        if not isinstance(e, dict):
            continue
        msg = e.get("message")
        if not isinstance(msg, str):
            continue
        ts = e.get("ts")
        log_out.append(
            AgentLogEntryOut(
                ts=str(ts) if ts is not None else None,
                message=msg,
                role=_role_for_log_line(msg),
            )
        )

    enriched = await db.findings.count_documents(
        {"last_seen_scan_id": sid, "agent_summary": {"$ne": None, "$exists": True}}
    )
    reachability_known = await db.findings.count_documents(
        {
            "last_seen_scan_id": sid,
            "reachability": {"$in": ["reachable", "unreachable"]},
        }
    )
    prs_opened = await db.findings.count_documents(
        {"last_seen_scan_id": sid, "pr_url": {"$ne": None, "$exists": True}}
    )
    prs_merged = await db.findings.count_documents(
        {
            "last_seen_scan_id": sid,
            "$or": [
                {"pr_auto_merged_at": {"$ne": None, "$exists": True}},
                {"pr_merged": True},
            ],
        }
    )
    policy_decided = await db.findings.count_documents(
        {"last_seen_scan_id": sid, "policy_rule_name": {"$ne": None, "$exists": True}}
    )

    return AgentActivityOut(
        steps=steps_out,
        log=log_out,
        crew_started_at=scan.get("crew_started_at"),
        crew_finished_at=scan.get("crew_finished_at"),
        crew_error=scan.get("crew_error"),
        scan_status=str(scan.get("status", "")),
        findings_enriched=enriched,
        findings_with_reachability=reachability_known,
        policy_decisions=policy_decided,
        prs_opened=prs_opened,
        prs_merged=prs_merged,
    )


async def list_components(scan_id: str, skip: int, limit: int) -> PaginatedComponents:
    db = get_database()
    sid = _oid(scan_id)
    scan = await db.scans.find_one({"_id": sid})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    q = {"scan_id": sid}
    total = await db.sbom_components.count_documents(q)
    cursor = (
        db.sbom_components.find(q).skip(max(0, skip)).limit(min(500, max(1, limit)))
    )
    items: list[SBOMComponentOut] = []
    async for c in cursor:
        items.append(
            SBOMComponentOut(
                id=str(c["_id"]),
                scan_id=str(c["scan_id"]),
                name=c["name"],
                version=c.get("version"),
                purl=c.get("purl"),
                type=c.get("type"),
                supplier=c.get("supplier"),
                licenses=list(c.get("licenses") or []),
                language=c.get("language"),
            )
        )
    return PaginatedComponents(items=items, total=total, skip=skip, limit=limit)


async def list_findings_for_scan(
    scan_id: str,
    skip: int,
    limit: int,
    severity: str | None,
    status: str | None,
    scope: str | None = None,
) -> PaginatedFindings:
    db = get_database()
    sid = _oid(scan_id)
    scan = await db.scans.find_one({"_id": sid})
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    match: dict[str, Any] = {"scan_id": sid}
    if severity:
        match["severity"] = severity

    lim = min(500, max(1, limit))

    base: list[dict[str, Any]] = [
        {"$match": match},
        {
            "$lookup": {
                "from": "findings",
                "localField": "master_finding_id",
                "foreignField": "_id",
                "as": "m",
            }
        },
        {"$unwind": "$m"},
    ]
    if status:
        base.append({"$match": {"m.status": status}})
    if scope == "direct":
        base.append(
            {
                "$match": {
                    "$or": [
                        {"m.finding_source": {"$in": [None, "trivy_fs"]}},
                        {"m.analysis_scope": {"$in": [None, "trivy_fs"]}},
                    ]
                }
            }
        )
    elif scope == "nested":
        base.append(
            {
                "$match": {
                    "$or": [
                        {"m.finding_source": "nested_osv"},
                        {"m.analysis_scope": "nested_osv"},
                    ]
                }
            }
        )

    count_cur = db.scan_findings.aggregate([*base, {"$count": "n"}])
    count_doc = await count_cur.to_list(length=1)
    total = int(count_doc[0]["n"]) if count_doc else 0

    page_cur = db.scan_findings.aggregate(
        [
            *base,
            {"$sort": {"cve_id": 1}},
            {"$skip": max(0, skip)},
            {"$limit": lim},
        ]
    )
    items: list[FindingListOut] = []
    async for row in page_cur:
        m = row["m"]
        items.append(
            FindingListOut(
                id=str(m["_id"]),
                scan_id=str(scan_id),
                cve_id=row.get("cve_id"),
                severity=row.get("severity"),
                status=m.get("status", "open"),
                cvss_score=row.get("cvss_score"),
                analysis_scope=m.get("analysis_scope"),
                dependency_depth=m.get("dependency_depth"),
                finding_source=m.get("finding_source"),
            )
        )

    return PaginatedFindings(items=items, total=total, skip=skip, limit=limit)

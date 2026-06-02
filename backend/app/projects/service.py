import json
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.arq_pool import get_arq_pool
from app.audit.service import record_event
from app.auth.models import CurrentUser
from app.config import settings
from app.crypto_tokens import encrypt_github_token, github_token_last_four, has_github_token
from app.database import get_database
from app.pipeline.models import parse_pipeline, validate_pipeline_for_trigger
from app.projects.models import (
    AutoMergerAuditEntry,
    AutoMergerHistory,
    AutoMergerPrEntry,
    MassScanResponse,
    ProjectCreate,
    ProjectOut,
    ProjectUpdate,
    ScanSummary,
    ScanTriggerBody,
    ScanTriggerResponse,
)


def _oid(s: str) -> ObjectId:
    try:
        return ObjectId(s)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Invalid id") from exc


async def _last_scan_doc(db: Any, project_doc: dict[str, Any]) -> dict[str, Any] | None:
    ls = project_doc.get("last_scan_id")
    if not ls:
        return None
    return await db.scans.find_one({"_id": ls})


def _project_out(doc: dict[str, Any], last_scan: dict[str, Any] | None) -> ProjectOut:
    return ProjectOut(
        id=str(doc["_id"]),
        name=doc["name"],
        description=doc.get("description") or "",
        repo_url=doc["repo_url"],
        has_github_token=has_github_token(doc.get("github_token_enc")),
        github_token_last4=doc.get("github_token_last4"),
        created_by=str(doc["created_by"]),
        created_at=doc["created_at"],
        updated_at=doc["updated_at"],
        last_scan_id=str(doc["last_scan_id"]) if doc.get("last_scan_id") else None,
        last_scan_status=last_scan["status"] if last_scan else None,
        last_scan_completed_at=last_scan.get("completed_at") if last_scan else None,
        scan_interval_hours=doc.get("scan_interval_hours"),
        last_auto_scan_at=doc.get("last_auto_scan_at"),
        auto_merge_enabled=bool(doc.get("auto_merge_enabled", False)),
        auto_merge_agent_enabled=bool(doc.get("auto_merge_agent_enabled", False)),
        min_pr_severity=doc.get("min_pr_severity"),
        triage_sla_seconds=doc.get("triage_sla_seconds"),
        sbom_sla_seconds=doc.get("sbom_sla_seconds"),
        exposure=doc.get("exposure"),
        business_criticality=doc.get("business_criticality"),
    )


async def list_projects() -> list[ProjectOut]:
    db = get_database()
    cursor = db.projects.find({}).sort("updated_at", -1)
    out: list[ProjectOut] = []
    async for doc in cursor:
        ls = await _last_scan_doc(db, doc)
        out.append(_project_out(doc, ls))
    return out


async def get_project(project_id: str) -> ProjectOut:
    db = get_database()
    oid = _oid(project_id)
    doc = await db.projects.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Project not found")
    ls = await _last_scan_doc(db, doc)
    return _project_out(doc, ls)


async def bulk_create_projects(
    items: list[ProjectCreate], user: CurrentUser
) -> list[ProjectOut]:
    return [await create_project(body, user) for body in items]


async def bulk_create_projects_from_csv(csv_text: str, user: CurrentUser) -> list[ProjectOut]:
    from app.projects.csv_import import parse_projects_csv

    try:
        items = parse_projects_csv(csv_text)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [await create_project(p, user) for p in items]


async def enqueue_mass_scan(
    project_ids: list[str],
    user: CurrentUser,
    body: ScanTriggerBody | None = None,
    *,
    sequential: bool | None = None,
) -> MassScanResponse:
    """Create pending scans and queue them sequentially or in parallel."""
    db = get_database()
    pipeline = parse_pipeline(body.pipeline if body else None)
    try:
        validate_pipeline_for_trigger(pipeline)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = datetime.now(timezone.utc)
    if sequential is None:
        from app.system_tuning.service import get_effective_system_tuning_async

        cfg = await get_effective_system_tuning_async()
        run_seq = bool(cfg.mass_scan_default_sequential)
    else:
        run_seq = bool(sequential)
    scan_ids: list[str] = []
    for pid in project_ids:
        oid = _oid(pid)
        proj = await db.projects.find_one({"_id": oid})
        if not proj:
            raise HTTPException(status_code=404, detail=f"Project not found: {pid}")
        scan_doc = {
            "project_id": oid,
            "status": "pending",
            "triggered_by": ObjectId(user.id),
            "created_at": now,
            "started_at": None,
            "completed_at": None,
            "sbom_path": None,
            "total_components": 0,
            "total_findings": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "agent_log": [],
            "error_message": None,
            "pipeline": pipeline.to_mongo_dict(),
            "cancel_requested": False,
        }
        res = await db.scans.insert_one(scan_doc)
        scan_ids.append(str(res.inserted_id))
        await db.projects.update_one({"_id": oid}, {"$set": {"updated_at": now}})

    pool = await get_arq_pool()
    if run_seq:
        await pool.enqueue_job("run_mass_scans", json.dumps({"scan_ids": scan_ids}))
        return MassScanResponse(
            scan_ids=scan_ids,
            message=f"Queued {len(scan_ids)} scan(s) to run sequentially in one worker job.",
        )
    for sid in scan_ids:
        await pool.enqueue_job("trigger_scan", sid)
    return MassScanResponse(
        scan_ids=scan_ids,
        message=(
            f"Queued {len(scan_ids)} scan(s) as independent jobs for parallel workers."
        ),
    )


async def create_project(body: ProjectCreate, user: CurrentUser) -> ProjectOut:
    from app.projects.csv_import import _repo_url_from_value

    db = get_database()
    now = datetime.now(timezone.utc)
    enc: str | None = None
    last4: str | None = None
    if body.github_token:
        enc = encrypt_github_token(fernet_key=settings.fernet_key, plain=body.github_token)
        last4 = github_token_last_four(body.github_token)
    doc = {
        "name": body.name.strip(),
        "description": (body.description or "").strip(),
        "repo_url": _repo_url_from_value(body.repo_url),
        "github_token_enc": enc,
        "github_token_last4": last4,
        "created_by": ObjectId(user.id),
        "created_at": now,
        "updated_at": now,
        "last_scan_id": None,
        "scan_interval_hours": body.scan_interval_hours,
        "last_auto_scan_at": None,
        "auto_merge_enabled": bool(body.auto_merge_enabled),
        "auto_merge_agent_enabled": bool(body.auto_merge_agent_enabled),
        "min_pr_severity": (body.min_pr_severity or "").strip().lower() or None,
        "triage_sla_seconds": body.triage_sla_seconds,
        "sbom_sla_seconds": body.sbom_sla_seconds,
        "exposure": body.exposure,
        "business_criticality": body.business_criticality,
    }
    res = await db.projects.insert_one(doc)
    doc["_id"] = res.inserted_id
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="project.created",
        target_type="project",
        target_id=str(res.inserted_id),
        details={"name": doc["name"], "repo_url": doc["repo_url"]},
    )
    return _project_out(doc, None)


async def update_project(project_id: str, body: ProjectUpdate) -> ProjectOut:
    db = get_database()
    oid = _oid(project_id)
    doc = await db.projects.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Project not found")

    from app.projects.csv_import import _repo_url_from_value

    updates: dict[str, Any] = {"updated_at": datetime.now(timezone.utc)}
    if body.name is not None:
        updates["name"] = body.name.strip()
    if body.description is not None:
        updates["description"] = body.description.strip()
    if body.repo_url is not None:
        updates["repo_url"] = _repo_url_from_value(body.repo_url)
    if body.github_token is not None:
        if body.github_token == "":
            updates["github_token_enc"] = None
            updates["github_token_last4"] = None
        else:
            updates["github_token_enc"] = encrypt_github_token(
                fernet_key=settings.fernet_key,
                plain=body.github_token,
            )
            updates["github_token_last4"] = github_token_last_four(body.github_token)
    if body.scan_interval_hours is not None:
        updates["scan_interval_hours"] = (
            None if body.scan_interval_hours == 0 else body.scan_interval_hours
        )
    if body.auto_merge_enabled is not None:
        updates["auto_merge_enabled"] = bool(body.auto_merge_enabled)
    if body.auto_merge_agent_enabled is not None:
        updates["auto_merge_agent_enabled"] = bool(body.auto_merge_agent_enabled)
    if body.min_pr_severity is not None:
        raw = body.min_pr_severity.strip().lower()
        updates["min_pr_severity"] = None if raw == "" else raw
    if body.triage_sla_seconds is not None:
        updates["triage_sla_seconds"] = (
            None if body.triage_sla_seconds == 0 else body.triage_sla_seconds
        )
    if body.sbom_sla_seconds is not None:
        updates["sbom_sla_seconds"] = (
            None if body.sbom_sla_seconds == 0 else body.sbom_sla_seconds
        )
    if body.exposure is not None:
        updates["exposure"] = None if body.exposure == "" else body.exposure
    if body.business_criticality is not None:
        updates["business_criticality"] = (
            None if body.business_criticality == 0 else body.business_criticality
        )

    await db.projects.update_one({"_id": oid}, {"$set": updates})
    doc = await db.projects.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Project not found")
    ls = await _last_scan_doc(db, doc)
    return _project_out(doc, ls)


async def delete_project(project_id: str) -> None:
    db = get_database()
    oid = _oid(project_id)

    proj = await db.projects.find_one({"_id": oid})
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")

    active = await db.scans.count_documents(
        {"project_id": oid, "status": {"$in": ["pending", "running"]}}
    )
    if active > 0:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Project has {active} pending/running scan(s). "
                "Force-cancel them first, then delete."
            ),
        )

    scan_ids = [s["_id"] async for s in db.scans.find({"project_id": oid}, {"_id": 1})]
    if scan_ids:
        await db.sbom_components.delete_many({"scan_id": {"$in": scan_ids}})
        await db.scan_findings.delete_many({"scan_id": {"$in": scan_ids}})
    await db.findings.delete_many({"project_id": oid})
    await db.scans.delete_many({"project_id": oid})
    await db.projects.delete_one({"_id": oid})
    await record_event(
        db,
        actor_type="user",
        actor_id=None,
        actor_label=None,
        action="project.deleted",
        target_type="project",
        target_id=project_id,
        details={"cascaded_scans": len(scan_ids)},
    )


_AUTO_MERGER_ACTIONS = (
    "finding.auto_merge_agent_merged",
    "finding.auto_merge_agent_failed",
    "finding.auto_merge_agent_skipped",
    "finding.auto_merge_agent_closed_conflict",
    "finding.auto_merged",
    "finding.auto_merge_blocked",
    "finding.auto_merge_failed",
    "finding.pr_merged",
    "finding.pr_merged_externally",
    "finding.pr_closed_without_merge",
)


def _pr_entry(f: dict[str, Any]) -> AutoMergerPrEntry:
    pr_num = f.get("pr_number")
    try:
        pr_num_i: int | None = int(pr_num) if pr_num is not None else None
    except (TypeError, ValueError):
        pr_num_i = None
    return AutoMergerPrEntry(
        finding_id=str(f["_id"]),
        cve_id=f.get("cve_id"),
        package_name=f.get("package_name"),
        severity=f.get("severity"),
        pr_number=pr_num_i,
        pr_url=f.get("pr_url"),
        pr_state=f.get("pr_state"),
        pr_merged=bool(f.get("pr_merged")),
        pr_merged_at=f.get("pr_merged_at"),
        pr_auto_merged_at=f.get("pr_auto_merged_at"),
        pr_merged_by=f.get("pr_merged_by"),
        pr_merged_externally=f.get("pr_merged_externally"),
        pr_closed_without_merge=f.get("pr_closed_without_merge"),
        pr_merge_commit_sha=f.get("pr_merge_commit_sha"),
        pr_ci_status=f.get("pr_ci_status"),
        is_package_lead=bool(f.get("pr_lead_for_package")),
        package_target_version=f.get("package_target_version"),
        package_covered_cves=list(f.get("package_covered_cves") or []),
    )


async def get_project_auto_merger_history(project_id: str) -> AutoMergerHistory:
    from app.automation_settings.service import AUTOMATION_DOC_ID
    from app.automation_settings.models import AutomationConfig
    from app.config import settings as app_settings

    db = get_database()
    oid = _oid(project_id)
    proj = await db.projects.find_one({"_id": oid})
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")

    auto_doc = await db.automation_settings.find_one({"_id": AUTOMATION_DOC_ID})
    cfg = AutomationConfig(**(((auto_doc or {}).get("data") or {})))

    merged_prs: list[AutoMergerPrEntry] = []
    open_prs: list[AutoMergerPrEntry] = []
    cursor = db.findings.find(
        {
            "project_id": oid,
            "pr_url": {"$ne": None, "$exists": True},
        },
        sort=[("pr_merged_at", -1), ("updated_at", -1)],
        limit=200,
    )
    async for f in cursor:
        entry = _pr_entry(f)
        if entry.pr_merged:
            merged_prs.append(entry)
        elif f.get("pr_state") != "closed":
            open_prs.append(entry)

    events: list[AutoMergerAuditEntry] = []
    ev_cursor = db.audit_events.find(
        {
            "action": {"$in": list(_AUTO_MERGER_ACTIONS)},
            "details.pr_url": {"$regex": _pr_url_filter(proj.get("repo_url") or "")},
        },
        sort=[("ts", -1)],
        limit=40,
    )
    async for ev in ev_cursor:
        details = ev.get("details") or {}
        events.append(
            AutoMergerAuditEntry(
                ts=ev.get("ts"),
                action=str(ev.get("action") or ""),
                decision=ev.get("decision"),
                finding_id=str(ev.get("target_id")) if ev.get("target_id") else None,
                pr_url=details.get("pr_url"),
                reason=details.get("reason"),
                merge_sha=details.get("merge_sha"),
                siblings_remediated=details.get("siblings_remediated"),
            )
        )

    totals = {
        "merged": len(merged_prs),
        "open": len(open_prs),
        "closed_for_conflict": sum(
            1
            for e in events
            if e.action == "finding.auto_merge_agent_closed_conflict"
        ),
        "merge_failed": sum(
            1 for e in events if e.action == "finding.auto_merge_agent_failed"
        ),
    }
    del app_settings  # kept for forward-compat
    return AutoMergerHistory(
        project_id=project_id,
        auto_merge_enabled=bool(proj.get("auto_merge_enabled")),
        auto_merge_agent_enabled=bool(proj.get("auto_merge_agent_enabled")),
        merge_method=cfg.merge_method,
        merged_prs=merged_prs,
        open_prs=open_prs,
        recent_events=events,
        totals=totals,
    )


def _pr_url_filter(repo_url: str) -> str:
    """Regex fragment that matches PR URLs for this repo."""
    import re as _re

    u = (repo_url or "").strip().rstrip("/")
    u = _re.sub(r"\.git$", "", u, flags=_re.IGNORECASE)
    if not u:
        return "^$"
    if "github.com" in u.lower():
        tail = u.split("github.com", 1)[-1].lstrip("/:").lower()
        parts = [p for p in tail.split("/") if p]
        if len(parts) >= 2:
            return f"github\\.com/{_re.escape(parts[0])}/{_re.escape(parts[1])}/pull/"
    return _re.escape(u)


async def list_project_scans(project_id: str) -> list[ScanSummary]:
    db = get_database()
    oid = _oid(project_id)
    proj = await db.projects.find_one({"_id": oid})
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")

    cursor = db.scans.find({"project_id": oid}).sort("created_at", -1)
    items: list[ScanSummary] = []
    async for s in cursor:
        items.append(
            ScanSummary(
                id=str(s["_id"]),
                status=s["status"],
                triggered_by=str(s["triggered_by"]),
                created_at=s["created_at"],
                started_at=s.get("started_at"),
                completed_at=s.get("completed_at"),
                total_components=int(s.get("total_components", 0)),
                total_findings=int(s.get("total_findings", 0)),
                critical_count=int(s.get("critical_count", 0)),
                high_count=int(s.get("high_count", 0)),
                medium_count=int(s.get("medium_count", 0)),
                low_count=int(s.get("low_count", 0)),
            )
        )
    return items


async def enqueue_sbom_upload(
    project_id: str,
    user: "CurrentUser | object",
    raw: bytes,
    filename: str,
) -> ScanTriggerResponse:
    """Tier 2 #10: persist an uploaded SBOM and enqueue a scan that
    bypasses clone + Syft + Trivy and uses the file directly.

    The raw bytes are written to ``/tmp/vw_sbom_uploads/<scan_id>.cdx.json``.
    The path is stamped onto ``pipeline.uploaded_sbom_path`` so the
    worker's branch knows to skip the source-tree stages.
    """
    import json as _json
    import pathlib

    from app.auth.dependencies import ProjectTokenPrincipal

    db = get_database()
    oid = _oid(project_id)
    proj = await db.projects.find_one({"_id": oid})
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")

    # Validate the upload is parseable JSON. CycloneDX or SPDX JSON shape
    # detection happens inside the parser; here we just gate-keep.
    try:
        _json.loads(raw.decode("utf-8", errors="replace"))
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=400,
            detail=f"SBOM is not valid JSON: {exc!s}"[:240],
        ) from exc

    is_token = isinstance(user, ProjectTokenPrincipal)
    if is_token:
        triggered_by = proj.get("created_by") or ObjectId()
        actor_type, actor_id, actor_label = "project_token", user.token_id, user.email  # type: ignore[union-attr]
    else:
        triggered_by = ObjectId(user.id)
        actor_type, actor_id, actor_label = "user", user.id, user.email

    # Reserve scan _id up front so we can name the upload file deterministically.
    scan_oid = ObjectId()
    upload_dir = pathlib.Path("/tmp/vw_sbom_uploads")
    upload_dir.mkdir(parents=True, exist_ok=True)
    upload_path = upload_dir / f"{scan_oid}.cdx.json"
    upload_path.write_bytes(raw)

    pipeline = parse_pipeline(None).model_copy(update={
        "uploaded_sbom_path": str(upload_path),
        "syft_enabled": False,
        "trivy_fs_enabled": False,
        "trivy_iac_enabled": False,
        "trivy_secret_enabled": False,
        "reachability_enabled": False,
        "transitive_enabled": True,
        "transitive_min_depth": 1,
    })

    now = datetime.now(timezone.utc)
    scan_doc = {
        "_id": scan_oid,
        "project_id": oid,
        "status": "pending",
        "triggered_by": triggered_by,
        "created_at": now,
        "started_at": None,
        "completed_at": None,
        "sbom_path": None,
        "total_components": 0,
        "total_findings": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "agent_log": [
            {
                "ts": now.isoformat(),
                "message": f"SBOM uploaded ({filename or upload_path.name}, {len(raw)} bytes).",
            }
        ],
        "error_message": None,
        "pipeline": pipeline.to_mongo_dict(),
        "cancel_requested": False,
        "uploaded_sbom": True,
    }
    await db.scans.insert_one(scan_doc)
    scan_id = str(scan_oid)

    pool = await get_arq_pool()
    await pool.enqueue_job("trigger_scan", scan_id)

    await db.projects.update_one({"_id": oid}, {"$set": {"updated_at": now}})

    await record_event(
        db,
        actor_type=actor_type,
        actor_id=actor_id,
        actor_label=actor_label,
        action="scan.sbom_uploaded",
        target_type="scan",
        target_id=scan_id,
        details={
            "project_id": project_id,
            "size_bytes": len(raw),
            "filename": filename or upload_path.name,
            **({"via": "project_token"} if is_token else {}),
        },
    )

    return ScanTriggerResponse(scan_id=scan_id, status="pending")


async def enqueue_scan(
    project_id: str,
    user: "CurrentUser | object",
    body: ScanTriggerBody | None = None,
) -> ScanTriggerResponse:
    """Push a scan onto the queue. Accepts either a JWT user or a
    project-token principal (Tier 2 #5). Project-token triggers record
    a `project_token` actor on the audit log and use the project's
    `created_by` ObjectId as the scan's `triggered_by` (kept as a real
    ObjectId so legacy code that ObjectId-coerces still works)."""
    from app.auth.dependencies import ProjectTokenPrincipal

    db = get_database()
    oid = _oid(project_id)
    proj = await db.projects.find_one({"_id": oid})
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")

    pipeline = parse_pipeline(body.pipeline if body else None)
    try:
        validate_pipeline_for_trigger(pipeline)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    is_token = isinstance(user, ProjectTokenPrincipal)
    if is_token:
        triggered_by = proj.get("created_by") or ObjectId()
        actor_type = "project_token"
        actor_id = user.token_id  # type: ignore[union-attr]
        actor_label = user.email  # synthetic project-token://… address
    else:
        triggered_by = ObjectId(user.id)
        actor_type = "user"
        actor_id = user.id
        actor_label = user.email

    now = datetime.now(timezone.utc)
    scan_doc = {
        "project_id": oid,
        "status": "pending",
        "triggered_by": triggered_by,
        "created_at": now,
        "started_at": None,
        "completed_at": None,
        "sbom_path": None,
        "total_components": 0,
        "total_findings": 0,
        "critical_count": 0,
        "high_count": 0,
        "medium_count": 0,
        "low_count": 0,
        "agent_log": [],
        "error_message": None,
        "pipeline": pipeline.to_mongo_dict(),
        "cancel_requested": False,
    }
    res = await db.scans.insert_one(scan_doc)
    scan_id = str(res.inserted_id)

    pool = await get_arq_pool()
    await pool.enqueue_job("trigger_scan", scan_id)

    await db.projects.update_one({"_id": oid}, {"$set": {"updated_at": now}})

    await record_event(
        db,
        actor_type=actor_type,
        actor_id=actor_id,
        actor_label=actor_label,
        action="scan.triggered",
        target_type="scan",
        target_id=scan_id,
        details={
            "project_id": project_id,
            "pipeline": pipeline.to_mongo_dict(),
            **({"via": "project_token"} if is_token else {}),
        },
    )

    return ScanTriggerResponse(scan_id=scan_id, status="pending")

import re
from typing import Annotated, Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import APIRouter, Depends, HTTPException, Query

from app.audit.service import record_event
from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import CurrentUser, Role
from app.database import get_database
from app.findings.models import (
    FindingAssignRequest,
    FindingDetailOut,
    FindingListRow,
    FindingNoteCreateRequest,
    FindingPrTriggerOut,
    FindingStatusUpdateRequest,
    GlobalFindingsPage,
)
from app.findings.service import (
    consolidate_project_findings,
    get_finding_detail,
    refresh_finding_pr_state,
    trigger_finding_remediation_pr,
    utcnow,
)

router = APIRouter(dependencies=[Depends(get_current_user)])


@router.get("/", response_model=GlobalFindingsPage)
async def list_all_findings(
    skip: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    severity: Annotated[str | None, Query()] = None,
    status: Annotated[str | None, Query()] = None,
    scan_id: Annotated[str | None, Query()] = None,
    project_id: Annotated[str | None, Query()] = None,
    scope: Annotated[str | None, Query(description="direct | nested | all")] = None,
    kind: Annotated[
        str | None,
        Query(description="vulnerability | misconfig | secret (default: all)"),
    ] = None,
    sort: Annotated[
        str | None,
        Query(description="risk_score | last_seen | updated_at (default: last_seen)"),
    ] = None,
    search: Annotated[
        str | None,
        Query(
            alias="q",
            description=(
                "Keyword — case-insensitive substring across cve_id, "
                "package_name, rule_id, title, description."
            ),
        ),
    ] = None,
    identifier_op: Annotated[
        str | None,
        Query(
            description=(
                "Identifier-column filter operator. One of: contains, "
                "equal, in, exists, missing. Combine with `identifier` "
                "for the matching value (in: comma-separated list)."
            ),
        ),
    ] = None,
    identifier: Annotated[
        str | None,
        Query(description="Value for identifier_op (ignored for exists/missing)."),
    ] = None,
) -> GlobalFindingsPage:
    db = get_database()
    q: dict = {"dedupe_key": {"$exists": True}}
    if severity:
        q["severity"] = severity
    if status:
        q["status"] = status
    if kind:
        # Vulnerability is the legacy default — match rows missing the field too.
        q["kind"] = kind if kind != "vulnerability" else {"$in": [None, "vulnerability"]}
    if scope == "direct":
        q["$or"] = [
            {"finding_source": {"$in": [None, "trivy_fs"]}},
            {"analysis_scope": {"$in": [None, "trivy_fs"]}},
        ]
    elif scope == "nested":
        q["$or"] = [{"finding_source": "nested_osv"}, {"analysis_scope": "nested_osv"}]
    if scan_id:
        try:
            q["last_seen_scan_id"] = ObjectId(scan_id)
        except InvalidId as exc:
            raise HTTPException(status_code=400, detail="Invalid scan_id") from exc
    elif project_id:
        try:
            q["project_id"] = ObjectId(project_id)
        except InvalidId as exc:
            raise HTTPException(status_code=400, detail="Invalid project_id") from exc

    # ── Keyword search across the user-visible text fields ─────────────
    if search and search.strip():
        rx = re.escape(search.strip())
        q["$and"] = q.get("$and", []) + [
            {
                "$or": [
                    {"cve_id": {"$regex": rx, "$options": "i"}},
                    {"package_name": {"$regex": rx, "$options": "i"}},
                    {"rule_id": {"$regex": rx, "$options": "i"}},
                    {"title": {"$regex": rx, "$options": "i"}},
                    {"description": {"$regex": rx, "$options": "i"}},
                ]
            }
        ]

    # ── Per-column identifier filter ───────────────────────────────────
    # The "Identifier" column on the table renders cve_id || rule_id ||
    # title. Each operator below maps to that union.
    op = (identifier_op or "").strip().lower()
    if op in ("contains", "equal", "in") and (identifier or "").strip():
        val = (identifier or "").strip()
        id_clause: dict[str, Any]
        if op == "contains":
            rx = re.escape(val)
            id_clause = {
                "$or": [
                    {"cve_id": {"$regex": rx, "$options": "i"}},
                    {"rule_id": {"$regex": rx, "$options": "i"}},
                    {"title": {"$regex": rx, "$options": "i"}},
                ]
            }
        elif op == "equal":
            rx = f"^{re.escape(val)}$"
            id_clause = {
                "$or": [
                    {"cve_id": {"$regex": rx, "$options": "i"}},
                    {"rule_id": {"$regex": rx, "$options": "i"}},
                    {"title": {"$regex": rx, "$options": "i"}},
                ]
            }
        else:  # "in"
            tokens = [t.strip() for t in val.split(",") if t.strip()]
            if tokens:
                id_clause = {
                    "$or": [
                        {"cve_id": {"$in": tokens}},
                        {"rule_id": {"$in": tokens}},
                        {"title": {"$in": tokens}},
                    ]
                }
            else:
                id_clause = {}
        if id_clause:
            q["$and"] = q.get("$and", []) + [id_clause]
    elif op == "exists":
        q["$and"] = q.get("$and", []) + [
            {
                "$or": [
                    {"cve_id": {"$nin": [None, ""]}},
                    {"rule_id": {"$nin": [None, ""]}},
                    {"title": {"$nin": [None, ""]}},
                ]
            }
        ]
    elif op == "missing":
        q["$and"] = q.get("$and", []) + [
            {"cve_id": {"$in": [None, ""]}},
            {"rule_id": {"$in": [None, ""]}},
            {"title": {"$in": [None, ""]}},
        ]

    # Sort whitelist — default keeps existing behaviour. risk_score sorts
    # nulls-last so unscored findings (cache cold-start, errors) don't
    # crowd the top of the list.
    if sort == "risk_score":
        sort_spec = [("risk_score", -1), ("last_seen_at", -1)]
    elif sort == "updated_at":
        sort_spec = [("updated_at", -1)]
    else:
        sort_spec = [("last_seen_at", -1), ("updated_at", -1)]

    total = await db.findings.count_documents(q)
    cursor = db.findings.find(q).sort(sort_spec).skip(skip).limit(limit)
    items: list[FindingListRow] = []
    async for f in cursor:
        sid_disp = f.get("last_seen_scan_id") or f.get("scan_id")
        scan_id_str = str(sid_disp) if sid_disp is not None else ""
        items.append(
            FindingListRow(
                id=str(f["_id"]),
                scan_id=scan_id_str,
                cve_id=f.get("cve_id"),
                severity=f.get("severity"),
                status=f.get("status", "open"),
                cvss_score=f.get("cvss_score"),
                created_at=f.get("created_at"),
                analysis_scope=f.get("analysis_scope"),
                dependency_depth=f.get("dependency_depth"),
                finding_source=f.get("finding_source"),
                risk_score=f.get("risk_score"),
                epss_percentile=f.get("epss_percentile"),
                kev=f.get("kev"),
                kind=f.get("kind"),
                rule_id=f.get("rule_id"),
                title=f.get("title"),
            )
        )
    return GlobalFindingsPage(items=items, total=total, skip=skip, limit=limit)


@router.post(
    "/{finding_id}/pr",
    response_model=FindingPrTriggerOut,
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def trigger_finding_pr(
    finding_id: str,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> FindingPrTriggerOut:
    return await trigger_finding_remediation_pr(finding_id, triggered_by_user_id=user.id)


@router.post(
    "/{finding_id}/refresh-pr-state",
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def refresh_pr_state(finding_id: str) -> dict:
    """Re-query GitHub for this PR's open/closed/merged state. Idempotent."""
    return await refresh_finding_pr_state(finding_id)


@router.post(
    "/consolidate/{project_id}",
    dependencies=[Depends(require_roles(Role.admin))],
)
async def consolidate_duplicates(
    project_id: str,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> dict:
    """Merge same-(cve,package) duplicates under one master finding. Admin-only."""
    removed = await consolidate_project_findings(project_id, acting_user_id=user.id)
    return {"removed": removed}


@router.get("/{finding_id}", response_model=FindingDetailOut)
async def get_finding(finding_id: str) -> FindingDetailOut:
    return await get_finding_detail(finding_id)


@router.put(
    "/{finding_id}/status",
    response_model=FindingDetailOut,
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def update_finding_status(
    finding_id: str,
    body: FindingStatusUpdateRequest,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> FindingDetailOut:
    db = get_database()
    try:
        fid = ObjectId(finding_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Finding not found") from exc
    prev = await db.findings.find_one({"_id": fid}, {"status": 1, "cve_id": 1})
    res = await db.findings.update_one(
        {"_id": fid},
        {"$set": {"status": body.status, "updated_at": utcnow()}},
    )
    if not res.matched_count:
        raise HTTPException(status_code=404, detail="Finding not found")
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="finding.status_change",
        target_type="finding",
        target_id=finding_id,
        decision=body.status,
        details={
            "previous_status": (prev or {}).get("status"),
            "cve_id": (prev or {}).get("cve_id"),
        },
    )
    return await get_finding_detail(finding_id)


@router.post(
    "/{finding_id}/notes",
    response_model=FindingDetailOut,
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def add_finding_note(
    finding_id: str,
    body: FindingNoteCreateRequest,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> FindingDetailOut:
    db = get_database()
    try:
        fid = ObjectId(finding_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Finding not found") from exc
    note = {
        "text": body.text.strip(),
        "author_id": user.id,
        "author_email": user.email,
        "created_at": utcnow(),
    }
    res = await db.findings.update_one(
        {"_id": fid},
        {"$push": {"notes": note}, "$set": {"updated_at": utcnow()}},
    )
    if not res.matched_count:
        raise HTTPException(status_code=404, detail="Finding not found")
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="finding.note_added",
        target_type="finding",
        target_id=finding_id,
        details={"note_excerpt": note["text"][:240]},
    )
    return await get_finding_detail(finding_id)


@router.put(
    "/{finding_id}/assign",
    response_model=FindingDetailOut,
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def assign_finding(
    finding_id: str,
    body: FindingAssignRequest,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> FindingDetailOut:
    db = get_database()
    try:
        fid = ObjectId(finding_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Finding not found") from exc

    assign_val: ObjectId | None = None
    if body.assigned_to:
        try:
            assign_val = ObjectId(body.assigned_to)
        except InvalidId as exc:
            raise HTTPException(status_code=400, detail="Invalid assigned_to user id") from exc
        user_doc = await db.users.find_one({"_id": assign_val})
        if not user_doc:
            raise HTTPException(status_code=400, detail="User not found")

    res = await db.findings.update_one(
        {"_id": fid},
        {"$set": {"assigned_to": assign_val, "updated_at": utcnow()}},
    )
    if not res.matched_count:
        raise HTTPException(status_code=404, detail="Finding not found")
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="finding.assigned",
        target_type="finding",
        target_id=finding_id,
        decision=str(assign_val) if assign_val else "unassigned",
    )
    return await get_finding_detail(finding_id)

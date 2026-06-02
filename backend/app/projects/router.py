from typing import Annotated, Literal

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile, status
from fastapi.responses import JSONResponse

from app.auth.dependencies import (
    enforce_project_scope,
    get_current_user,
    get_user_or_project_token,
    require_roles,
)
from app.auth.models import CurrentUser, Role
from app.projects import service as project_service
from app.projects.models import (
    AutoMergerHistory,
    BulkProjectsCreate,
    BulkProjectsCsvBody,
    MassScanRequest,
    MassScanResponse,
    ProjectCreate,
    ProjectOut,
    ProjectUpdate,
    ScanSummary,
    ScanTriggerBody,
    ScanTriggerResponse,
)
from app.vex.serializers import VexFormat, serialize
from app.vex.service import build_vex_document

router = APIRouter(dependencies=[Depends(get_current_user)])

_analyst_plus = Depends(require_roles(Role.admin, Role.analyst))


@router.get("/", response_model=list[ProjectOut])
async def list_projects() -> list[ProjectOut]:
    return await project_service.list_projects()


@router.post("/", response_model=ProjectOut, status_code=status.HTTP_201_CREATED, dependencies=[_analyst_plus])
async def create_project(body: ProjectCreate, user: Annotated[CurrentUser, Depends(get_current_user)]) -> ProjectOut:
    return await project_service.create_project(body, user)


@router.post(
    "/bulk",
    response_model=list[ProjectOut],
    status_code=status.HTTP_201_CREATED,
    dependencies=[_analyst_plus],
)
async def bulk_create_projects(
    body: BulkProjectsCreate,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> list[ProjectOut]:
    return await project_service.bulk_create_projects(body.projects, user)


@router.post(
    "/bulk-csv",
    response_model=list[ProjectOut],
    status_code=status.HTTP_201_CREATED,
    dependencies=[_analyst_plus],
)
async def bulk_create_projects_csv(
    body: BulkProjectsCsvBody,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> list[ProjectOut]:
    return await project_service.bulk_create_projects_from_csv(body.csv_text, user)


@router.post(
    "/mass-scan",
    response_model=MassScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[_analyst_plus],
)
async def mass_scan_projects(
    body: MassScanRequest,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> MassScanResponse:
    return await project_service.enqueue_mass_scan(
        body.project_ids,
        user,
        ScanTriggerBody(pipeline=body.pipeline),
        sequential=body.sequential,
    )


@router.get("/{project_id}", response_model=ProjectOut)
async def get_project(project_id: str) -> ProjectOut:
    return await project_service.get_project(project_id)


@router.put("/{project_id}", response_model=ProjectOut, dependencies=[_analyst_plus])
async def update_project(project_id: str, body: ProjectUpdate) -> ProjectOut:
    return await project_service.update_project(project_id, body)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT, dependencies=[Depends(require_roles(Role.admin))])
async def delete_project(project_id: str) -> Response:
    await project_service.delete_project(project_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{project_id}/scans", response_model=list[ScanSummary])
async def list_scans(project_id: str) -> list[ScanSummary]:
    return await project_service.list_project_scans(project_id)


@router.get("/{project_id}/auto-merger", response_model=AutoMergerHistory)
async def get_auto_merger(project_id: str) -> AutoMergerHistory:
    """Per-project auto-merger activity: merged / open VulnWatch PRs plus
    recent audit events. Shown on the ProjectDetail page in the Auto-Merger panel."""
    return await project_service.get_project_auto_merger_history(project_id)


@router.get("/{project_id}/vex")
async def export_vex(
    project_id: str,
    format: Annotated[
        Literal["openvex", "cyclonedx", "csaf"],
        Query(description="VEX wire format"),
    ] = "openvex",
    include_under_investigation: Annotated[
        bool,
        Query(description="Emit `open` findings as `under_investigation` statements"),
    ] = False,
) -> Response:
    """Tier 1 #3: serialize this project's triage decisions into a VEX
    document so downstream consumers can ingest "this CVE doesn't affect
    us" without re-doing the analysis. Skips misconfig / secret kinds.
    """
    doc = await build_vex_document(
        project_id, include_under_investigation=include_under_investigation
    )
    payload = serialize(doc, format)
    fname = f"vex-{project_id}-{format}-{int(doc.timestamp.timestamp())}.json"
    return JSONResponse(
        content=payload,
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@router.post(
    "/{project_id}/scan",
    response_model=ScanTriggerResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def trigger_scan(
    project_id: str,
    principal: Annotated[object, Depends(get_user_or_project_token)],
    body: ScanTriggerBody | None = None,
) -> ScanTriggerResponse:
    """Tier 2 #5: also accepts a project token (`Authorization: Bearer pt_…`)
    so push-mode CI can trigger scans without a JWT. Token requests are
    scoped to the token's project."""
    enforce_project_scope(principal, project_id)
    return await project_service.enqueue_scan(project_id, principal, body)


_MAX_SBOM_BYTES = 16 * 1024 * 1024  # 16 MB — bigger than any realistic CDX/SPDX


@router.post(
    "/{project_id}/sbom",
    response_model=ScanTriggerResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def upload_sbom(
    project_id: str,
    principal: Annotated[object, Depends(get_user_or_project_token)],
    file: Annotated[UploadFile, File(description="CycloneDX (preferred) or SPDX JSON")],
) -> ScanTriggerResponse:
    """Tier 2 #10: ingest a user-supplied SBOM directly. Bypasses
    clone + Syft + Trivy; the rest of the pipeline (transitive OSV,
    GHSA enrichment, EPSS/KEV/risk scoring, finding sync) runs as
    usual against the uploaded component graph.

    Required for closed-source / binary artifacts and for customers
    handing you their SBOM."""
    enforce_project_scope(principal, project_id)
    raw = await file.read()
    if len(raw) == 0:
        raise HTTPException(status_code=400, detail="Empty SBOM file")
    if len(raw) > _MAX_SBOM_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"SBOM exceeds size cap ({_MAX_SBOM_BYTES // (1024 * 1024)} MB)",
        )
    return await project_service.enqueue_sbom_upload(project_id, principal, raw, file.filename or "")

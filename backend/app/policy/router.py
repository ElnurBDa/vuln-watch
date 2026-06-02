from typing import Annotated

from fastapi import APIRouter, Body, Depends, Query

from app.auth.dependencies import require_roles
from app.auth.models import CurrentUser, Role
from app.policy import service as policy_service
from app.policy.models import PolicyPreviewOut, PolicyRuleCreate, PolicyRuleOut, PolicyRuleUpdate, PolicyToggleBody
from app.policy.preview import preview_policy_for_scan

Admin = Annotated[CurrentUser, Depends(require_roles(Role.admin))]
AnalystPlus = Annotated[CurrentUser, Depends(require_roles(Role.admin, Role.analyst))]

router = APIRouter()


@router.get("/preview", response_model=PolicyPreviewOut)
async def policy_preview_dry_run(
    scan_id: Annotated[str, Query(min_length=1, max_length=32)],
    _: AnalystPlus,
) -> PolicyPreviewOut:
    """Show which open findings would match active rules (no database writes)."""
    return await preview_policy_for_scan(scan_id)


@router.get("/rules", response_model=list[PolicyRuleOut])
async def list_rules(_: Admin) -> list[PolicyRuleOut]:
    return await policy_service.list_rules()


@router.post("/rules", response_model=PolicyRuleOut)
async def create_rule(body: PolicyRuleCreate, user: Admin) -> PolicyRuleOut:
    return await policy_service.create_rule(body, user)


@router.put("/rules/{rule_id}", response_model=PolicyRuleOut)
async def update_rule(rule_id: str, body: PolicyRuleUpdate, user: Admin) -> PolicyRuleOut:
    return await policy_service.update_rule(rule_id, body, user)


@router.delete("/rules/{rule_id}", status_code=204)
async def delete_rule(rule_id: str, _: Admin) -> None:
    await policy_service.delete_rule(rule_id)


@router.post("/rules/{rule_id}/toggle", response_model=PolicyRuleOut)
async def toggle_rule(
    rule_id: str,
    _: Admin,
    body: PolicyToggleBody = Body(default_factory=PolicyToggleBody),
) -> PolicyRuleOut:
    return await policy_service.toggle_rule(rule_id, body.is_active)

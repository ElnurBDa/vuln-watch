from fastapi import APIRouter, Depends, status

from app.auth.dependencies import require_roles
from app.auth.models import Role
from app.automation_settings import service as svc
from app.automation_settings.models import AutomationConfig, AutomationSettingsResponse

router = APIRouter(dependencies=[Depends(require_roles(Role.admin))])


@router.get("/automation", response_model=AutomationSettingsResponse)
async def get_automation() -> AutomationSettingsResponse:
    return await svc.get_automation_settings()


@router.put("/automation", response_model=AutomationSettingsResponse)
async def put_automation(body: AutomationConfig) -> AutomationSettingsResponse:
    return await svc.put_automation_settings(body)


@router.post(
    "/automation/reset", response_model=AutomationSettingsResponse, status_code=status.HTTP_200_OK
)
async def reset_automation() -> AutomationSettingsResponse:
    return await svc.reset_automation_settings()

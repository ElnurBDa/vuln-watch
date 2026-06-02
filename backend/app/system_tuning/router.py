from fastapi import APIRouter, Depends, status

from app.auth.dependencies import require_roles
from app.auth.models import Role
from app.system_tuning import service as svc
from app.system_tuning.models import SystemTuningConfig, SystemTuningResponse

router = APIRouter(dependencies=[Depends(require_roles(Role.admin))])


@router.get("/system-tuning", response_model=SystemTuningResponse)
async def get_system_tuning() -> SystemTuningResponse:
    return await svc.get_system_tuning()


@router.put("/system-tuning", response_model=SystemTuningResponse)
async def put_system_tuning(body: SystemTuningConfig) -> SystemTuningResponse:
    return await svc.put_system_tuning(body)


@router.post(
    "/system-tuning/reset",
    response_model=SystemTuningResponse,
    status_code=status.HTTP_200_OK,
)
async def reset_system_tuning() -> SystemTuningResponse:
    return await svc.reset_system_tuning()

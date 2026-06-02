from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.auth.dependencies import require_roles
from app.auth.models import Role
from app.agent_settings.models import CrewAgentSettingsGetResponse, CrewAgentSettingsPutBody
from app.agent_settings import service as agent_settings_service

router = APIRouter(dependencies=[Depends(require_roles(Role.admin))])


@router.get("/agents", response_model=CrewAgentSettingsGetResponse)
async def get_agent_settings() -> CrewAgentSettingsGetResponse:
    return await agent_settings_service.get_crew_agent_settings()


@router.put("/agents", response_model=CrewAgentSettingsGetResponse)
async def put_agent_settings(body: CrewAgentSettingsPutBody) -> CrewAgentSettingsGetResponse:
    return await agent_settings_service.put_crew_agent_settings(body)


@router.post("/agents/reset", response_model=CrewAgentSettingsGetResponse, status_code=status.HTTP_200_OK)
async def reset_agent_settings() -> CrewAgentSettingsGetResponse:
    return await agent_settings_service.reset_crew_agent_settings()

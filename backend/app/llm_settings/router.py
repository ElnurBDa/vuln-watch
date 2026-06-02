from typing import Annotated

from fastapi import APIRouter, Depends, status

from app.auth.dependencies import require_roles
from app.auth.models import Role
from app.config import settings
from app.llm_settings.models import GithubConnectionTestResponse, LLMSettingsGetResponse, LLMSettingsPutBody
from app.llm_settings import service as llm_service

router = APIRouter(dependencies=[Depends(require_roles(Role.admin))])


@router.get("/llm", response_model=LLMSettingsGetResponse)
async def get_llm_settings() -> LLMSettingsGetResponse:
    return await llm_service.get_llm_settings_response(settings)


@router.put("/llm", response_model=LLMSettingsGetResponse)
async def put_llm_settings(body: LLMSettingsPutBody) -> LLMSettingsGetResponse:
    return await llm_service.put_llm_settings(body, settings)


@router.post("/llm/reset", response_model=LLMSettingsGetResponse, status_code=status.HTTP_200_OK)
async def reset_llm_settings() -> LLMSettingsGetResponse:
    return await llm_service.reset_llm_settings(settings)


@router.post("/github/test", response_model=GithubConnectionTestResponse)
async def test_github_connection() -> GithubConnectionTestResponse:
    return await llm_service.test_github_connection(settings)

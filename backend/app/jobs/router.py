from typing import Annotated

from fastapi import APIRouter, Depends, Query

from app.auth.dependencies import get_current_user
from app.jobs import service as jobs_service
from app.jobs.models import JobQueueSummaryOut

router = APIRouter(dependencies=[Depends(get_current_user)])


@router.get("/queue", response_model=JobQueueSummaryOut)
async def job_queue_summary(
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> JobQueueSummaryOut:
    return await jobs_service.queue_summary(limit)

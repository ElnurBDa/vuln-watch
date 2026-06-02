from datetime import datetime

from pydantic import BaseModel


class PendingScanJobOut(BaseModel):
    scan_id: str
    project_id: str
    project_name: str
    status: str
    created_at: datetime
    started_at: datetime | None


class JobQueueSummaryOut(BaseModel):
    pending: int
    running: int
    items: list[PendingScanJobOut]

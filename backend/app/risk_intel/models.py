"""Pydantic shapes for EPSS/KEV cache rows + project exposure literals."""
from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel

ProjectExposure = Literal["internet_facing", "internal", "dev"]
"""Where the project runs. Feeds the risk-score `exposure_mult` (PR2)."""


class EpssRecord(BaseModel):
    cve_id: str
    score: float
    percentile: float
    fetched_at: datetime


class KevRecord(BaseModel):
    cve_id: str
    date_added: datetime | None = None
    due_date: datetime | None = None
    vendor: str | None = None
    product: str | None = None
    name: str | None = None
    fetched_at: datetime

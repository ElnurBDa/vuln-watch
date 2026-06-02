"""Structured-ish logging with optional request correlation id."""

from __future__ import annotations

import logging
import sys
from typing import Any

from app.request_context import get_request_id


class RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        rid = get_request_id()
        record.request_id = rid if rid else "-"
        return True


def setup_logging(level_name: str = "INFO") -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)
    if not root.handlers:
        h = logging.StreamHandler(sys.stdout)
        h.setLevel(level)
        h.addFilter(RequestIdFilter())
        fmt = logging.Formatter(
            fmt="%(asctime)s %(levelname)s [%(request_id)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S%z",
        )
        h.setFormatter(fmt)
        root.addHandler(h)
    else:
        for h in root.handlers:
            if not any(isinstance(f, RequestIdFilter) for f in getattr(h, "filters", []) or []):
                h.addFilter(RequestIdFilter())

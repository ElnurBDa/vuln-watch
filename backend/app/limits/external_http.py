"""Per-process rate limiting and shared timeouts for external HTTP (NVD, OSV)."""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from typing import Callable, TypeVar

from app.system_tuning.service import get_effective_system_tuning_sync

logger = logging.getLogger(__name__)

T = TypeVar("T")

_lock = threading.Lock()
_nvd_times: deque[float] = deque()
_osv_times: deque[float] = deque()
_ghsa_times: deque[float] = deque()


def _wait_slot(times: deque[float], max_per_minute: int, label: str) -> None:
    if max_per_minute <= 0:
        return
    window = 60.0
    with _lock:
        now = time.monotonic()
        cutoff = now - window
        while times and times[0] < cutoff:
            times.popleft()
        if len(times) >= max_per_minute:
            sleep_for = window - (now - times[0]) + 0.05
            if sleep_for > 0:
                logger.info("%s rate limit: sleeping %.2fs", label, sleep_for)
                time.sleep(sleep_for)
                now = time.monotonic()
                cutoff = now - window
                while times and times[0] < cutoff:
                    times.popleft()
        times.append(time.monotonic())


def before_nvd_http() -> None:
    cfg = get_effective_system_tuning_sync()
    _wait_slot(_nvd_times, int(cfg.nvd_max_rpm), "NVD")


def before_osv_http() -> None:
    cfg = get_effective_system_tuning_sync()
    _wait_slot(_osv_times, int(cfg.osv_max_rpm), "OSV")


def run_limited_nvd(fetch: Callable[[], T]) -> T:
    before_nvd_http()
    return fetch()


def run_limited_osv(fetch: Callable[[], T]) -> T:
    before_osv_http()
    return fetch()


def before_ghsa_http() -> None:
    cfg = get_effective_system_tuning_sync()
    _wait_slot(_ghsa_times, int(cfg.ghsa_max_rpm), "GHSA")


def run_limited_ghsa(fetch: Callable[[], T]) -> T:
    before_ghsa_http()
    return fetch()

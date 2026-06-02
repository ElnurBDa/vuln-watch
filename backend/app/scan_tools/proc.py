"""Cancellable subprocess runner for scan CLIs (git, Syft, Trivy).

Used instead of `subprocess.run` so a scan force-cancel can SIGKILL the entire
child process group mid-stage instead of waiting for the step to finish.
"""

from __future__ import annotations

import os
import signal
import subprocess
import tempfile
import time
from collections.abc import Callable


class CancelledSubprocess(RuntimeError):
    """Raised when `is_cancelled()` returns True while a subprocess was running."""


def run_cancellable(
    cmd: list[str],
    *,
    timeout_sec: int,
    is_cancelled: Callable[[], bool] | None = None,
    check: bool = True,
    poll_interval: float = 0.5,
) -> subprocess.CompletedProcess[str]:
    """Run `cmd` with its own process group so SIGKILL cleans up children.

    Polls `is_cancelled()` every `poll_interval` seconds — if it returns True the
    whole group is SIGKILLed and `CancelledSubprocess` is raised.
    """
    with tempfile.TemporaryFile() as outf, tempfile.TemporaryFile() as errf:
        proc = subprocess.Popen(  # noqa: S603
            cmd,
            stdout=outf,
            stderr=errf,
            start_new_session=True,
        )
        start = time.monotonic()
        try:
            while proc.poll() is None:
                if is_cancelled is not None and is_cancelled():
                    _kill_group(proc.pid)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                    raise CancelledSubprocess()
                if (time.monotonic() - start) > timeout_sec:
                    _kill_group(proc.pid)
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                    raise subprocess.TimeoutExpired(cmd, timeout_sec)
                time.sleep(poll_interval)
        finally:
            if proc.poll() is None:
                _kill_group(proc.pid)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass

        outf.seek(0)
        errf.seek(0)
        stdout = outf.read().decode("utf-8", errors="replace")
        stderr = errf.read().decode("utf-8", errors="replace")
        rc = proc.returncode or 0
        if check and rc != 0:
            raise subprocess.CalledProcessError(rc, cmd, stdout, stderr)
        return subprocess.CompletedProcess(cmd, rc, stdout, stderr)


def _kill_group(pid: int) -> None:
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        pass

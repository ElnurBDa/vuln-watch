"""Git clone for scan jobs — public URL or GitHub token injection."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlparse

from app.config import settings
from app.scan_tools.proc import run_cancellable


def build_clone_url(repo_url: str, *, github_token: str | None) -> str:
    u = repo_url.strip().rstrip("/")
    if not u:
        raise ValueError("repo_url is empty")
    if not u.endswith(".git"):
        u = f"{u}.git"
    parsed = urlparse(u)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only http(s) repository URLs are supported")
    host = (parsed.hostname or "").lower()
    if github_token and "github.com" in host:
        netloc = f"x-access-token:{github_token}@github.com"
        path = parsed.path or ""
        return f"https://{netloc}{path}"
    return u


def run_git_clone(
    clone_url: str,
    dest: Path,
    *,
    shallow: bool = True,
    timeout_sec: int | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> None:
    """Clone repository. Shallow (default) is faster; full clone can help when lockfiles need full tree history."""
    if timeout_sec is None:
        timeout_sec = settings.git_clone_timeout_sec
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.exists():
        raise FileExistsError(f"clone destination already exists: {dest}")
    cmd: list[str] = ["git", "clone", "--single-branch", clone_url, str(dest)]
    if shallow:
        cmd[2:2] = ["--depth", "1"]
    run_cancellable(
        cmd,
        timeout_sec=timeout_sec,
        is_cancelled=is_cancelled,
    )

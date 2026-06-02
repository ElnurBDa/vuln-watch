"""Auth-aware HTTP client for the VulnWatch API.

Loads credentials from the repo-root `.env` (reusing `ADMIN_EMAIL` /
`ADMIN_PASSWORD` from the seed) and logs in against `/api/auth/login`.
Re-logs in automatically on 401. Also carries the optional
`INTERNAL_RESEARCH_API_KEY` for `/api/internal/*` routes.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_env() -> None:
    """Load env from a small ladder of sources, last-wins:

    1. ``<repo>/.env``                — backend defaults (ADMIN_*).
    2. ``<repo>/mcp/.env``            — MCP-specific overrides.
    3. ``$XDG_CONFIG_HOME/vulnwatch-mcp.env``
       (default ``~/.config/vulnwatch-mcp.env``)
                                       — user-scope, not committed.
       Lets the MCP server keep working even when launched without an
       explicit ``env`` block in the host's MCP registration.
    """
    root_env = _REPO_ROOT / ".env"
    if root_env.exists():
        load_dotenv(root_env, override=False)
    local_env = _REPO_ROOT / "mcp" / ".env"
    if local_env.exists():
        load_dotenv(local_env, override=True)
    user_cfg_dir = Path(
        os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")
    )
    user_env = user_cfg_dir / "vulnwatch-mcp.env"
    if user_env.exists():
        load_dotenv(user_env, override=True)


_load_env()


class VulnWatchClient:
    def __init__(self) -> None:
        self.base_url = os.environ.get("VULNWATCH_API_URL", "http://localhost:8000").rstrip("/")
        self.email = (
            os.environ.get("VULNWATCH_EMAIL")
            or os.environ.get("ADMIN_EMAIL", "admin@vulnwatch.local")
        )
        self.password = (
            os.environ.get("VULNWATCH_PASSWORD")
            or os.environ.get("ADMIN_PASSWORD", "changeme-admin")
        )
        self.internal_key = (os.environ.get("INTERNAL_RESEARCH_API_KEY") or "").strip()
        self._access_token: str | None = None
        self._lock = asyncio.Lock()
        self._client = httpx.AsyncClient(base_url=self.base_url, timeout=60.0)

    async def close(self) -> None:
        await self._client.aclose()

    async def _login(self) -> None:
        resp = await self._client.post(
            "/api/auth/login",
            json={"email": self.email, "password": self.password},
        )
        resp.raise_for_status()
        self._access_token = resp.json()["access_token"]

    async def _auth_headers(self) -> dict[str, str]:
        if self._access_token is None:
            async with self._lock:
                if self._access_token is None:
                    await self._login()
        assert self._access_token is not None
        return {"Authorization": f"Bearer {self._access_token}"}

    async def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any = None,
        extra_headers: dict[str, str] | None = None,
        auth: bool = True,
        raw: bool = False,
    ) -> Any:
        headers: dict[str, str] = {}
        if auth:
            headers.update(await self._auth_headers())
        if extra_headers:
            headers.update(extra_headers)

        resp = await self._client.request(
            method, path, params=_drop_none(params), json=json, headers=headers
        )
        if resp.status_code == 401 and auth:
            async with self._lock:
                self._access_token = None
                await self._login()
            headers = {**headers, **(await self._auth_headers())}
            resp = await self._client.request(
                method, path, params=_drop_none(params), json=json, headers=headers
            )
        if resp.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"{method} {path} -> {resp.status_code}: {resp.text[:1000]}",
                request=resp.request,
                response=resp,
            )
        if resp.status_code == 204 or not resp.content:
            return {"status": "ok"}
        if raw:
            return resp.text
        ctype = resp.headers.get("content-type", "")
        if "application/json" in ctype:
            return resp.json()
        return resp.text

    async def upload(
        self,
        path: str,
        *,
        field: str,
        filename: str,
        content: bytes,
        content_type: str = "application/octet-stream",
        params: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> Any:
        """Multipart POST. Used by SBOM upload (Tier 2 #10) — keep this
        thin; we don't need streaming since SBOMs are small."""
        headers: dict[str, str] = {}
        headers.update(await self._auth_headers())
        if extra_headers:
            headers.update(extra_headers)
        files = {field: (filename, content, content_type)}
        resp = await self._client.post(
            path, params=_drop_none(params), files=files, headers=headers
        )
        if resp.status_code == 401:
            async with self._lock:
                self._access_token = None
                await self._login()
            headers = {**headers, **(await self._auth_headers())}
            resp = await self._client.post(
                path, params=_drop_none(params), files=files, headers=headers
            )
        if resp.status_code >= 400:
            raise httpx.HTTPStatusError(
                f"POST {path} -> {resp.status_code}: {resp.text[:1000]}",
                request=resp.request,
                response=resp,
            )
        if resp.status_code == 204 or not resp.content:
            return {"status": "ok"}
        ctype = resp.headers.get("content-type", "")
        if "application/json" in ctype:
            return resp.json()
        return resp.text

    async def internal_request(self, method: str, path: str, **kwargs: Any) -> Any:
        if not self.internal_key:
            raise RuntimeError(
                "INTERNAL_RESEARCH_API_KEY is not set; /api/internal/* is hidden."
            )
        headers = {"X-Internal-Key": self.internal_key}
        merged = kwargs.pop("extra_headers", {}) or {}
        merged.update(headers)
        return await self.request(method, path, auth=False, extra_headers=merged, **kwargs)


def _drop_none(d: dict[str, Any] | None) -> dict[str, Any] | None:
    if not d:
        return d
    return {k: v for k, v in d.items() if v is not None}


_client: VulnWatchClient | None = None
_client_lock = asyncio.Lock()


async def get_client() -> VulnWatchClient:
    global _client
    if _client is None:
        async with _client_lock:
            if _client is None:
                _client = VulnWatchClient()
    return _client

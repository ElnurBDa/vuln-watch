"""GitHub Issues provider — uses the v3 REST API directly via httpx.

We don't reuse the existing PyGithub-based code path because that one
runs sync inside a thread; the issue-tracker dispatcher is async, and a
single httpx call is simpler than juggling thread pools just to create
one issue.
"""
from __future__ import annotations

from typing import Any

import httpx

from app.issue_trackers.providers._common import build_issue_text


async def create_github_issue(
    integration: dict[str, Any],
    envelope: dict[str, Any],
) -> dict[str, Any]:
    """integration['target'] is `owner/repo`; integration['base_url']
    is the API root (https://api.github.com or a GHE host)."""
    base = str(integration.get("base_url") or "https://api.github.com").rstrip("/")
    target = str(integration.get("target") or "")
    if "/" not in target:
        raise ValueError(f"GitHub target must be 'owner/repo', got: {target!r}")
    owner, repo = target.split("/", 1)
    title, body = build_issue_text(envelope)
    label_prefix = str(integration.get("label_prefix") or "vulnwatch")
    labels = [label_prefix, str(envelope.get("event") or "vulnwatch")]
    headers = {
        "Authorization": f"Bearer {integration['auth_token']}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.post(
            f"{base}/repos/{owner}/{repo}/issues",
            json={"title": title, "body": body, "labels": labels},
            headers=headers,
        )
        if r.status_code >= 400:
            raise RuntimeError(f"GitHub API {r.status_code}: {r.text[:240]}")
        data = r.json()
    return {
        "provider": "github",
        "key": str(data.get("number") or ""),
        "url": str(data.get("html_url") or ""),
    }


async def get_github_issue_state(
    integration: dict[str, Any],
    external_key: str,
) -> dict[str, Any]:
    """Tier 3 #15a — fetch the live state of a previously-created
    GitHub issue. Returns ``{state: "open" | "closed", closed: bool,
    raw_state: str}``. Closed issues map to "completed" upstream;
    callers decide whether that means resolved vs. wontfix based on
    `state_reason`."""
    base = str(integration.get("base_url") or "https://api.github.com").rstrip("/")
    target = str(integration.get("target") or "")
    if "/" not in target:
        raise ValueError(f"GitHub target must be 'owner/repo', got: {target!r}")
    owner, repo = target.split("/", 1)
    headers = {
        "Authorization": f"Bearer {integration['auth_token']}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.get(
            f"{base}/repos/{owner}/{repo}/issues/{external_key}",
            headers=headers,
        )
        if r.status_code == 404:
            # Issue deleted upstream; treat as terminal so we stop
            # polling it.
            return {"state": "closed", "closed": True, "raw_state": "deleted"}
        if r.status_code >= 400:
            raise RuntimeError(f"GitHub API {r.status_code}: {r.text[:240]}")
        data = r.json()
    state = str(data.get("state") or "open").lower()
    reason = str(data.get("state_reason") or "").lower()
    closed = state == "closed"
    # `not_planned` is GitHub's signal for "wontfix" — propagate so
    # the caller can map to `false_positive` / `accepted` rather than
    # `resolved`.
    raw = reason or state
    return {"state": state, "closed": closed, "raw_state": raw}


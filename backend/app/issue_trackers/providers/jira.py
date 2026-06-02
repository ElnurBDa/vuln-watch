"""Jira Cloud REST v3 issue creation.

Authenticates with HTTP basic — `email:api_token`. The API token is
generated from id.atlassian.com → API tokens, NOT the user's
password.
"""
from __future__ import annotations

import base64
from typing import Any

import httpx

from app.issue_trackers.providers._common import build_issue_text


async def create_jira_issue(
    integration: dict[str, Any],
    envelope: dict[str, Any],
) -> dict[str, Any]:
    base = str(integration.get("base_url") or "").rstrip("/")
    project_key = str(integration.get("target") or "")
    email = str(integration.get("auth_email") or "")
    token = str(integration.get("auth_token") or "")
    if not (base and project_key and email and token):
        raise ValueError("Jira integration requires base_url, target, auth_email, auth_token")
    title, body = build_issue_text(envelope)
    label_prefix = str(integration.get("label_prefix") or "vulnwatch")
    labels = [label_prefix, str(envelope.get("event") or "vulnwatch").replace(".", "-")]
    auth_header = "Basic " + base64.b64encode(f"{email}:{token}".encode("utf-8")).decode("ascii")
    payload = {
        "fields": {
            "project": {"key": project_key},
            "summary": title[:240],
            "issuetype": {"name": "Task"},
            "labels": labels,
            "description": _adf_doc(body),
        }
    }
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.post(
            f"{base}/rest/api/3/issue",
            json=payload,
            headers={
                "Authorization": auth_header,
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        if r.status_code >= 400:
            raise RuntimeError(f"Jira API {r.status_code}: {r.text[:240]}")
        data = r.json()
    key = str(data.get("key") or "")
    return {
        "provider": "jira",
        "key": key,
        "url": f"{base}/browse/{key}" if key else "",
    }


async def get_jira_issue_state(
    integration: dict[str, Any],
    external_key: str,
) -> dict[str, Any]:
    """Tier 3 #15a — fetch the live state of a Jira issue.

    Jira's terminal-state signal lives on
    ``fields.status.statusCategory.key`` — values are ``new``,
    ``indeterminate``, ``done``. We treat ``done`` as closed and
    distinguish "Won't Do" / "Cancelled" resolutions for the
    caller so a finding can land on `false_positive` rather than
    `resolved` when appropriate.
    """
    base = str(integration.get("base_url") or "").rstrip("/")
    email = str(integration.get("auth_email") or "")
    token = str(integration.get("auth_token") or "")
    auth_header = "Basic " + base64.b64encode(
        f"{email}:{token}".encode("utf-8")
    ).decode("ascii")
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.get(
            f"{base}/rest/api/3/issue/{external_key}",
            headers={"Authorization": auth_header, "Accept": "application/json"},
            params={"fields": "status,resolution"},
        )
        if r.status_code == 404:
            return {"state": "closed", "closed": True, "raw_state": "deleted"}
        if r.status_code >= 400:
            raise RuntimeError(f"Jira API {r.status_code}: {r.text[:240]}")
        data = r.json()
    fields = (data.get("fields") or {})
    status = (fields.get("status") or {})
    cat = ((status.get("statusCategory") or {}).get("key") or "").lower()
    closed = cat == "done"
    resolution = ((fields.get("resolution") or {}).get("name") or "").lower()
    raw = resolution or status.get("name") or cat or "open"
    return {"state": cat or "open", "closed": closed, "raw_state": str(raw).lower()}



def _adf_doc(text: str) -> dict[str, Any]:
    """Wrap plain text in Atlassian Document Format. Single paragraph
    is enough for our use case; Jira renders it correctly."""
    return {
        "version": 1,
        "type": "doc",
        "content": [
            {
                "type": "paragraph",
                "content": [{"type": "text", "text": text[:30000]}],
            }
        ],
    }

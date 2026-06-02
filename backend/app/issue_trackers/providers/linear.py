"""Linear GraphQL issue creation.

Linear is GraphQL-only. We resolve the team ID from `target` (a team
key like `ENG`) on the fly, then submit an `issueCreate` mutation.
"""
from __future__ import annotations

from typing import Any

import httpx

from app.issue_trackers.providers._common import build_issue_text


_GQL_TEAM_BY_KEY = """
query TeamByKey($key: String!) {
  teams(filter: { key: { eq: $key } }) { nodes { id key name } }
}
"""

_GQL_ISSUE_CREATE = """
mutation Create($teamId: String!, $title: String!, $description: String!, $labels: [String!]) {
  issueCreate(input: { teamId: $teamId, title: $title, description: $description, labelIds: $labels }) {
    success
    issue { id identifier url }
  }
}
"""


async def create_linear_issue(
    integration: dict[str, Any],
    envelope: dict[str, Any],
) -> dict[str, Any]:
    base = str(integration.get("base_url") or "https://api.linear.app").rstrip("/")
    team_key = str(integration.get("target") or "")
    token = str(integration.get("auth_token") or "")
    if not (base and team_key and token):
        raise ValueError("Linear integration requires base_url, target (team key), auth_token")
    title, body = build_issue_text(envelope)

    headers = {
        "Authorization": token,  # Linear PATs are sent verbatim, no "Bearer" prefix
        "Content-Type": "application/json",
    }
    endpoint = f"{base}/graphql"
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.post(
            endpoint,
            json={"query": _GQL_TEAM_BY_KEY, "variables": {"key": team_key}},
            headers=headers,
        )
        if r.status_code >= 400:
            raise RuntimeError(f"Linear lookup {r.status_code}: {r.text[:240]}")
        data = r.json()
        nodes = (((data or {}).get("data") or {}).get("teams") or {}).get("nodes") or []
        if not nodes:
            raise RuntimeError(f"Linear team key not found: {team_key!r}")
        team_id = nodes[0]["id"]

        r2 = await client.post(
            endpoint,
            json={
                "query": _GQL_ISSUE_CREATE,
                "variables": {
                    "teamId": team_id,
                    "title": title[:240],
                    "description": body[:30000],
                    "labels": [],
                },
            },
            headers=headers,
        )
        if r2.status_code >= 400:
            raise RuntimeError(f"Linear issueCreate {r2.status_code}: {r2.text[:240]}")
        out = r2.json()
        issue = (((out or {}).get("data") or {}).get("issueCreate") or {}).get("issue") or {}
    return {
        "provider": "linear",
        "key": str(issue.get("identifier") or ""),
        "url": str(issue.get("url") or ""),
    }


_GQL_ISSUE_STATE = """
query Issue($id: String!) {
  issue(id: $id) { identifier state { type name } }
}
"""


async def get_linear_issue_state(
    integration: dict[str, Any],
    external_key: str,
) -> dict[str, Any]:
    """Tier 3 #15a — fetch live state of a Linear issue.

    `state.type` is one of: `triage`, `backlog`, `unstarted`,
    `started`, `completed`, `canceled`. We treat `completed` and
    `canceled` as closed and distinguish them so the caller can map
    `canceled` → `false_positive` instead of `resolved`.
    """
    base = str(integration.get("base_url") or "https://api.linear.app").rstrip("/")
    token = str(integration.get("auth_token") or "")
    headers = {"Authorization": token, "Content-Type": "application/json"}
    # Linear's GraphQL `issue(id: …)` accepts the human identifier
    # (e.g. "ENG-42") as well as the internal UUID — use the former
    # since that's what create_linear_issue stored.
    async with httpx.AsyncClient(timeout=15.0) as client:
        r = await client.post(
            f"{base}/graphql",
            json={"query": _GQL_ISSUE_STATE, "variables": {"id": external_key}},
            headers=headers,
        )
        if r.status_code >= 400:
            raise RuntimeError(f"Linear state {r.status_code}: {r.text[:240]}")
        data = r.json()
    issue = ((data or {}).get("data") or {}).get("issue") or {}
    state = (issue.get("state") or {})
    state_type = str(state.get("type") or "").lower()
    closed = state_type in ("completed", "canceled", "cancelled")
    raw = state_type or "open"
    return {"state": state_type or "open", "closed": closed, "raw_state": raw}


"""Microsoft Teams message-format adapter for the webhook event bus
(Tier 2 #8).

Teams incoming webhooks accept either the legacy MessageCard schema or
the newer Adaptive Cards. We use MessageCard because it works across
all Teams subscriptions including channel webhooks (Adaptive Cards
require a Power Automate flow on some tenants).

MessageCard reference:
https://learn.microsoft.com/en-us/outlook/actionable-messages/message-card-reference
"""
from __future__ import annotations

from typing import Any

_SEV_COLOUR = {
    "critical": "FF5577",  # coral red
    "high":     "FF8844",  # orange
    "medium":   "FFD166",  # gold
    "low":      "5AE8B5",  # mint
    "info":     "7C7C87",  # muted
}


def _accent(envelope: dict[str, Any]) -> str:
    details = envelope.get("details") or {}
    sev = ""
    if isinstance(details, dict):
        sev = str(details.get("severity") or details.get("sev") or "").lower()
    return _SEV_COLOUR.get(sev, "00E5FF")  # cyan default


def _facts(envelope: dict[str, Any]) -> list[dict[str, str]]:
    details = envelope.get("details") or {}
    pairs: list[tuple[str, str]] = [
        ("Event", str(envelope.get("event") or "")),
        ("Target", f"{envelope.get('target_type') or '?'}: {envelope.get('target_id') or '?'}"),
    ]
    if envelope.get("decision"):
        pairs.append(("Decision", str(envelope["decision"])))
    if envelope.get("actor_type"):
        pairs.append(("Actor", f"{envelope['actor_type']}: {envelope.get('actor_id') or ''}"))
    if isinstance(details, dict):
        for k in (
            "cve_id", "rule_id", "kind", "severity", "risk_score",
            "package_name", "file_path", "pr_url", "blocking_count",
            "reason", "project_id",
        ):
            v = details.get(k)
            if v is None or v == "":
                continue
            pairs.append((k, str(v)))
    if envelope.get("ts"):
        pairs.append(("Timestamp", str(envelope["ts"])))
    return [{"name": k, "value": v} for k, v in pairs[:14]]


async def format_teams_payload(envelope: dict[str, Any]) -> dict[str, Any]:
    title = f"VulnWatch · {envelope.get('event') or 'event'}"
    return {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "summary": title,
        "themeColor": _accent(envelope),
        "title": title,
        "sections": [
            {
                "facts": _facts(envelope),
            }
        ],
    }

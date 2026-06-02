"""Slack message-format adapter for the webhook event bus (Tier 2 #8).

Subscribers configured with `format=slack` receive Slack Block Kit
payloads instead of the canonical JSON envelope, so a Slack incoming-
webhook URL renders a useful card without an intermediate translator.

Block Kit reference: https://api.slack.com/block-kit
"""
from __future__ import annotations

from typing import Any

# A small palette of severity emoji so the channel scan-list reads at
# a glance — high-severity events draw the eye, info/none stay calm.
_SEV_EMOJI = {
    "critical": ":rotating_light:",
    "high":     ":red_circle:",
    "medium":   ":large_yellow_circle:",
    "low":      ":large_blue_circle:",
    "info":     ":white_circle:",
}

_EVENT_EMOJI = {
    "scan.completed":       ":white_check_mark:",
    "scan.sla_breached":    ":hourglass:",
    "scan.sbom_uploaded":   ":inbox_tray:",
    "finding.kev_matched":  ":boom:",
    "finding.pr_triggered": ":arrows_counterclockwise:",
    "finding.pr_merged":    ":white_check_mark:",
    "finding.auto_merged":  ":robot_face:",
    "finding.status_change": ":pencil2:",
    "webhook.delivery_exhausted": ":warning:",
}


def _summary_line(envelope: dict[str, Any]) -> str:
    event = str(envelope.get("event") or "event")
    details = envelope.get("details") or {}
    base = _EVENT_EMOJI.get(event, ":bell:")
    target = envelope.get("target_type") or "?"
    decision = envelope.get("decision")
    sev = (details.get("severity") or details.get("sev") or "").lower() if isinstance(details, dict) else ""
    sev_emoji = _SEV_EMOJI.get(sev, "")
    parts = [base, f"*{event}*"]
    if sev_emoji:
        parts.append(sev_emoji)
    if decision:
        parts.append(f"`{decision}`")
    if target and target != "?":
        parts.append(f"on _{target}_")
    if isinstance(details, dict) and details.get("project_id"):
        parts.append(f"(project `{details['project_id']}`)")
    return " ".join(parts)


def _detail_lines(envelope: dict[str, Any]) -> list[str]:
    details = envelope.get("details") or {}
    if not isinstance(details, dict):
        return []
    out: list[str] = []
    interesting = (
        "cve_id", "rule_id", "kind", "severity", "risk_score",
        "package_name", "file_path", "pr_url", "merge_sha",
        "name", "size_bytes", "blocking_count", "reason",
    )
    for k in interesting:
        v = details.get(k)
        if v is None or v == "":
            continue
        out.append(f"*{k}*: `{v}`")
    return out


async def format_slack_payload(envelope: dict[str, Any]) -> dict[str, Any]:
    """Translate a canonical envelope into a Slack incoming-webhook
    Block Kit payload.

    Slack accepts a `text` field (used as the notification preview) plus
    `blocks` (the rich body). We always supply both so notifications
    work even on clients that don't render blocks (mobile lock screen)."""
    summary = _summary_line(envelope)
    details = _detail_lines(envelope)
    ts = envelope.get("ts") or ""

    blocks: list[dict[str, Any]] = [
        {
            "type": "section",
            "text": {"type": "mrkdwn", "text": summary},
        }
    ]
    if details:
        blocks.append(
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": d} for d in details[:10]
                ],
            }
        )
    if ts:
        blocks.append(
            {
                "type": "context",
                "elements": [{"type": "mrkdwn", "text": f":clock1: {ts}"}],
            }
        )

    return {
        "text": _strip_mrkdwn(summary),
        "blocks": blocks,
    }


def _strip_mrkdwn(s: str) -> str:
    """Best-effort plaintext for the notification preview field."""
    return s.replace("*", "").replace("_", "").replace("`", "")

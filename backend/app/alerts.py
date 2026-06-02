"""Best-effort outbound alerts (NFR P-01 triage SLA breach).

Single channel today: HTTPS POST to `sla_alert_webhook_url` if configured.
Failure modes are swallowed — alerts must never break a scan.

Payload shape (JSON):

  {
    "type": "triage_sla_breach",
    "scan_id": "...",
    "project_id": "...",
    "project_name": "...",
    "duration_sec": 1847.3,
    "sla_seconds": 1800,
    "findings_total": 75,
    "severity": {"critical": 10, "high": 39, "medium": 16, "low": 10},
    "completed_at": "2026-04-16T15:02:19Z"
  }

Compatible with Slack/Teams incoming-webhook URLs when the webhook is a
plain JSON consumer; for those specific products wrap behind a small relay
translator.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any

from app.config import get_settings


def _build_breach_payload(scan_doc: dict[str, Any], project_doc: dict[str, Any]) -> dict[str, Any]:
    completed = scan_doc.get("completed_at")
    iso = completed.astimezone(timezone.utc).isoformat() if isinstance(completed, datetime) else None
    return {
        "type": "triage_sla_breach",
        "scan_id": str(scan_doc.get("_id")),
        "project_id": str(scan_doc.get("project_id") or ""),
        "project_name": (project_doc or {}).get("name"),
        "duration_sec": scan_doc.get("triage_duration_sec"),
        "sla_seconds": scan_doc.get("triage_sla_seconds"),
        "findings_total": scan_doc.get("total_findings"),
        "severity": {
            "critical": scan_doc.get("critical_count", 0),
            "high": scan_doc.get("high_count", 0),
            "medium": scan_doc.get("medium_count", 0),
            "low": scan_doc.get("low_count", 0),
        },
        "completed_at": iso,
    }


def _post_json(url: str, payload: dict[str, Any], *, timeout: float = 10.0) -> bool:
    data = json.dumps(payload, default=str).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "VulnWatch-Alerts/0.1",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            # 2xx = ok, anything else = silently noop (alerts must not fail the scan)
            return 200 <= resp.status < 300
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def emit_sla_breach_alert_sync(
    scan_doc: dict[str, Any], project_doc: dict[str, Any] | None
) -> bool:
    """Sync variant for worker context (runs inside `asyncio.to_thread`)."""
    s = get_settings()
    url = (s.sla_alert_webhook_url or "").strip()
    if not url:
        return False
    try:
        payload = _build_breach_payload(scan_doc, project_doc or {})
    except Exception:
        return False
    return _post_json(url, payload)

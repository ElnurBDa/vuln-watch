"""Shared helpers for provider modules — Markdown body builder."""
from __future__ import annotations

from typing import Any


def build_issue_text(envelope: dict[str, Any]) -> tuple[str, str]:
    """Return (title, body) tuple for an issue derived from the
    canonical event envelope. Body is Markdown.

    Title is best-effort: prefers a CVE/rule_id in details, falls back
    to the event name. Length-capped per provider in the caller.
    """
    details = envelope.get("details") or {}
    if not isinstance(details, dict):
        details = {}
    event = str(envelope.get("event") or "vulnwatch event")
    cve = details.get("cve_id")
    rule = details.get("rule_id")
    severity = details.get("severity")
    pkg = details.get("package_name")

    if cve:
        ident = str(cve)
        if pkg:
            ident = f"{cve} in {pkg}"
        title = f"[VulnWatch] {ident}"
    elif rule:
        title = f"[VulnWatch] {rule}"
    else:
        title = f"[VulnWatch] {event}"

    if severity:
        title = f"[{str(severity).upper()}] {title}"

    body_lines: list[str] = [
        f"**Event**: `{event}`",
        f"**Timestamp**: {envelope.get('ts', '')}",
    ]
    if envelope.get("decision"):
        body_lines.append(f"**Decision**: `{envelope['decision']}`")
    if envelope.get("target_type") and envelope.get("target_id"):
        body_lines.append(
            f"**Target**: `{envelope['target_type']}` `{envelope['target_id']}`"
        )

    if details:
        body_lines.append("")
        body_lines.append("### Details")
        for k in (
            "cve_id", "rule_id", "kind", "severity", "risk_score",
            "package_name", "fixed_version", "file_path", "pr_url",
            "blocking_count", "reason", "project_id",
        ):
            v = details.get(k)
            if v is None or v == "":
                continue
            body_lines.append(f"- **{k}**: `{v}`")

    body_lines.append("")
    body_lines.append("_Created automatically by VulnWatch — Tier 2 #9 issue-tracker integration._")
    return title, "\n".join(body_lines)

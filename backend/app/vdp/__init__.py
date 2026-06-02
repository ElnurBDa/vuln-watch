"""Vulnerability Disclosure Program intake (Tier 5 #23).

Inbound channel for external researchers to report vulnerabilities
they found in the platform's deployed projects (or in VulnWatch
itself). Reports land in `vdp_reports` and follow a tight workflow:

    submitted → triaging → accepted → fixed → disclosed
                       └→ duplicate
                       └→ declined

The submit endpoint is intentionally unauthenticated — researchers
don't and shouldn't need accounts. Operators are expected to put a
WAF / Cloudflare rule in front of `/api/vdp/submit` if abuse
becomes a problem; the backend itself enforces only payload-size
limits and a per-fingerprint dedupe so a single researcher can't
flood the queue.

Audit-log fan-out (Tier 2 #6 / #9) carries every status change to
Slack / Teams / Jira, so triage doesn't need a separate notification
path.
"""

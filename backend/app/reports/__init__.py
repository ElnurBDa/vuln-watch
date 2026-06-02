"""Scheduled executive reports (Tier 4 #18).

Renders an HTML/print-friendly weekly or monthly digest from the
data we already aggregate (findings, scans, MTTR, burn-down). The
output is intentionally HTML, not native PDF: avoids pulling Cairo /
Pango (weasyprint) or the reportlab maintenance burden, and the
browser's "Save as PDF" produces a clean deck.

A weekly cron generates the report, persists it to
`executive_reports`, and emits a `report.generated` audit event so
the existing webhook bus + Slack / Teams adapters route the
notification.
"""

"""Trivy — worker already ran filesystem scan; tool for crew context."""

from __future__ import annotations

from crewai.tools import tool


@tool
def scanner_worker_trivy_note() -> str:
    """Static reminder: Trivy fs scan ran in the worker and rows were normalized into Mongo findings. Use mongo_list_findings_brief for CVEs; this tool does not fetch data."""
    return (
        "Trivy filesystem vulnerability scan already ran in the worker; findings are stored in MongoDB. "
        "Use mongo_list_findings_brief for CVE ids and severities."
    )

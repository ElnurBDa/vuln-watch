"""Syft — worker already materialized SBOM; agent tool documents that for the crew."""

from __future__ import annotations

from crewai.tools import tool


@tool
def scanner_worker_sbom_note() -> str:
    """Static reminder: Syft already produced CycloneDX in the worker; SBOM rows live in Mongo under this scan. Does not query the database—use mongo_* tools for data."""
    return (
        "Syft (CycloneDX) and repository vulnerability discovery already ran in the background worker. "
        "Use mongo_get_scan_snapshot and mongo_list_sbom_sample to inspect outputs."
    )

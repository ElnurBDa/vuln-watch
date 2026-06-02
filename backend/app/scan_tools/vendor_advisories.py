"""Inline vendor-advisory enrichment (FR-04: cross-reference NVD + OSV + vendor).

Runs after Trivy/OSV produce candidate finding rows but before they are persisted.
For each unique CVE we add `ghsa_id`, `vendor_advisory_url`, and (when missing)
`fixed_version` from GHSA's `first_patched_version`. GHSA failures are non-fatal —
the row keeps whatever Trivy/OSV gave us. Network is rate-limited via
`limits.external_http.run_limited_ghsa`.
"""

from __future__ import annotations

from typing import Any

from app.agents.tools.ghsa_tool import _summarize_advisory, fetch_ghsa_by_cve


def enrich_with_vendor_advisories(
    rows: list[dict[str, Any]],
    *,
    max_lookups: int = 100,
) -> int:
    """Mutates `rows` in place. Returns the number of rows touched.

    Bounded by `max_lookups` so a 5k-finding scan can't burn the GHSA budget.
    Distinct CVEs across rows share one lookup — the per-CVE result is fanned out
    to every row carrying that CVE.
    """
    if not rows:
        return 0
    seen: dict[str, dict[str, Any] | None] = {}
    touched = 0
    lookups = 0

    for row in rows:
        cve = (row.get("cve_id") or "").strip().upper()
        if not cve.startswith("CVE-"):
            continue

        if cve not in seen:
            if lookups >= max_lookups:
                seen[cve] = None
            else:
                lookups += 1
                adv = fetch_ghsa_by_cve(cve)
                seen[cve] = _summarize_advisory(adv) if adv else None

        info = seen[cve]
        if not info:
            continue

        if info.get("ghsa_id"):
            row.setdefault("ghsa_id", info["ghsa_id"])
        if info.get("html_url"):
            row.setdefault("vendor_advisory_url", info["html_url"])

        # Backfill fixed_version only if Trivy/OSV left it empty.
        if not row.get("fixed_version"):
            pkg = (row.get("package_name") or "").strip().lower()
            for af in info.get("affected") or []:
                if (af.get("package") or "").strip().lower() != pkg:
                    continue
                fv = af.get("first_patched_version")
                if fv:
                    row["fixed_version"] = str(fv)
                    break

        touched += 1

    return touched

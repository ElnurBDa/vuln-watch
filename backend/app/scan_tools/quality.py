"""Heuristics for SBOM completeness and CycloneDX shape (post-Syft)."""

from __future__ import annotations

from collections import Counter
from typing import Any, Literal

QualityLevel = Literal["ok", "warn", "bad"]


def assess_sbom_quality(
    components: list[dict[str, Any]],
    cyclonedx_doc: dict[str, Any] | None,
    *,
    shallow_clone: bool = False,
) -> tuple[list[str], QualityLevel]:
    """Return human-readable warnings and coarse level for scan UI."""
    warnings: list[str] = []

    if cyclonedx_doc is not None:
        if not cyclonedx_doc.get("specVersion"):
            warnings.append("CycloneDX document is missing specVersion — metadata may be incomplete.")
        bom_format = cyclonedx_doc.get("bomFormat")
        if bom_format and str(bom_format).lower() != "cyclonedx":
            warnings.append(f"Unexpected bomFormat ({bom_format!r}); expected CycloneDX JSON.")

    if not components:
        warnings.append("SBOM has zero components — Syft may not have detected dependencies (empty repo or unsupported ecosystem).")
        if shallow_clone:
            warnings.append(
                "Scan used a shallow clone — retry with “Full git clone” in scan options if lockfiles or manifests are missing."
            )
        return warnings, "bad"

    keys = [(c.get("name"), c.get("version")) for c in components]
    ctr = Counter(keys)
    dup_names = {k[0] for k, n in ctr.items() if n > 1 and k[0]}
    if dup_names:
        sample = ", ".join(sorted(str(x) for x in list(dup_names)[:5]))
        extra = f" (+{len(dup_names) - 5} more)" if len(dup_names) > 5 else ""
        warnings.append(
            f"Duplicate name+version rows for {len(dup_names)} package(s) (e.g. {sample}{extra}) — review SBOM merge."
        )

    no_ver = sum(1 for c in components if not c.get("version"))
    if len(components) >= 3 and no_ver > len(components) // 2:
        warnings.append("Many components lack a resolved version — prefer lockfile-backed scans when possible.")

    no_purl = sum(1 for c in components if not (c.get("purl") or ""))
    if len(components) >= 5 and no_purl > (2 * len(components)) // 3:
        warnings.append("Most components lack a PURL — ecosystem attribution may be weak.")

    level: QualityLevel = "warn" if warnings else "ok"
    return warnings[:15], level

"""Track F1 — SBOM reproducibility audit.

For a given project, walks every completed scan in chronological order
and reports cross-scan component-set drift:

* per-pair Jaccard similarity (consecutive scans)
* per-pair add / remove / upgrade counts
* "flicker" components — packages that appear in some scans, disappear
  in others, then reappear (a strong signal of scanner / DB
  non-determinism rather than real dependency churn)
* size-of-corpus stability over time

Driven entirely by ``sbom_components`` rows already persisted; no new
write paths.

Endpoint: ``GET /api/research/sbom-reproducibility?project_id=…``.
"""

from __future__ import annotations

from datetime import datetime
from statistics import mean, median
from typing import Any

from bson import ObjectId

from app.database import get_database


def _ident(c: dict[str, Any]) -> str:
    """Same identity rule as :mod:`app.scans.sbom_diff` — PURL when
    present, else ``name@version``."""
    purl = (c.get("purl") or "").strip()
    if purl:
        return f"purl::{purl}"
    name = (c.get("name") or "").strip().lower()
    version = (c.get("version") or "").strip()
    return f"nv::{name}@{version}"


def _purl_name(ident: str) -> str:
    if not ident.startswith("purl::"):
        return ident
    purl = ident[len("purl::"):]
    if "@" not in purl:
        return purl
    return purl.rsplit("@", 1)[0]


async def compute_reproducibility(
    project_id: str,
    *,
    max_scans: int = 30,
) -> dict[str, Any]:
    db = get_database()
    try:
        pid = ObjectId(project_id)
    except Exception:  # noqa: BLE001
        return {"error": "invalid project_id"}

    proj = await db.projects.find_one({"_id": pid}, {"name": 1, "repo_url": 1})
    if not proj:
        return {"error": "project not found"}

    cursor = db.scans.find(
        {"project_id": pid, "status": "completed"},
        {"_id": 1, "completed_at": 1, "started_at": 1, "total_components": 1, "sbom_quality": 1, "pipeline": 1},
    ).sort("completed_at", 1)
    scans: list[dict[str, Any]] = [s async for s in cursor.to_list(length=max_scans)]
    if len(scans) < 2:
        return {
            "project_id": project_id,
            "project_name": proj.get("name"),
            "n_scans": len(scans),
            "note": "need at least 2 completed scans to measure reproducibility",
        }

    # Pull component identities per scan once.
    per_scan_idents: list[set[str]] = []
    per_scan_summary: list[dict[str, Any]] = []
    for s in scans:
        comp_cursor = db.sbom_components.find(
            {"scan_id": s["_id"]},
            {"name": 1, "version": 1, "purl": 1},
        )
        idents: set[str] = set()
        async for c in comp_cursor:
            idents.add(_ident(c))
        per_scan_idents.append(idents)
        per_scan_summary.append(
            {
                "scan_id": str(s["_id"]),
                "completed_at": (
                    s.get("completed_at").isoformat()
                    if isinstance(s.get("completed_at"), datetime)
                    else None
                ),
                "n_components": len(idents),
                "total_components_field": s.get("total_components"),
                "sbom_quality": s.get("sbom_quality"),
            }
        )

    # Pairwise drift between consecutive scans.
    pairwise: list[dict[str, Any]] = []
    jaccards: list[float] = []
    add_counts: list[int] = []
    rem_counts: list[int] = []
    upgrade_counts: list[int] = []
    for i in range(len(per_scan_idents) - 1):
        a, b = per_scan_idents[i], per_scan_idents[i + 1]
        union = a | b
        inter = a & b
        jacc = len(inter) / len(union) if union else 1.0
        # "Upgrades" are components where the PURL-name part is shared
        # but the version differs — i.e. rows that disappeared from `a`
        # and reappeared in `b` with the same logical name.
        a_only = a - b
        b_only = b - a
        a_logical = {_purl_name(x): x for x in a_only}
        b_logical = {_purl_name(x): x for x in b_only}
        upgrade_keys = a_logical.keys() & b_logical.keys()
        n_upgrades = len(upgrade_keys)
        n_added = len(b_only) - n_upgrades
        n_removed = len(a_only) - n_upgrades
        jaccards.append(jacc)
        add_counts.append(n_added)
        rem_counts.append(n_removed)
        upgrade_counts.append(n_upgrades)
        pairwise.append(
            {
                "from_scan": per_scan_summary[i]["scan_id"],
                "to_scan": per_scan_summary[i + 1]["scan_id"],
                "jaccard": round(jacc, 4),
                "n_added": n_added,
                "n_removed": n_removed,
                "n_upgrades": n_upgrades,
                "n_a": len(a),
                "n_b": len(b),
            }
        )

    # Flicker analysis: identities that appear in some but not all
    # scans, and which appear in *non-contiguous* runs (so it's not a
    # one-time add/remove).
    appearance_pattern: dict[str, list[bool]] = {}
    union_all: set[str] = set().union(*per_scan_idents)
    for ident in union_all:
        appearance_pattern[ident] = [
            ident in s for s in per_scan_idents
        ]
    flicker_idents: list[str] = []
    for ident, pattern in appearance_pattern.items():
        # A "flicker" is a transition T→F→T anywhere in the pattern.
        # That means the component went away and came back later, which
        # is either real churn or scanner non-determinism.
        seen_true = False
        seen_false_after_true = False
        for v in pattern:
            if v:
                if seen_false_after_true:
                    flicker_idents.append(ident)
                    break
                seen_true = True
            elif seen_true:
                seen_false_after_true = True

    # Top-30 flicker by frequency of toggle.
    top_flickers = sorted(
        (
            {
                "ident": ident,
                "appears_in": sum(1 for v in p if v),
                "missing_in": sum(1 for v in p if not v),
                "pattern": "".join("1" if v else "0" for v in p),
            }
            for ident, p in appearance_pattern.items()
            if ident in flicker_idents
        ),
        key=lambda d: -(d["missing_in"] + d["appears_in"]),
    )[:30]

    return {
        "project_id": project_id,
        "project_name": proj.get("name"),
        "repo_url": proj.get("repo_url"),
        "n_scans": len(scans),
        "scans": per_scan_summary,
        "pairwise": pairwise,
        "summary": {
            "jaccard_mean": round(mean(jaccards), 4) if jaccards else None,
            "jaccard_median": round(median(jaccards), 4) if jaccards else None,
            "jaccard_min": round(min(jaccards), 4) if jaccards else None,
            "added_mean": round(mean(add_counts), 2) if add_counts else None,
            "removed_mean": round(mean(rem_counts), 2) if rem_counts else None,
            "upgraded_mean": round(mean(upgrade_counts), 2) if upgrade_counts else None,
        },
        "flicker": {
            "n_components_total": len(union_all),
            "n_components_flickering": len(flicker_idents),
            "flicker_rate": (
                round(len(flicker_idents) / len(union_all), 4)
                if union_all
                else 0.0
            ),
            "top_flickers": top_flickers,
        },
        "interpretation": (
            "jaccard_mean ≈ 1.0 means the SBOM is stable across scans of "
            "the same repo. flicker_rate > 0 means components are "
            "appearing and disappearing across scans — most often a "
            "Syft / Trivy version-database update or a network flake "
            "during the scan, not a real dependency change."
        ),
    }

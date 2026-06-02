"""Track F2 — Cross-source agreement on the existing finding corpus.

Pure VulnWatch-data version of the F2 question. We can't replay
findings through Trivy + Grype + OSV-Scanner without subprocess +
extra binaries, but we already collect each finding with multiple
provenance signals:

* ``finding_source`` — ``trivy_fs`` (Trivy filesystem walk) or
  ``nested_osv`` (transitive OSV pass), the two scanners on the
  production hot path.
* ``ghsa_id`` — populated when GHSA inline cross-reference confirmed
  the row, distinct of whether Trivy / OSV produced it.
* ``kev`` — independent CISA KEV listing.
* ``epss_percentile`` — independent FIRST.org EPSS feed.

For every (project, package, cve) triple this module reports how many
of those four sources agree. A vulnerability that only one source
flags is more likely to be a false positive than one all four agree
on; that's the underlying research question.

Endpoint: ``GET /api/research/scanner-agreement[?project_id=…]``.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from bson import ObjectId

from app.database import get_database


_SOURCES = ("trivy_fs", "nested_osv", "ghsa", "kev", "epss")


def _source_set(f: dict[str, Any]) -> set[str]:
    """Reduce a finding doc to the set of independent sources that
    flagged it. ``epss`` is considered to "flag" the row if the CVE
    has any EPSS percentile (i.e. FIRST.org has it on file at all)."""
    s: set[str] = set()
    fs = (f.get("finding_source") or "").lower()
    if fs in ("trivy_fs", "trivy"):
        s.add("trivy_fs")
    elif fs == "nested_osv":
        s.add("nested_osv")
    if f.get("ghsa_id"):
        s.add("ghsa")
    if f.get("kev"):
        s.add("kev")
    epss = f.get("epss_percentile")
    if isinstance(epss, (int, float)):
        s.add("epss")
    return s


async def compute_scanner_agreement(
    project_id: str | None = None,
) -> dict[str, Any]:
    db = get_database()
    base: dict[str, Any] = {"cve_id": {"$ne": None}, "kind": {"$in": ["vulnerability", None]}}
    if project_id:
        try:
            base["project_id"] = ObjectId(project_id)
        except Exception:  # noqa: BLE001
            return {"error": "invalid project_id"}

    proj = {
        "_id": 1,
        "cve_id": 1,
        "package_name": 1,
        "finding_source": 1,
        "ghsa_id": 1,
        "kev": 1,
        "epss_percentile": 1,
        "status": 1,
    }
    cursor = db.findings.find(base, proj)

    # Group by (cve_id, normalised package). Multiple finding rows can
    # share that key when the same vuln applies via multiple paths;
    # take the union of sources.
    groups: dict[tuple[str, str], set[str]] = {}
    status_per_group: dict[tuple[str, str], list[str]] = {}
    async for f in cursor:
        cve = (f.get("cve_id") or "").upper()
        pkg = (f.get("package_name") or "").strip().lower()
        if not cve or not pkg:
            continue
        key = (cve, pkg)
        groups.setdefault(key, set()).update(_source_set(f))
        status_per_group.setdefault(key, []).append(
            (f.get("status") or "").lower()
        )

    n_total = len(groups)
    if n_total == 0:
        return {
            "scope_project_id": project_id,
            "n_groups": 0,
            "note": "no CVE+package groups in scope",
        }

    # Per-source coverage.
    source_count: dict[str, int] = {s: 0 for s in _SOURCES}
    for sources in groups.values():
        for s in sources:
            source_count[s] += 1

    # Distribution of agreement count (1, 2, 3, 4, 5 sources).
    agreement_count: Counter[int] = Counter()
    for sources in groups.values():
        agreement_count[len(sources)] += 1

    # Pairwise overlap — for every pair of sources, how many groups
    # have both.
    pairs: dict[str, dict[str, int]] = {a: {} for a in _SOURCES}
    for sources in groups.values():
        for a in sources:
            for b in sources:
                if a == b:
                    continue
                pairs[a][b] = pairs[a].get(b, 0) + 1

    # Lift: P(group is real) given source X. Use the human-triage
    # outcome — `resolved` / `remediated` / `accepted` count as real,
    # `false_positive` as not-real, others as unlabelled and excluded.
    real_set = {"resolved", "remediated", "accepted"}
    fp_set = {"false_positive"}
    real_by_source: dict[str, dict[str, int]] = {
        s: {"real": 0, "fp": 0} for s in _SOURCES
    }
    real_by_count: dict[int, dict[str, int]] = {
        i: {"real": 0, "fp": 0} for i in range(1, len(_SOURCES) + 1)
    }
    for key, sources in groups.items():
        statuses = status_per_group.get(key, [])
        is_real = any(st in real_set for st in statuses)
        is_fp = any(st in fp_set for st in statuses) and not is_real
        if not is_real and not is_fp:
            continue
        bucket = "real" if is_real else "fp"
        for s in sources:
            real_by_source[s][bucket] += 1
        real_by_count[len(sources)][bucket] += 1

    # Real-rate per agreement-count: sources_n=1 vs sources_n=4 etc.
    real_rate_by_count: dict[int, dict[str, Any]] = {}
    for n_src, counts in real_by_count.items():
        n_lab = counts["real"] + counts["fp"]
        if n_lab == 0:
            continue
        real_rate_by_count[n_src] = {
            "n_labelled": n_lab,
            "real": counts["real"],
            "fp": counts["fp"],
            "real_rate": round(counts["real"] / n_lab, 4),
        }

    return {
        "scope_project_id": project_id,
        "n_groups": n_total,
        "source_coverage": {
            s: {
                "n_groups": source_count[s],
                "share": round(source_count[s] / n_total, 4),
            }
            for s in _SOURCES
        },
        "agreement_distribution": {
            str(k): v for k, v in sorted(agreement_count.items())
        },
        "pairwise_overlap": pairs,
        "real_rate_by_agreement_count": real_rate_by_count,
        "interpretation": (
            "real_rate_by_agreement_count tells you whether multi-source "
            "consensus correlates with human-triaged real findings. If "
            "groups flagged by 4+ sources have a much higher real-rate "
            "than groups flagged by only 1 source, source-count is a "
            "real risk signal. Pairwise overlap shows which sources "
            "redundantly cover the same ground vs which ones bring "
            "unique findings."
        ),
    }

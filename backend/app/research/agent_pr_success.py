"""Track D2 — Remediation PR merge-rate aggregator.

Walks every finding that has a remediation PR attached and reports:

* base merge rate (merged / opened)
* merged-externally vs auto-merged split
* closed-without-merge rate
* mean / median time-to-merge in hours
* breakdown by ecosystem, severity, finding kind

Pure DB aggregation against the existing ``findings`` collection. The
PR fields (``pr_url``, ``pr_number``, ``pr_state``, ``pr_merged``,
``pr_merged_at``, ``pr_merged_externally``, ``pr_auto_merged_at``,
``pr_closed_without_merge``, ``pr_triggered_at``) are written by the
remediation agent + ``pr_state_sweep_job``.

Endpoint: ``GET /api/research/agent-pr-success``.
"""

from __future__ import annotations

from statistics import mean, median
from typing import Any

from bson import ObjectId

from app.database import get_database


_ECOSYSTEM_FROM_PURL = {
    "npm": "npm",
    "pypi": "pypi",
    "golang": "go",
    "go": "go",
    "maven": "maven",
    "composer": "composer",
    "gem": "rubygems",
    "rubygems": "rubygems",
    "cargo": "cargo",
}


def _purl_eco(purl: str | None) -> str | None:
    if not purl or not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    rest = purl[4:]
    typ = rest.split("/")[0].split("@")[0].lower() if rest else ""
    return _ECOSYSTEM_FROM_PURL.get(typ)


def _ecosystem_of(finding: dict[str, Any]) -> str:
    eco = _purl_eco(finding.get("purl"))
    if eco:
        return eco
    lang = (finding.get("language") or "").strip().lower()
    return _ECOSYSTEM_FROM_PURL.get(lang, "unknown")


def _empty_bucket() -> dict[str, Any]:
    return {
        "n_opened": 0,
        "n_merged": 0,
        "n_auto_merged": 0,
        "n_external_merged": 0,
        "n_closed_without_merge": 0,
        "n_open": 0,
        "ttm_hours": [],
    }


def _summarise(b: dict[str, Any]) -> dict[str, Any]:
    n = b["n_opened"]
    if n == 0:
        return {
            "n_opened": 0,
            "merge_rate": 0.0,
            "auto_merge_share": 0.0,
            "external_merge_share": 0.0,
            "closed_without_merge_rate": 0.0,
            "open_rate": 0.0,
            "ttm_hours_mean": None,
            "ttm_hours_median": None,
        }
    ttm = [t for t in b["ttm_hours"] if t is not None and t >= 0]
    return {
        "n_opened": n,
        "n_merged": b["n_merged"],
        "n_auto_merged": b["n_auto_merged"],
        "n_external_merged": b["n_external_merged"],
        "n_closed_without_merge": b["n_closed_without_merge"],
        "n_open": b["n_open"],
        "merge_rate": round(b["n_merged"] / n, 4),
        "auto_merge_share": round(b["n_auto_merged"] / n, 4),
        "external_merge_share": round(b["n_external_merged"] / n, 4),
        "closed_without_merge_rate": round(b["n_closed_without_merge"] / n, 4),
        "open_rate": round(b["n_open"] / n, 4),
        "ttm_hours_mean": round(mean(ttm), 2) if ttm else None,
        "ttm_hours_median": round(median(ttm), 2) if ttm else None,
    }


async def compute_pr_success(project_id: str | None = None) -> dict[str, Any]:
    db = get_database()
    base: dict[str, Any] = {"pr_url": {"$ne": None}}
    if project_id:
        try:
            base["project_id"] = ObjectId(project_id)
        except Exception:  # noqa: BLE001
            return {"n_opened": 0, "note": "invalid project_id"}

    overall = _empty_bucket()
    by_eco: dict[str, dict[str, Any]] = {}
    by_sev: dict[str, dict[str, Any]] = {}
    by_kind: dict[str, dict[str, Any]] = {}

    proj = {
        "_id": 1,
        "purl": 1,
        "language": 1,
        "package_name": 1,
        "severity": 1,
        "kind": 1,
        "pr_state": 1,
        "pr_merged": 1,
        "pr_merged_at": 1,
        "pr_auto_merged_at": 1,
        "pr_merged_externally": 1,
        "pr_closed_without_merge": 1,
        "pr_triggered_at": 1,
    }

    cursor = db.findings.find(base, proj)
    async for f in cursor:
        eco = _ecosystem_of(f)
        sev = (f.get("severity") or "unknown").strip().lower() or "unknown"
        kind = (f.get("kind") or "vulnerability").strip().lower() or "vulnerability"

        for bucket in (
            overall,
            by_eco.setdefault(eco, _empty_bucket()),
            by_sev.setdefault(sev, _empty_bucket()),
            by_kind.setdefault(kind, _empty_bucket()),
        ):
            bucket["n_opened"] += 1
            if f.get("pr_merged") is True:
                bucket["n_merged"] += 1
                if f.get("pr_auto_merged_at"):
                    bucket["n_auto_merged"] += 1
                if f.get("pr_merged_externally"):
                    bucket["n_external_merged"] += 1
                # Time-to-merge in hours.
                triggered = f.get("pr_triggered_at")
                merged = f.get("pr_merged_at")
                if triggered and merged:
                    try:
                        bucket["ttm_hours"].append(
                            (merged - triggered).total_seconds() / 3600.0
                        )
                    except (TypeError, AttributeError):
                        pass
            elif f.get("pr_closed_without_merge") is True:
                bucket["n_closed_without_merge"] += 1
            else:
                bucket["n_open"] += 1

    return {
        "scope_project_id": project_id,
        "overall": _summarise(overall),
        "by_ecosystem": {k: _summarise(v) for k, v in by_eco.items()},
        "by_severity": {k: _summarise(v) for k, v in by_sev.items()},
        "by_kind": {k: _summarise(v) for k, v in by_kind.items()},
        "interpretation": (
            "merge_rate is the agent's true end-to-end yield. "
            "auto_merge_share is what auto-merger closed without human review; "
            "external_merge_share is what humans merged after review. "
            "closed_without_merge_rate flags PRs the agent shouldn't have opened. "
            "Compare merge_rate across ecosystems / severities to see where the "
            "agent earns its keep."
        ),
    }

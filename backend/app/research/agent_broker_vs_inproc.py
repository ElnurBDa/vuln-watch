"""Track D3 — Broker vs in-process Crew comparison.

Walks completed scans that carry ``stage_durations`` and splits them
by execution mode:

* **broker** — any of the four chained agent stages
  (``agent_scanner``, ``agent_classifier``, ``agent_policy``,
  ``agent_remediation``) recorded.
* **in-process** — ``crew_inproc`` recorded.

Compares total crew time, per-stage time, completion rate, and the
agent-output coverage on findings produced by each mode.

Endpoint: ``GET /api/research/agent-broker-vs-inproc``.
"""

from __future__ import annotations

from statistics import mean, median
from typing import Any

from bson import ObjectId

from app.database import get_database


_BROKER_STAGES = ("agent_scanner", "agent_classifier", "agent_policy", "agent_remediation")
_INPROC_STAGE = "crew_inproc"


def _crew_mode(stage_durations: dict[str, float] | None) -> str:
    """Detect which mode this scan ran. Returns ``"broker"``,
    ``"inproc"``, or ``"none"`` if no crew stage is recorded."""
    if not stage_durations or not isinstance(stage_durations, dict):
        return "none"
    if any(stage_durations.get(s, 0) > 0 for s in _BROKER_STAGES):
        return "broker"
    if stage_durations.get(_INPROC_STAGE, 0) > 0:
        return "inproc"
    return "none"


def _empty() -> dict[str, Any]:
    return {
        "n_scans": 0,
        "total_crew_seconds": [],
        "per_stage": {},  # stage → list[float]
        "n_with_agent_summary": 0,
        "n_with_remediation": 0,
        "n_findings_examined": 0,
    }


def _summarise_seconds(xs: list[float]) -> dict[str, Any]:
    if not xs:
        return {"n": 0, "mean": None, "median": None, "min": None, "max": None}
    return {
        "n": len(xs),
        "mean": round(mean(xs), 2),
        "median": round(median(xs), 2),
        "min": round(min(xs), 2),
        "max": round(max(xs), 2),
    }


async def compute_broker_vs_inproc(project_id: str | None = None) -> dict[str, Any]:
    db = get_database()
    base: dict[str, Any] = {"status": "completed", "stage_durations": {"$exists": True}}
    if project_id:
        try:
            base["project_id"] = ObjectId(project_id)
        except Exception:  # noqa: BLE001
            return {"note": "invalid project_id"}

    buckets: dict[str, dict[str, Any]] = {"broker": _empty(), "inproc": _empty()}

    proj = {"_id": 1, "stage_durations": 1, "project_id": 1}
    cursor = db.scans.find(base, proj)
    scan_ids_by_mode: dict[str, list[ObjectId]] = {"broker": [], "inproc": []}
    async for s in cursor:
        sd = s.get("stage_durations") or {}
        mode = _crew_mode(sd)
        if mode == "none":
            continue
        b = buckets[mode]
        b["n_scans"] += 1
        scan_ids_by_mode[mode].append(s["_id"])

        if mode == "broker":
            total = sum(float(sd.get(stg, 0) or 0) for stg in _BROKER_STAGES)
            b["total_crew_seconds"].append(total)
            for stg in _BROKER_STAGES:
                v = float(sd.get(stg, 0) or 0)
                b["per_stage"].setdefault(stg, []).append(v)
        else:
            v = float(sd.get(_INPROC_STAGE, 0) or 0)
            b["total_crew_seconds"].append(v)
            b["per_stage"].setdefault(_INPROC_STAGE, []).append(v)

    # Agent-output coverage per mode — count findings whose
    # last_seen_scan_id is in each bucket.
    for mode, scan_ids in scan_ids_by_mode.items():
        if not scan_ids:
            continue
        # Cap the IN list to a sane size — Mongo has a 16MB BSON cap;
        # 50k oids is comfortably under.
        if len(scan_ids) > 50_000:
            scan_ids = scan_ids[:50_000]
        b = buckets[mode]
        cnt_total = await db.findings.count_documents({"last_seen_scan_id": {"$in": scan_ids}})
        cnt_summary = await db.findings.count_documents(
            {
                "last_seen_scan_id": {"$in": scan_ids},
                "agent_summary": {"$nin": [None, ""]},
            }
        )
        cnt_remed = await db.findings.count_documents(
            {
                "last_seen_scan_id": {"$in": scan_ids},
                "remediation_suggestion": {"$nin": [None, ""]},
            }
        )
        b["n_findings_examined"] = cnt_total
        b["n_with_agent_summary"] = cnt_summary
        b["n_with_remediation"] = cnt_remed

    out: dict[str, Any] = {
        "scope_project_id": project_id,
        "modes": {},
    }
    for mode, b in buckets.items():
        out["modes"][mode] = {
            "n_scans": b["n_scans"],
            "total_crew_seconds": _summarise_seconds(b["total_crew_seconds"]),
            "per_stage_seconds": {
                k: _summarise_seconds(v) for k, v in b["per_stage"].items()
            },
            "n_findings_examined": b["n_findings_examined"],
            "agent_summary_coverage": (
                round(b["n_with_agent_summary"] / b["n_findings_examined"], 4)
                if b["n_findings_examined"]
                else 0.0
            ),
            "remediation_coverage": (
                round(b["n_with_remediation"] / b["n_findings_examined"], 4)
                if b["n_findings_examined"]
                else 0.0
            ),
        }

    # Headline: broker / inproc speed ratio (broker > 1.0 means broker
    # is slower; coverage delta tells you whether it was worth it).
    bk = out["modes"]["broker"]
    ip = out["modes"]["inproc"]
    bk_mean = bk["total_crew_seconds"]["mean"]
    ip_mean = ip["total_crew_seconds"]["mean"]
    speed_ratio: float | None = None
    if bk_mean and ip_mean:
        speed_ratio = round(bk_mean / ip_mean, 4)
    coverage_delta_summary = None
    coverage_delta_remed = None
    if bk["n_findings_examined"] and ip["n_findings_examined"]:
        coverage_delta_summary = round(
            bk["agent_summary_coverage"] - ip["agent_summary_coverage"], 4
        )
        coverage_delta_remed = round(
            bk["remediation_coverage"] - ip["remediation_coverage"], 4
        )

    out["headline"] = {
        "broker_over_inproc_speed_ratio": speed_ratio,
        "agent_summary_coverage_delta_broker_minus_inproc": coverage_delta_summary,
        "remediation_coverage_delta_broker_minus_inproc": coverage_delta_remed,
    }
    out["interpretation"] = (
        "speed_ratio < 1 → broker is faster than in-process; > 1 → broker is "
        "slower (the queue overhead is the cost). Coverage deltas show "
        "whether broker mode actually ships more agent output per finding "
        "(the reason to pay for the queue). If speed > 1 and coverage delta "
        "≤ 0, the broker is pure overhead on this corpus."
    )
    return out

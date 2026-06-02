"""Per-project aggregates from latest completed scan — for research dashboards."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId

from app.database import get_database
from app.pipeline.models import parse_pipeline
from app.research.models import ResearchProjectRow, ResearchSummaryOut


async def build_research_summary() -> ResearchSummaryOut:
    db = get_database()
    now = datetime.now(timezone.utc)
    rows: list[ResearchProjectRow] = []

    async for p in db.projects.find({}).sort("name", 1):
        pid = p["_id"]
        pname = str(p.get("name") or "")
        repo = str(p.get("repo_url") or "")

        last = await db.scans.find_one(
            {"project_id": pid, "status": "completed"},
            sort=[("completed_at", -1)],
        )
        if not last:
            rows.append(
                ResearchProjectRow(
                    project_id=str(pid),
                    project_name=pname,
                    repo_url=repo,
                )
            )
            continue

        sid = last["_id"]
        pl = parse_pipeline(last.get("pipeline"))
        n_comp = await db.sbom_components.count_documents({"scan_id": sid})

        ft = await db.findings.count_documents({"last_seen_scan_id": sid})
        f_nested = await db.findings.count_documents(
            {"last_seen_scan_id": sid, "finding_source": "nested_osv"}
        )
        f_trivy = max(0, ft - f_nested)
        d2 = await db.findings.count_documents(
            {"last_seen_scan_id": sid, "dependency_depth": {"$gte": 2}}
        )
        d3 = await db.findings.count_documents(
            {"last_seen_scan_id": sid, "dependency_depth": {"$gte": 3}}
        )

        rows.append(
            ResearchProjectRow(
                project_id=str(pid),
                project_name=pname,
                repo_url=repo,
                latest_scan_id=str(sid),
                scan_completed_at=last.get("completed_at"),
                sbom_third_party_components=n_comp,
                findings_total_last_scan=ft,
                findings_trivy_direct=f_trivy,
                findings_nested_osv=f_nested,
                nested_rows_emitted=int(last.get("nested_finding_count", 0) or 0),
                transitive_pipeline_enabled=bool(pl.transitive_enabled),
                critical_count=int(last.get("critical_count", 0) or 0),
                high_count=int(last.get("high_count", 0) or 0),
                medium_count=int(last.get("medium_count", 0) or 0),
                low_count=int(last.get("low_count", 0) or 0),
                findings_depth_gte_2=d2,
                findings_depth_gte_3=d3,
            )
        )

    return ResearchSummaryOut(rows=rows, generated_at=now)


def research_summary_as_csv(summary: ResearchSummaryOut) -> str:
    buf = io.StringIO()
    if not summary.rows:
        w = csv.writer(buf)
        w.writerow(["generated_at", "message"])
        w.writerow([summary.generated_at.isoformat(), "no projects"])
        return buf.getvalue()
    sample = summary.rows[0].model_dump(mode="json")
    fieldnames = list(sample.keys()) + ["generated_at"]
    w = csv.DictWriter(buf, fieldnames=fieldnames)
    w.writeheader()
    gen = summary.generated_at.isoformat()
    for r in summary.rows:
        d = r.model_dump(mode="json")
        d["generated_at"] = gen
        w.writerow(d)
    return buf.getvalue()


async def scan_diagnostics(scan_id: str) -> dict[str, Any]:
    """Rich JSON for debugging scan / transitive behavior (internal API)."""
    try:
        oid = ObjectId(scan_id)
    except InvalidId:
        return {"error": "invalid scan id", "scan_id": scan_id}

    db = get_database()
    s = await db.scans.find_one({"_id": oid})
    if not s:
        return {"error": "scan not found", "scan_id": scan_id}

    pid = s.get("project_id")
    proj = await db.projects.find_one({"_id": pid}) if pid else None
    pl = parse_pipeline(s.get("pipeline"))

    by_src: dict[str, int] = {}
    async for doc in db.findings.find({"last_seen_scan_id": oid}, {"finding_source": 1}):
        src = doc.get("finding_source") or "trivy_fs"
        by_src[src] = by_src.get(src, 0) + 1

    depth_hist: dict[str, int] = {}
    async for doc in db.findings.find(
        {"last_seen_scan_id": oid, "finding_source": "nested_osv"},
        {"dependency_depth": 1},
    ):
        d = doc.get("dependency_depth")
        key = str(d) if d is not None else "unknown"
        depth_hist[key] = depth_hist.get(key, 0) + 1

    notes: list[str] = []
    if not pl.transitive_enabled:
        notes.append(
            "Nested OSV was disabled for this scan (transitive_enabled=false). "
            "Only Trivy filesystem + Syft-backed direct rows apply; no graph walk."
        )
    elif int(s.get("nested_finding_count", 0) or 0) == 0 and pl.transitive_enabled:
        notes.append(
            "Transitive OSV was enabled but produced 0 rows — usually no CycloneDX dependency graph "
            "(dependsOn edges) or graph traversal found no vulnerable packages in range."
        )
    else:
        notes.append(
            "Nested OSV produced rows — vulnerabilities in transitive dependencies may appear as "
            "finding_source=nested_osv with dependency_depth >= transitive_min_depth."
        )

    return {
        "scan_id": scan_id,
        "status": s.get("status"),
        "project_id": str(pid) if pid else None,
        "project_name": (proj or {}).get("name"),
        "repo_url": (proj or {}).get("repo_url"),
        "pipeline": pl.to_mongo_dict(),
        "sbom_path": s.get("sbom_path"),
        "sbom_quality": s.get("sbom_quality"),
        "total_components": s.get("total_components"),
        "total_findings": s.get("total_findings"),
        "nested_finding_count": s.get("nested_finding_count"),
        "severity_histogram": {
            "critical": s.get("critical_count", 0),
            "high": s.get("high_count", 0),
            "medium": s.get("medium_count", 0),
            "low": s.get("low_count", 0),
        },
        "findings_by_source": by_src,
        "nested_osv_depth_histogram": depth_hist,
        "explanation": notes,
    }

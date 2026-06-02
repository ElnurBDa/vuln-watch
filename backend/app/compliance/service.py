"""Build a compliance-framework coverage report from open findings."""
from __future__ import annotations

import html as _html
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.compliance.mappings import (
    CONTROL_CATALOGUES,
    FRAMEWORK_LABELS,
    Framework,
    controls_for_finding,
)
from app.compliance.models import (
    ComplianceFindingRef,
    ComplianceReportOut,
    ControlCoverage,
)
from app.database import get_database


_SAMPLE_LIMIT = 5


def _project_oid(project_id: str | None) -> ObjectId | None:
    if not project_id:
        return None
    try:
        return ObjectId(project_id)
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail="Invalid project_id") from exc


async def build_report(
    framework: Framework,
    project_id: str | None = None,
) -> ComplianceReportOut:
    if framework not in CONTROL_CATALOGUES:
        raise HTTPException(status_code=404, detail="Unknown framework")
    db = get_database()
    poid = _project_oid(project_id)

    q: dict[str, Any] = {"status": "open"}
    if poid is not None:
        q["project_id"] = poid

    cursor = db.findings.find(
        q,
        {
            "_id": 1, "cve_id": 1, "rule_id": 1, "kind": 1, "severity": 1,
            "package_name": 1, "project_id": 1,
        },
    )

    catalogue = CONTROL_CATALOGUES[framework]
    by_control: dict[str, list[dict[str, Any]]] = {}
    project_name_cache: dict[str, str] = {}
    total = 0
    async for f in cursor:
        total += 1
        ctrls = controls_for_finding(
            framework=framework,
            kind=f.get("kind"),
            severity=f.get("severity"),
        )
        if not ctrls:
            continue
        # Resolve project name lazily — only for findings we actually
        # show (samples). Avoids a round-trip per finding when the
        # project list is large.
        for cid in ctrls:
            if cid not in catalogue:
                continue
            by_control.setdefault(cid, []).append(f)

    coverage: list[ControlCoverage] = []
    for cid, meta in catalogue.items():
        rows = by_control.get(cid, [])
        samples: list[ComplianceFindingRef] = []
        for f in rows[:_SAMPLE_LIMIT]:
            pid = str(f.get("project_id") or "")
            if pid and pid not in project_name_cache:
                pdoc = await db.projects.find_one(
                    {"_id": f["project_id"]}, {"name": 1}
                )
                project_name_cache[pid] = (pdoc or {}).get("name") or pid
            samples.append(
                ComplianceFindingRef(
                    id=str(f["_id"]),
                    cve_id=f.get("cve_id"),
                    rule_id=f.get("rule_id"),
                    kind=f.get("kind") or "vulnerability",
                    severity=f.get("severity"),
                    package_name=f.get("package_name"),
                    project_name=project_name_cache.get(pid),
                )
            )
        coverage.append(
            ControlCoverage(
                control_id=cid,
                title=str(meta.get("title") or ""),
                family=str(meta.get("family") or ""),
                finding_count=len(rows),
                sample_findings=samples,
            )
        )

    covered = sum(1 for c in coverage if c.finding_count > 0)
    return ComplianceReportOut(
        framework=framework,
        framework_label=FRAMEWORK_LABELS[framework],
        project_id=project_id,
        generated_at=datetime.now(timezone.utc),
        total_open_findings=total,
        controls_covered=covered,
        controls_total=len(catalogue),
        coverage=coverage,
    )


# ─── HTML report (print-friendly) ─────────────────────────────────────────


def render_html(report: ComplianceReportOut) -> str:
    """Self-contained HTML body — drop into a browser tab and Save-as-PDF
    for the auditor. Same approach as the Tier 4 #18 exec report."""
    def esc(s: Any) -> str:
        return _html.escape(str(s)) if s is not None else "—"

    def _row_for(c: ControlCoverage) -> str:
        if c.finding_count == 0:
            return (
                f'<tr><td style="padding:6px 10px;font-family:Calibri,monospace">{esc(c.control_id)}</td>'
                f'<td style="padding:6px 10px">{esc(c.title)}</td>'
                f'<td style="padding:6px 10px;color:#5C5C68">{esc(c.family)}</td>'
                f'<td style="padding:6px 10px;text-align:right;color:#5C5C68">no findings</td></tr>'
            )
        sample_lines = "".join(
            f'<div style="font-size:11px;color:#5C5C68">'
            f'• <strong>{esc((s.severity or "?").upper())}</strong> '
            f'{esc(s.cve_id or s.rule_id)} '
            f'<em>({esc(s.kind)})</em>'
            f'{(" pkg=" + esc(s.package_name)) if s.package_name else ""}'
            f'{(" — " + esc(s.project_name)) if s.project_name else ""}'
            f"</div>"
            for s in c.sample_findings
        )
        return (
            f'<tr><td style="padding:6px 10px;font-family:Calibri,monospace;font-weight:600">{esc(c.control_id)}</td>'
            f'<td style="padding:6px 10px"><div>{esc(c.title)}</div>{sample_lines}</td>'
            f'<td style="padding:6px 10px;color:#5C5C68">{esc(c.family)}</td>'
            f'<td style="padding:6px 10px;text-align:right">'
            f'<strong style="color:#FF8844">{c.finding_count}</strong>'
            f"</td></tr>"
        )

    rows = "".join(_row_for(c) for c in report.coverage)
    pct = (report.controls_covered / max(1, report.controls_total)) * 100
    title = f"VulnWatch · {report.framework_label}"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{esc(title)}</title>
<style>
  @page {{ margin: 1.5cm; }}
  body {{ font-family: Calibri, "Segoe UI", system-ui, sans-serif; color: #0A0E27; background: #fff; max-width: 920px; margin: 0 auto; padding: 1.5rem; }}
  h1 {{ font-size: 22px; margin: 0 0 0.25rem; }}
  h2 {{ font-size: 16px; margin: 1.25rem 0 0.5rem; }}
  .muted {{ color: #5C5C68; font-size: 12px; }}
  .stat {{ display: inline-block; margin-right: 1.25rem; }}
  .stat .label {{ font-size: 11px; color: #5C5C68; }}
  .stat .value {{ font-size: 22px; font-weight: 700; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
  th {{ background: #F2F4FA; padding: 6px 10px; font-weight: 600; font-size: 12px; color: #5C5C68; text-align: left; }}
  tr {{ border-bottom: 1px solid #EAEAEC; }}
  .footer {{ margin-top: 2rem; font-size: 11px; color: #5C5C68; border-top: 1px solid #EAEAEC; padding-top: 0.75rem; }}
</style>
</head>
<body>
  <h1>{esc(title)}</h1>
  <div class="muted">
    Generated {report.generated_at.strftime("%Y-%m-%d %H:%M UTC")}
    {(" · project " + esc(report.project_id)) if report.project_id else " · workspace"}
  </div>
  <div style="margin: 0.75rem 0 1rem">
    <div class="stat"><div class="label">Open findings</div><div class="value">{report.total_open_findings}</div></div>
    <div class="stat"><div class="label">Controls covered</div><div class="value">{report.controls_covered}/{report.controls_total}</div></div>
    <div class="stat"><div class="label">Coverage</div><div class="value">{pct:.0f}%</div></div>
  </div>
  <h2>Control coverage</h2>
  <table>
    <thead>
      <tr><th>Control</th><th>Title &amp; sample evidence</th><th>Family</th><th style="text-align:right">Findings</th></tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
  <div class="footer">
    Mapping is a curated kind+severity → control overlay. Auditor working
    papers should reference VulnWatch finding IDs verbatim. Use the
    browser's "Save as PDF" to archive.
  </div>
</body>
</html>"""

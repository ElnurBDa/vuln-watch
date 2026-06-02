"""Build and persist executive reports.

The structured payload (numbers, top findings, burn-down) is computed
from the existing collections; the HTML is rendered by an inline
template that doesn't depend on Jinja or any other engine — keeps the
module zero-config.
"""
from __future__ import annotations

import html as _html
import logging
from datetime import datetime, timedelta, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.audit.service import record_event
from app.dashboard.service import (
    get_findings_burndown,
    get_findings_mttr,
)
from app.database import get_database
from app.reports.models import ExecutiveReportOut, ExecutiveReportSummary, ReportPeriod

logger = logging.getLogger(__name__)


_PERIOD_DAYS = {"weekly": 7, "monthly": 30}


# ─── Scheduled job ────────────────────────────────────────────────────────


async def generate_scheduled_reports(ctx: object) -> None:
    """ARQ cron — generate + persist a workspace-wide weekly report.
    Monthly reports also fire on the 1st of the month.

    Persisting emits `report.generated` via the existing audit hook,
    so webhook subscribers (Slack / Teams / generic) and issue trackers
    receive the notification automatically — no separate email module
    needed."""
    del ctx
    from motor.motor_asyncio import AsyncIOMotorClient

    from app.config import settings

    client = AsyncIOMotorClient(settings.mongo_url)
    try:
        # Worker-process scope: patch the get_database() singleton so
        # the rest of the service uses our short-lived client.
        import app.database as _db

        original = _db._client
        _db._client = client
        try:
            today = datetime.now(timezone.utc)
            try:
                weekly = await build_executive_report("weekly", None)
                rid_w = await persist_report(weekly)
                logger.info("weekly report generated id=%s", rid_w)
                print(f"[reports] weekly report generated: {rid_w}")
            except Exception as exc:  # noqa: BLE001
                logger.warning("weekly report failed: %s", exc)
                print(f"[reports] weekly report failed: {exc!s}"[:500])
            if today.day == 1:
                try:
                    monthly = await build_executive_report("monthly", None)
                    rid_m = await persist_report(monthly)
                    logger.info("monthly report generated id=%s", rid_m)
                    print(f"[reports] monthly report generated: {rid_m}")
                except Exception as exc:  # noqa: BLE001
                    logger.warning("monthly report failed: %s", exc)
        finally:
            _db._client = original
    finally:
        client.close()


def _project_oid(project_id: str | None) -> ObjectId | None:
    if not project_id:
        return None
    try:
        return ObjectId(project_id)
    except InvalidId as exc:
        raise HTTPException(status_code=400, detail="Invalid project_id") from exc


def _format_seconds(s: float | None) -> str:
    if s is None:
        return "—"
    if s < 60:
        return f"{s:.0f}s"
    if s < 3600:
        return f"{s / 60:.1f}m"
    if s < 86400:
        return f"{s / 3600:.1f}h"
    return f"{s / 86400:.1f}d"


async def build_executive_report(
    period: ReportPeriod,
    project_id: str | None = None,
) -> ExecutiveReportOut:
    days = _PERIOD_DAYS[period]
    db = get_database()
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    poid = _project_oid(project_id)
    base_q: dict[str, Any] = {}
    if poid is not None:
        base_q["project_id"] = poid

    # Headline numbers
    open_now = await db.findings.count_documents({**base_q, "status": "open"})
    new_in_window = await db.findings.count_documents(
        {**base_q, "first_seen_at": {"$gte": start, "$lte": end}}
    )
    remediated_in_window = await db.findings.count_documents(
        {**base_q, "remediated_at": {"$gte": start, "$lte": end}}
    )
    kev_open = await db.findings.count_documents(
        {**base_q, "status": "open", "kev": True}
    )

    # Severity breakdown of open findings
    sev_buckets = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    cursor = db.findings.aggregate(
        [
            {"$match": {**base_q, "status": "open"}},
            {"$group": {"_id": "$severity", "n": {"$sum": 1}}},
        ]
    )
    async for row in cursor:
        key = (str(row.get("_id") or "")).strip().lower()
        if key in sev_buckets:
            sev_buckets[key] += int(row.get("n") or 0)

    # Top 5 highest-risk open findings
    top_cursor = db.findings.find(
        {**base_q, "status": "open", "risk_score": {"$gte": 0}},
        {"cve_id": 1, "rule_id": 1, "severity": 1, "risk_score": 1, "project_id": 1, "package_name": 1, "kev": 1},
        sort=[("risk_score", -1)],
        limit=5,
    )
    top_findings: list[dict[str, Any]] = []
    project_name_cache: dict[str, str] = {}
    async for f in top_cursor:
        pid = str(f.get("project_id") or "")
        proj_name = project_name_cache.get(pid)
        if proj_name is None and f.get("project_id"):
            pdoc = await db.projects.find_one({"_id": f["project_id"]}, {"name": 1})
            proj_name = (pdoc or {}).get("name") or pid
            project_name_cache[pid] = proj_name
        top_findings.append(
            {
                "id": str(f["_id"]),
                "ident": str(f.get("cve_id") or f.get("rule_id") or ""),
                "severity": f.get("severity"),
                "risk_score": f.get("risk_score"),
                "package_name": f.get("package_name"),
                "kev": bool(f.get("kev")),
                "project_name": proj_name,
            }
        )

    # MTTR + burn-down (reuse the dashboard service)
    mttr = await get_findings_mttr(days, project_id)
    burndown = await get_findings_burndown(min(days, 90), project_id)

    headline = (
        f"{period.capitalize()} report: {new_in_window} new, "
        f"{remediated_in_window} remediated, {open_now} open "
        f"(of which {kev_open} KEV)."
    )

    metrics = {
        "open_findings": open_now,
        "new_findings": new_in_window,
        "remediated": remediated_in_window,
        "kev_open": kev_open,
        "mttr_overall_seconds": mttr.overall_mean_seconds,
        "mttr_overall_human": _format_seconds(mttr.overall_mean_seconds),
        "mttr_sample_size": mttr.overall_sample_size,
    }

    burndown_points = [p.model_dump() for p in burndown.points]

    html_body = _render_html(
        period=period,
        project_name=project_name_cache.get(str(poid)) if poid else None,
        window_start=start,
        window_end=end,
        headline=headline,
        metrics=metrics,
        severity=sev_buckets,
        top_findings=top_findings,
        burndown=burndown_points,
        mttr_buckets=[b.model_dump() for b in mttr.by_severity],
    )

    return ExecutiveReportOut(
        id=None,
        period=period,
        project_id=project_id,
        generated_at=end,
        window_start=start,
        window_end=end,
        headline=headline,
        metrics=metrics,
        severity_breakdown=sev_buckets,
        top_findings=top_findings,
        burndown_points=burndown_points,
        html=html_body,
    )


async def persist_report(report: ExecutiveReportOut) -> str:
    """Store and emit a `report.generated` audit event (which the
    webhook bus and issue-tracker hook fan out as configured)."""
    db = get_database()
    doc = report.model_dump()
    doc.pop("id", None)
    res = await db.executive_reports.insert_one(doc)
    rid = str(res.inserted_id)
    await record_event(
        db,
        actor_type="scheduler",
        actor_id=None,
        actor_label=None,
        action="report.generated",
        target_type="settings",
        target_id=rid,
        details={
            "period": report.period,
            "project_id": report.project_id,
            "headline": report.headline,
            "metrics": {k: v for k, v in report.metrics.items() if isinstance(v, (int, float, str))},
        },
    )
    return rid


async def list_reports(limit: int = 50) -> list[ExecutiveReportSummary]:
    db = get_database()
    out: list[ExecutiveReportSummary] = []
    cursor = db.executive_reports.find(
        {},
        {"period": 1, "project_id": 1, "generated_at": 1, "headline": 1},
        sort=[("generated_at", -1)],
        limit=int(limit),
    )
    async for d in cursor:
        out.append(
            ExecutiveReportSummary(
                id=str(d["_id"]),
                period=d.get("period") or "weekly",
                project_id=str(d["project_id"]) if d.get("project_id") else None,
                generated_at=d["generated_at"],
                headline=str(d.get("headline") or ""),
            )
        )
    return out


async def get_report(report_id: str) -> ExecutiveReportOut:
    db = get_database()
    try:
        rid = ObjectId(report_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Report not found") from exc
    doc = await db.executive_reports.find_one({"_id": rid})
    if not doc:
        raise HTTPException(status_code=404, detail="Report not found")
    return ExecutiveReportOut(
        id=str(doc["_id"]),
        period=doc.get("period") or "weekly",
        project_id=str(doc["project_id"]) if doc.get("project_id") else None,
        generated_at=doc["generated_at"],
        window_start=doc["window_start"],
        window_end=doc["window_end"],
        headline=str(doc.get("headline") or ""),
        metrics=dict(doc.get("metrics") or {}),
        severity_breakdown=dict(doc.get("severity_breakdown") or {}),
        top_findings=list(doc.get("top_findings") or []),
        burndown_points=list(doc.get("burndown_points") or []),
        html=str(doc.get("html") or ""),
    )


# ─── HTML template ────────────────────────────────────────────────────────


def _render_html(
    *,
    period: ReportPeriod,
    project_name: str | None,
    window_start: datetime,
    window_end: datetime,
    headline: str,
    metrics: dict[str, Any],
    severity: dict[str, int],
    top_findings: list[dict[str, Any]],
    burndown: list[dict[str, Any]],
    mttr_buckets: list[dict[str, Any]],
) -> str:
    """Inline template — print-friendly, no external CSS / JS, no
    JavaScript. Renders cleanly in any browser's Save-as-PDF.

    Severity colours match the rest of the UI (Cyber Pulse palette)."""
    sev_colour = {
        "critical": "#FF5577", "high": "#FF8844", "medium": "#FFD166",
        "low": "#5AE8B5", "info": "#7C7C87",
    }
    title = f"VulnWatch {period.capitalize()} Report"
    if project_name:
        title += f" — {project_name}"

    def esc(s: Any) -> str:
        return _html.escape(str(s)) if s is not None else "—"

    sev_rows = "".join(
        f'<tr><td style="padding:4px 10px;color:{sev_colour[k]};font-weight:600;text-transform:capitalize">{k}</td>'
        f'<td style="padding:4px 10px;text-align:right">{severity.get(k, 0)}</td></tr>'
        for k in ("critical", "high", "medium", "low", "info")
    )

    top_rows = (
        "".join(
            f'<tr>'
            f'<td style="padding:6px 10px"><span style="color:{sev_colour.get((tf.get("severity") or "info").lower(), "#7C7C87")};font-weight:600">'
            f'{esc((tf.get("severity") or "?").upper())}</span></td>'
            f'<td style="padding:6px 10px;font-family:Calibri,monospace">{esc(tf.get("ident"))}'
            f'{" 🔥" if tf.get("kev") else ""}</td>'
            f'<td style="padding:6px 10px">{esc(tf.get("package_name"))}</td>'
            f'<td style="padding:6px 10px;text-align:right">'
            f'{int(tf["risk_score"]) if isinstance(tf.get("risk_score"), (int, float)) else "—"}</td>'
            f'<td style="padding:6px 10px;color:#7c7c87">{esc(tf.get("project_name"))}</td>'
            f"</tr>"
            for tf in top_findings
        )
        if top_findings
        else '<tr><td colspan="5" style="padding:8px;color:#7c7c87">No open findings — clean slate.</td></tr>'
    )

    mttr_rows = "".join(
        f'<tr><td style="padding:4px 10px;color:{sev_colour.get(b["severity"], "#7C7C87")};text-transform:capitalize">{b["severity"]}</td>'
        f'<td style="padding:4px 10px;text-align:right">{b["sample_size"]}</td>'
        f'<td style="padding:4px 10px;text-align:right">{_format_seconds(b.get("mean_seconds"))}</td>'
        f'<td style="padding:4px 10px;text-align:right">{_format_seconds(b.get("median_seconds"))}</td>'
        f'<td style="padding:4px 10px;text-align:right">{_format_seconds(b.get("p95_seconds"))}</td></tr>'
        for b in mttr_buckets
    )

    # Burn-down — inline SVG sparkline.
    bw_max = max([sum(p.get(k, 0) for k in ("critical", "high", "medium", "low", "info")) for p in burndown] + [1])
    bw_w = max(360, len(burndown) * 12)
    bw_h = 80
    if burndown:
        col_w = bw_w / max(1, len(burndown))
    else:
        col_w = 1
    sparkline_bars = ""
    for i, p in enumerate(burndown):
        x = i * col_w
        y_cursor = bw_h
        for sev_key in ("info", "low", "medium", "high", "critical"):
            v = int(p.get(sev_key, 0) or 0)
            h = (v / bw_max) * bw_h if bw_max > 0 else 0
            if h > 0:
                y_cursor -= h
                sparkline_bars += (
                    f'<rect x="{x:.1f}" y="{y_cursor:.1f}" width="{max(1, col_w - 1):.1f}" '
                    f'height="{h:.1f}" fill="{sev_colour[sev_key]}" />'
                )

    sparkline_svg = (
        f'<svg width="{bw_w}" height="{bw_h}" viewBox="0 0 {bw_w} {bw_h}" '
        f'xmlns="http://www.w3.org/2000/svg">{sparkline_bars}</svg>'
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>{esc(title)}</title>
<style>
  @page {{ margin: 1.5cm; }}
  body {{ font-family: Calibri, "Segoe UI", system-ui, sans-serif; color: #0A0E27; background: #fff; max-width: 900px; margin: 0 auto; padding: 1.5rem; }}
  h1 {{ font-size: 22px; margin: 0 0 0.25rem; color: #0A0E27; }}
  h2 {{ font-size: 16px; margin: 1.25rem 0 0.5rem; color: #0A0E27; }}
  .muted {{ color: #5C5C68; font-size: 12px; }}
  .headline {{ background: #F2F4FA; border-left: 4px solid #00E5FF; padding: 0.75rem 1rem; margin: 1rem 0; font-size: 14px; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 0.75rem; margin: 0.75rem 0; }}
  .stat {{ border: 1px solid #DDDDE2; border-radius: 6px; padding: 0.5rem 0.75rem; }}
  .stat .label {{ font-size: 11px; color: #5C5C68; }}
  .stat .value {{ font-size: 22px; font-weight: 700; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
  th, td {{ text-align: left; }}
  th {{ background: #F2F4FA; padding: 6px 10px; font-weight: 600; font-size: 12px; color: #5C5C68; }}
  tr {{ border-bottom: 1px solid #EAEAEC; }}
  .footer {{ margin-top: 2rem; font-size: 11px; color: #5C5C68; border-top: 1px solid #EAEAEC; padding-top: 0.75rem; }}
</style>
</head>
<body>
  <h1>{esc(title)}</h1>
  <div class="muted">
    Window: {window_start.date().isoformat()} → {window_end.date().isoformat()}
    · Generated {window_end.strftime("%Y-%m-%d %H:%M UTC")}
  </div>

  <div class="headline">{esc(headline)}</div>

  <div class="grid">
    <div class="stat"><div class="label">Open findings</div><div class="value">{metrics.get("open_findings", 0)}</div></div>
    <div class="stat"><div class="label">New ({_PERIOD_DAYS[period]}d)</div><div class="value">{metrics.get("new_findings", 0)}</div></div>
    <div class="stat"><div class="label">Remediated ({_PERIOD_DAYS[period]}d)</div><div class="value" style="color:#5AE8B5">{metrics.get("remediated", 0)}</div></div>
    <div class="stat"><div class="label">KEV (open)</div><div class="value" style="color:#FF5577">{metrics.get("kev_open", 0)}</div></div>
  </div>

  <h2>Severity breakdown (open)</h2>
  <table>
    <tbody>{sev_rows}</tbody>
  </table>

  <h2>Top 5 highest-risk open findings</h2>
  <table>
    <thead><tr><th>Severity</th><th>Identifier</th><th>Package</th><th style="text-align:right">Risk</th><th>Project</th></tr></thead>
    <tbody>{top_rows}</tbody>
  </table>

  <h2>Open-finding burn-down</h2>
  <div class="muted">{burndown[0]['date'] if burndown else ''} → {burndown[-1]['date'] if burndown else ''}</div>
  <div style="margin: 6px 0">{sparkline_svg}</div>
  <div class="muted">Stacked: critical · high · medium · low · info (top to bottom).</div>

  <h2>Mean Time To Remediate</h2>
  <table>
    <thead><tr><th>Severity</th><th style="text-align:right">n</th><th style="text-align:right">Mean</th><th style="text-align:right">Median</th><th style="text-align:right">p95</th></tr></thead>
    <tbody>{mttr_rows}</tbody>
  </table>

  <div class="footer">
    Generated by VulnWatch. Use your browser's "Save as PDF" to archive or share this report.
  </div>
</body>
</html>"""

"""Compliance mapping defensibility (Track H1).

Walks every control in every framework and classifies each one by *how*
it can possibly be reached by the curated kind+severity overlay in
:mod:`app.compliance.mappings`. This is the structural view an external
auditor needs: "for control CC7.1, which finding kinds count as
evidence today?"

Three control statuses:

- ``base``       — at least one ``KIND_CONTROLS`` entry maps a finding
  kind directly to this control (any severity will route evidence here)
- ``boost-only`` — the control is only reached via ``SEVERITY_BOOSTS``,
  never by a base kind→control rule. Practical implication: only
  high/critical severity findings produce evidence here.
- ``unmapped``   — nothing in the curated mapping ever routes evidence
  to this control. The auditor needs to know.

Output is reproducible (no DB read), so it doubles as the "checklist
walk-through" artefact for H1.
"""

from __future__ import annotations

from typing import Any

from app.compliance.mappings import (
    CONTROL_CATALOGUES,
    FRAMEWORK_LABELS,
    KIND_CONTROLS,
    SEVERITY_BOOSTS,
    Framework,
)


def _gap_for_framework(framework: Framework) -> dict[str, Any]:
    catalogue = CONTROL_CATALOGUES[framework]

    base_routes: dict[str, list[str]] = {}  # control_id -> [kind, ...]
    for kind, by_fw in KIND_CONTROLS.items():
        for cid in by_fw.get(framework, []):
            base_routes.setdefault(cid, []).append(kind)

    boost_routes: dict[str, list[str]] = {}  # control_id -> [severity, ...]
    for sev, by_fw in SEVERITY_BOOSTS.items():
        for cid in by_fw.get(framework, []):
            boost_routes.setdefault(cid, []).append(sev)

    rows: list[dict[str, Any]] = []
    for cid, meta in catalogue.items():
        base_kinds = sorted(set(base_routes.get(cid, [])))
        boost_sevs = sorted(set(boost_routes.get(cid, [])))
        if base_kinds:
            status = "base"
        elif boost_sevs:
            status = "boost-only"
        else:
            status = "unmapped"
        rows.append(
            {
                "control_id": cid,
                "title": meta.get("title", ""),
                "family": meta.get("family", ""),
                "status": status,
                "base_kinds": base_kinds,
                "boost_severities": boost_sevs,
            }
        )

    n_base = sum(1 for r in rows if r["status"] == "base")
    n_boost = sum(1 for r in rows if r["status"] == "boost-only")
    n_unmapped = sum(1 for r in rows if r["status"] == "unmapped")

    return {
        "framework": framework,
        "framework_label": FRAMEWORK_LABELS[framework],
        "controls_total": len(catalogue),
        "controls_base": n_base,
        "controls_boost_only": n_boost,
        "controls_unmapped": n_unmapped,
        "controls": rows,
    }


def build_gap_report() -> dict[str, Any]:
    """Per-framework + workspace-summary defensibility view."""
    by_fw = {fw: _gap_for_framework(fw) for fw in CONTROL_CATALOGUES.keys()}

    totals = {"controls_total": 0, "controls_base": 0, "controls_boost_only": 0, "controls_unmapped": 0}
    for fw in by_fw.values():
        for k in totals:
            totals[k] += fw[k]

    return {
        "frameworks": by_fw,
        "totals": totals,
        "interpretation": (
            "Each control is classified by how the curated kind→control "
            "overlay reaches it: 'base' = a finding kind alone is enough; "
            "'boost-only' = only critical/high severity finds will land "
            "here (vulnerability findings need to escalate); 'unmapped' = "
            "the catalogue lists the control but no mapping rule ever "
            "routes evidence to it. 'unmapped' rows are the gap list — "
            "either the mapping is incomplete or the control isn't in "
            "VulnWatch's scope and should be removed from the catalogue."
        ),
    }


def render_gap_html(report: dict[str, Any]) -> str:
    """Print-friendly HTML with one table per framework — paste into a
    walk-through with the auditor."""
    import html as _html

    def esc(s: Any) -> str:
        return _html.escape(str(s)) if s is not None else "&mdash;"

    sections: list[str] = []
    for fw_id, fw in report["frameworks"].items():
        rows_html = "".join(
            f'<tr style="border-bottom:1px solid #EAEAEC">'
            f'<td style="padding:6px 10px;font-family:Calibri,monospace;font-weight:600">{esc(r["control_id"])}</td>'
            f'<td style="padding:6px 10px">{esc(r["title"])}</td>'
            f'<td style="padding:6px 10px;color:#5C5C68">{esc(r["family"])}</td>'
            f'<td style="padding:6px 10px">'
            f'<span style="padding:1px 6px;border-radius:3px;font-size:11px;'
            f'background:{"#FFE7C2" if r["status"] == "boost-only" else "#FFD2D2" if r["status"] == "unmapped" else "#D4F1D4"};'
            f'color:#0A0E27">{esc(r["status"])}</span></td>'
            f'<td style="padding:6px 10px;font-size:11px;color:#5C5C68">{esc(", ".join(r["base_kinds"]) or "—")}</td>'
            f'<td style="padding:6px 10px;font-size:11px;color:#5C5C68">{esc(", ".join(r["boost_severities"]) or "—")}</td>'
            f'</tr>'
            for r in fw["controls"]
        )
        sections.append(
            f'<h2>{esc(fw["framework_label"])}</h2>'
            f'<div class="muted">controls: {fw["controls_total"]} '
            f'· base: {fw["controls_base"]} · boost-only: {fw["controls_boost_only"]} '
            f'· unmapped: {fw["controls_unmapped"]}</div>'
            f'<table><thead><tr>'
            f'<th>Control</th><th>Title</th><th>Family</th><th>Status</th>'
            f'<th>Base kinds</th><th>Boost severities</th>'
            f'</tr></thead><tbody>{rows_html}</tbody></table>'
        )

    totals = report["totals"]
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>VulnWatch · compliance mapping defensibility</title>
<style>
  @page {{ margin: 1.5cm; }}
  body {{ font-family: Calibri, "Segoe UI", system-ui, sans-serif; color: #0A0E27; background: #fff; max-width: 920px; margin: 0 auto; padding: 1.5rem; }}
  h1 {{ font-size: 22px; margin: 0 0 0.25rem; }}
  h2 {{ font-size: 16px; margin: 1.5rem 0 0.5rem; }}
  .muted {{ color: #5C5C68; font-size: 12px; margin-bottom: 0.5rem; }}
  table {{ border-collapse: collapse; width: 100%; font-size: 13px; margin-bottom: 1rem; }}
  th {{ background: #F2F4FA; padding: 6px 10px; font-weight: 600; font-size: 12px; color: #5C5C68; text-align: left; }}
</style>
</head>
<body>
  <h1>Compliance mapping defensibility</h1>
  <div class="muted">
    Walk this with an external auditor. <strong>base</strong>: any finding of these kinds is evidence.
    <strong>boost-only</strong>: only critical/high severity escalates to this control.
    <strong>unmapped</strong>: nothing currently routes here — gap list.
    Totals: {totals["controls_total"]} controls
    · {totals["controls_base"]} base
    · {totals["controls_boost_only"]} boost-only
    · {totals["controls_unmapped"]} unmapped.
  </div>
  {''.join(sections)}
</body>
</html>"""

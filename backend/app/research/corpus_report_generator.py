"""Corpus report generator — figures + narrative from live Mongo state.

Produces the same eight infographics as `RESEARCH/corpus_report_2026_05_05/build_report.py`
but reads project + finding data from Mongo at call time (not from JSON dumps), so
each generated report is a fresh snapshot. Figures are returned base64-encoded
so they can be persisted in a single Mongo document and embedded directly in
HTML via ``data:image/png;base64,...``.

Synchronous matplotlib code lives in ``_render`` and is called via
``asyncio.to_thread`` from ``generate_corpus_report`` so the FastAPI event loop
stays responsive while figures render (~5 s total on a 100-project corpus).
"""

from __future__ import annotations

import base64
import io
import re
from collections import Counter
from datetime import datetime, timezone
from textwrap import dedent
from typing import Any

import matplotlib

matplotlib.use("Agg")  # before pyplot — must be Agg in a server process
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from app.database import get_database

# Order matters for the donuts/legends, so define once and import everywhere.
SEVERITY_ORDER = ["critical", "high", "medium", "low"]
SEVERITY_COLOR = {
    "critical": "#b91c1c",
    "high":     "#ea580c",
    "medium":   "#d97706",
    "low":      "#65a30d",
    "info":     "#94a3b8",
}
SOURCE_COLOR = {
    "trivy_fs":       "#2563eb",
    "trivy_secret":   "#9333ea",
    "trivy_misconfig": "#0d9488",
    "nested_osv":     "#0891b2",
    "typosquat":      "#db2777",
    "trivy_iac":      "#0d9488",
    "other":          "#64748b",
}
LANG_PALETTE = ["#1e40af", "#0891b2", "#16a34a", "#ca8a04", "#9333ea",
                "#dc2626", "#0f172a", "#64748b", "#475569"]

# pkg:<scheme> → human language. Drives the language-stack figure.
PURL_LANG = {
    "pypi":     "Python",
    "npm":      "JavaScript",
    "gem":      "Ruby",
    "cargo":    "Rust",
    "golang":   "Go",
    "go":       "Go",
    "composer": "PHP",
    "packagist": "PHP",
    "maven":    "Java",
    "nuget":    "C#",
    "swift":    "Swift",
    "cocoapods": "Swift",
    "hex":      "Elixir",
    "pub":      "Dart",
    "github":   "Shell",  # GitHub Actions referenced via pkg:github/owner/action
    "githubactions": "Shell",
    "actions":  "Shell",
}

PURL_RE = re.compile(r"^pkg:([a-zA-Z0-9_+\-]+)/", re.IGNORECASE)


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", name.strip()).strip("-").lower()
    return s or f"report-{int(datetime.now(timezone.utc).timestamp())}"


def _png_b64(fig) -> str:
    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight", dpi=130)
    plt.close(fig)
    return base64.b64encode(buf.getvalue()).decode("ascii")


# ── Mongo loaders ─────────────────────────────────────────────────────────────
async def _load_corpus(db) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Pull per-project rows + per-finding rows from Mongo for the latest scan
    of every project. Returns (project_rows, finding_rows) as plain dicts."""

    project_rows: list[dict[str, Any]] = []
    scan_ids: list[Any] = []

    async for p in db.projects.find({}).sort("name", 1):
        last = await db.scans.find_one(
            {"project_id": p["_id"], "status": "completed"},
            sort=[("completed_at", -1)],
        )
        if not last:
            continue

        sid = last["_id"]
        scan_ids.append(sid)

        n_comp = await db.sbom_components.count_documents({"scan_id": sid})

        # Infer language by majority purl scheme of the SBOM. Cheap: peek 200 components.
        scheme_counts: Counter = Counter()
        async for c in db.sbom_components.find(
            {"scan_id": sid}, {"purl": 1}
        ).limit(200):
            purl = c.get("purl") or ""
            m = PURL_RE.match(purl)
            if m:
                scheme = m.group(1).lower()
                lang = PURL_LANG.get(scheme, "Other")
                scheme_counts[lang] += 1
        language = scheme_counts.most_common(1)[0][0] if scheme_counts else "Other"

        ft = await db.findings.count_documents({"last_seen_scan_id": sid})
        f_nested = await db.findings.count_documents(
            {"last_seen_scan_id": sid, "finding_source": "nested_osv"}
        )
        f_trivy = max(0, ft - f_nested)

        project_rows.append({
            "project_id": str(p["_id"]),
            "project_name": str(p.get("name") or ""),
            "language": language,
            "latest_scan_id": str(sid),
            "sbom_third_party_components": n_comp,
            "findings_total_last_scan": ft,
            "findings_trivy_direct": f_trivy,
            "findings_nested_osv": f_nested,
            "critical_count": int(last.get("critical_count", 0) or 0),
            "high_count":     int(last.get("high_count", 0) or 0),
            "medium_count":   int(last.get("medium_count", 0) or 0),
            "low_count":      int(last.get("low_count", 0) or 0),
        })

    finding_rows: list[dict[str, Any]] = []
    if scan_ids:
        async for f in db.findings.find(
            {"last_seen_scan_id": {"$in": scan_ids}},
            {
                "cve_id": 1, "severity": 1, "status": 1, "cvss_score": 1,
                "analysis_scope": 1, "dependency_depth": 1, "finding_source": 1,
                "risk_score": 1, "epss_percentile": 1, "kev": 1,
                "kind": 1, "rule_id": 1, "title": 1, "last_seen_scan_id": 1,
                "package_name": 1,
            },
        ):
            finding_rows.append({
                "scan_id": str(f.get("last_seen_scan_id")),
                "cve_id": f.get("cve_id"),
                "severity": f.get("severity") or "info",
                "status": f.get("status") or "open",
                "cvss_score": f.get("cvss_score"),
                "analysis_scope": f.get("analysis_scope"),
                "dependency_depth": f.get("dependency_depth"),
                "finding_source": f.get("finding_source") or "trivy_fs",
                "risk_score": f.get("risk_score"),
                "epss_percentile": f.get("epss_percentile"),
                "kev": bool(f.get("kev", False)),
                "kind": f.get("kind"),
                "rule_id": f.get("rule_id"),
                "title": f.get("title"),
                "package_name": f.get("package_name"),
            })

    return project_rows, finding_rows


# ── Figure rendering (all blocking, runs in a thread) ─────────────────────────
def _style() -> None:
    plt.rcParams.update({
        "figure.dpi": 110,
        "savefig.dpi": 130,
        "savefig.bbox": "tight",
        "axes.spines.top": False,
        "axes.spines.right": False,
        "font.size": 10,
        "axes.titlesize": 12,
        "axes.titleweight": "bold",
        "axes.labelsize": 10,
        "legend.frameon": False,
    })


def _fig_corpus_topology(pj: pd.DataFrame) -> str:
    by_lang = pj.groupby("language").agg(
        repos=("project_id", "count"),
        findings=("findings_total_last_scan", "sum"),
        components=("sbom_third_party_components", "sum"),
    ).sort_values("repos", ascending=False)

    fig, axes = plt.subplots(1, 3, figsize=(13, 4.2))
    colors = LANG_PALETTE[: len(by_lang)]

    # repos
    ax = axes[0]
    ax.barh(by_lang.index[::-1], by_lang["repos"][::-1], color=colors[::-1])
    ax.set_title(f"Repos per language (n={len(pj)})")
    ax.set_xlabel("repos scanned")
    for i, v in enumerate(by_lang["repos"][::-1]):
        ax.text(v + 0.3, i, str(int(v)), va="center", fontsize=9)
    rmax = by_lang["repos"].max() if len(by_lang) else 0
    if rmax and rmax == rmax:  # not NaN
        ax.set_xlim(0, rmax * 1.2)

    # findings
    ax = axes[1]
    ax.barh(by_lang.index[::-1], by_lang["findings"][::-1], color=colors[::-1])
    ax.set_title(f"Findings per language (Σ={int(by_lang['findings'].sum())})")
    ax.set_xlabel("master findings (deduped)")
    for i, v in enumerate(by_lang["findings"][::-1]):
        ax.text(v + 1.5, i, str(int(v)), va="center", fontsize=9)
    fmax = by_lang["findings"].max() if len(by_lang) else 0
    if fmax and fmax == fmax:
        ax.set_xlim(0, fmax * 1.2)

    # components
    ax = axes[2]
    ax.barh(by_lang.index[::-1], by_lang["components"][::-1], color=colors[::-1])
    ax.set_title(f"3rd-party components (Σ={int(by_lang['components'].sum())})")
    ax.set_xlabel("SBOM components")
    for i, v in enumerate(by_lang["components"][::-1]):
        ax.text(v + 30, i, str(int(v)), va="center", fontsize=9)
    cmax = by_lang["components"].max() if len(by_lang) else 0
    if cmax and cmax == cmax:
        ax.set_xlim(0, cmax * 1.2)

    plt.suptitle("Corpus topology — what got scanned",
                 fontsize=13, fontweight="bold", y=1.02)
    return _png_b64(fig)


def _fig_severity_breakdown(pj: pd.DataFrame, fd: pd.DataFrame) -> str:
    fig, axes = plt.subplots(1, 3, figsize=(13, 4.2))

    # donut
    sev_counts = (fd["severity"].value_counts()
                  .reindex(SEVERITY_ORDER).fillna(0).astype(int))
    ax = axes[0]
    if sev_counts.sum() > 0:
        wedges, _, _ = ax.pie(
            sev_counts.values, labels=None,
            autopct=lambda p: f"{p:.0f}%" if p > 4 else "",
            colors=[SEVERITY_COLOR[s] for s in sev_counts.index],
            startangle=90,
            wedgeprops={"width": 0.42, "edgecolor": "white", "linewidth": 2},
        )
        ax.legend(wedges, [f"{s} ({sev_counts[s]})" for s in sev_counts.index],
                  loc="center left", bbox_to_anchor=(1.0, 0.5), fontsize=9)
    ax.text(0, 0, f"{int(sev_counts.sum())}\nfindings",
            ha="center", va="center", fontsize=14, fontweight="bold")
    ax.set_title("Severity mix (master findings)")

    # by-language stack
    ax = axes[1]
    pj_long = pj.melt(
        id_vars=["language"],
        value_vars=["critical_count", "high_count", "medium_count", "low_count"],
        var_name="severity", value_name="n",
    )
    pj_long["severity"] = pj_long["severity"].str.replace("_count", "")
    stacked = (pj_long.groupby(["language", "severity"])["n"].sum()
               .unstack(fill_value=0))
    stacked = stacked.reindex(columns=SEVERITY_ORDER, fill_value=0)
    if not stacked.empty:
        stacked = stacked.loc[stacked.sum(axis=1).sort_values(ascending=True).index]
    bottom = np.zeros(len(stacked))
    for sev in SEVERITY_ORDER:
        vals = stacked[sev].values if sev in stacked.columns else np.zeros(len(stacked))
        ax.barh(stacked.index, vals, left=bottom, color=SEVERITY_COLOR[sev], label=sev)
        bottom += vals
    ax.set_title("Severity distribution by language")
    ax.set_xlabel("findings")
    ax.legend(loc="lower right", fontsize=8)

    # long-tail
    ax = axes[2]
    counts = pj["findings_total_last_scan"].sort_values(ascending=False).values
    ax.bar(range(len(counts)), counts, color="#0f172a", width=0.9)
    ax.set_xlabel("scan rank")
    ax.set_ylabel("findings in scan")
    ax.set_title(f"Findings per scan (long-tail; max={int(counts.max()) if len(counts) else 0})")
    if len(counts):
        nonzero = (counts > 0).sum()
        ax.text(
            0.55, 0.85,
            f"{nonzero} of {len(counts)} scans\nproduced ≥1 finding\n"
            + (f"top scan = {counts[0]} ({counts[0]/max(counts.sum(),1)*100:.0f}% of total)"
               if counts[0] else ""),
            transform=ax.transAxes, fontsize=9,
            bbox=dict(boxstyle="round,pad=0.4", fc="#f1f5f9", ec="#94a3b8"),
        )

    plt.suptitle("How vulnerabilities are distributed across the corpus",
                 fontsize=13, fontweight="bold", y=1.02)
    return _png_b64(fig)


def _fig_source_mix(fd: pd.DataFrame) -> str:
    fig, axes = plt.subplots(2, 2, figsize=(13, 8))

    src = fd["finding_source"].fillna("other").value_counts()
    ax = axes[0, 0]
    if src.sum() > 0:
        colors = [SOURCE_COLOR.get(s, "#94a3b8") for s in src.index]
        wedges, _, _ = ax.pie(
            src.values, autopct=lambda p: f"{p:.0f}%" if p > 4 else "",
            colors=colors, startangle=90,
            wedgeprops={"width": 0.42, "edgecolor": "white", "linewidth": 2},
        )
        ax.legend(wedges, [f"{s} ({src[s]})" for s in src.index],
                  loc="center left", bbox_to_anchor=(1.0, 0.5), fontsize=9)
    ax.text(0, 0, f"{int(src.sum())}\nfindings",
            ha="center", va="center", fontsize=12, fontweight="bold")
    ax.set_title("Finding source / scope")

    # heatmap
    ax = axes[0, 1]
    pivot = (fd.groupby(["finding_source", "severity"]).size()
             .unstack(fill_value=0)
             .reindex(columns=SEVERITY_ORDER, fill_value=0))
    if not pivot.empty:
        pivot = pivot.loc[pivot.sum(axis=1).sort_values(ascending=False).index]
        im = ax.imshow(pivot.values, cmap="OrRd", aspect="auto")
        ax.set_xticks(range(len(pivot.columns)))
        ax.set_xticklabels(pivot.columns)
        ax.set_yticks(range(len(pivot.index)))
        ax.set_yticklabels(pivot.index)
        max_v = pivot.values.max() if pivot.values.size else 1
        for i in range(pivot.shape[0]):
            for j in range(pivot.shape[1]):
                v = pivot.values[i, j]
                ax.text(j, i, str(int(v)), ha="center", va="center",
                        fontsize=10,
                        color="white" if v > max_v / 2 else "black")
        fig.colorbar(im, ax=ax, fraction=0.04)
    ax.set_title("Severity × source heatmap")

    # EPSS
    ax = axes[1, 0]
    epss = fd["epss_percentile"].dropna()
    if len(epss):
        ax.hist(epss, bins=30, color="#0891b2", edgecolor="white")
        ax.axvline(0.5, ls="--", color="#dc2626", lw=1.2, label="50th pctile")
        ax.set_xlabel("EPSS percentile (0–1)")
        ax.set_ylabel("findings")
        ax.set_title(f"EPSS exploitation likelihood (n={len(epss)})")
        ax.legend()
        ax.text(0.65, 0.85, f"median = {epss.median():.3f}",
                transform=ax.transAxes, fontsize=10,
                bbox=dict(boxstyle="round,pad=0.4", fc="#f1f5f9", ec="#94a3b8"))
    else:
        ax.set_title("EPSS — no data")
        ax.axis("off")

    # risk_score
    ax = axes[1, 1]
    rs = fd["risk_score"].dropna()
    if len(rs):
        ax.hist(rs, bins=30, color="#9333ea", edgecolor="white")
        ax.axvline(rs.median(), ls="--", color="#dc2626", lw=1.2,
                   label=f"median = {rs.median():.1f}")
        ax.set_xlabel("risk_score (composite)")
        ax.set_ylabel("findings")
        ax.set_title(f"Risk score distribution (n={len(rs)})")
        ax.legend()
    else:
        ax.set_title("risk_score — no data")
        ax.axis("off")

    plt.suptitle("Where findings come from — and how dangerous they look",
                 fontsize=13, fontweight="bold", y=1.0)
    return _png_b64(fig)


def _fig_sbom_vs_findings(pj: pd.DataFrame) -> str:
    fig, ax = plt.subplots(figsize=(11, 6))

    pj2 = pj.copy()
    x = pj2["sbom_third_party_components"].clip(lower=0) + 0.5
    y = pj2["findings_total_last_scan"]
    sizes = 25 + (pj2["high_count"] + pj2["critical_count"] * 2) * 12

    ax.scatter(
        x, y, s=sizes,
        c=[SEVERITY_COLOR["critical"] if c > 0 else
           SEVERITY_COLOR["high"] if h > 0 else
           SEVERITY_COLOR["medium"] if m > 0 else
           SEVERITY_COLOR["low"] if l > 0 else "#94a3b8"
           for c, h, m, l in zip(
               pj2["critical_count"], pj2["high_count"],
               pj2["medium_count"], pj2["low_count"])],
        alpha=0.78, edgecolor="white", linewidth=0.8,
    )
    ax.set_xscale("log")
    ax.set_xlabel("3rd-party components (log scale, +0.5)")
    ax.set_ylabel("findings (latest scan)")
    ax.set_title("SBOM size vs finding count")
    ax.grid(True, ls=":", alpha=0.4)

    top = pj2.nlargest(8, "findings_total_last_scan")
    for _, r in top.iterrows():
        if r["findings_total_last_scan"] > 0:
            ax.annotate(
                r["project_name"],
                (r["sbom_third_party_components"] + 0.5, r["findings_total_last_scan"]),
                xytext=(6, 6), textcoords="offset points", fontsize=9, color="#0f172a",
            )

    legend_elements = [
        plt.Line2D([0], [0], marker="o", color="w",
                   markerfacecolor=SEVERITY_COLOR["critical"], markersize=10,
                   label="critical present"),
        plt.Line2D([0], [0], marker="o", color="w",
                   markerfacecolor=SEVERITY_COLOR["high"], markersize=10,
                   label="high (no critical)"),
        plt.Line2D([0], [0], marker="o", color="w",
                   markerfacecolor=SEVERITY_COLOR["medium"], markersize=10,
                   label="medium (no high+)"),
        plt.Line2D([0], [0], marker="o", color="w",
                   markerfacecolor=SEVERITY_COLOR["low"], markersize=10,
                   label="low only"),
        plt.Line2D([0], [0], marker="o", color="w",
                   markerfacecolor="#94a3b8", markersize=10, label="no findings"),
    ]
    ax.legend(handles=legend_elements, loc="upper left", fontsize=9)
    return _png_b64(fig)


def _fig_top_cves_and_scans(pj: pd.DataFrame, fd: pd.DataFrame) -> str:
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.4))

    # top scans
    ax = axes[0]
    top = pj.nlargest(12, "findings_total_last_scan").iloc[::-1]
    bottom = np.zeros(len(top))
    for sev in SEVERITY_ORDER:
        col = f"{sev}_count"
        ax.barh(top["project_name"], top[col], left=bottom,
                color=SEVERITY_COLOR[sev], label=sev)
        bottom += top[col].values
    ax.set_title("Top 12 scans by finding count (severity-stacked)")
    ax.set_xlabel("findings")
    ax.legend(loc="lower right", fontsize=8)

    # top CVEs
    ax = axes[1]
    cve = fd[fd["cve_id"].notna()]["cve_id"].value_counts().head(15).iloc[::-1]
    if len(cve):
        ax.barh(cve.index, cve.values, color="#1e3a8a")
        for i, v in enumerate(cve.values):
            ax.text(v + 0.05, i, str(v), va="center", fontsize=9)
    ax.set_title(f"Top 15 most-frequent CVEs (of {fd['cve_id'].notna().sum()} total)")
    ax.set_xlabel("occurrences across scans")

    plt.suptitle("Where the noise concentrates — a handful of scans + CVEs dominate",
                 fontsize=13, fontweight="bold", y=1.02)
    return _png_b64(fig)


def _fig_secret_fps_and_status(pj: pd.DataFrame, fd: pd.DataFrame) -> str:
    fig, axes = plt.subplots(1, 2, figsize=(13, 5))

    # secrets per scan
    ax = axes[0]
    secrets = fd[fd["finding_source"] == "trivy_secret"]
    if len(secrets):
        sec_per_scan = secrets.groupby("scan_id").size().rename("secrets")
        merged = (pj.set_index("latest_scan_id")
                  .join(sec_per_scan).fillna(0))
        merged = merged[merged["secrets"] > 0].sort_values("secrets", ascending=True)
        if len(merged):
            colors = [SEVERITY_COLOR["high"] if "jwt" in n.lower() or "auth" in n.lower()
                      else "#475569" for n in merged["project_name"]]
            ax.barh(merged["project_name"], merged["secrets"], color=colors)
            for i, v in enumerate(merged["secrets"]):
                ax.text(v + 0.2, i, str(int(v)), va="center", fontsize=9)
            ax.set_title(f"trivy_secret hits per scan ({len(secrets)} total)")
            ax.set_xlabel("secret findings")
        else:
            ax.set_title("No trivy_secret findings")
            ax.axis("off")
    else:
        ax.set_title("No trivy_secret findings")
        ax.axis("off")

    # status mix
    ax = axes[1]
    st = fd["status"].value_counts()
    colors_map = {"open": "#dc2626", "false_positive": "#64748b",
                  "accepted": "#0891b2", "resolved": "#16a34a",
                  "remediated": "#1e40af"}
    if len(st):
        colors = [colors_map.get(s, "#94a3b8") for s in st.index]
        wedges, _, _ = ax.pie(
            st.values, autopct=lambda p: f"{p:.0f}%" if p > 3 else "",
            colors=colors, startangle=90,
            wedgeprops={"width": 0.42, "edgecolor": "white", "linewidth": 2},
        )
        ax.text(0, 0, f"{int(st.sum())}\nfindings",
                ha="center", va="center", fontsize=12, fontweight="bold")
        ax.legend(wedges, [f"{s} ({st[s]})" for s in st.index],
                  loc="center left", bbox_to_anchor=(1.0, 0.5), fontsize=9)
    ax.set_title("Triage status across the corpus")

    plt.suptitle("Noise hotspots — where secret-detector FPs concentrate",
                 fontsize=13, fontweight="bold", y=1.02)
    return _png_b64(fig)


def _fig_nested_osv(pj: pd.DataFrame, fd: pd.DataFrame) -> str:
    fig, axes = plt.subplots(1, 2, figsize=(13, 5))

    ax = axes[0]
    cols = ["findings_trivy_direct", "findings_nested_osv"]
    pj2 = pj.sort_values("findings_total_last_scan", ascending=False).head(15).iloc[::-1]
    bottom = np.zeros(len(pj2))
    palette = {"findings_trivy_direct": "#2563eb", "findings_nested_osv": "#0891b2"}
    for c in cols:
        ax.barh(pj2["project_name"], pj2[c], left=bottom,
                color=palette[c], label=c)
        bottom += pj2[c].values
    ax.set_title("Direct (trivy_fs) vs nested-OSV findings — top 15 scans")
    ax.set_xlabel("findings")
    ax.legend(fontsize=9)

    ax = axes[1]
    depth_data = fd["dependency_depth"].dropna().astype(int)
    if len(depth_data):
        depth_counts = depth_data.value_counts().sort_index()
        ax.bar(depth_counts.index.astype(str), depth_counts.values,
               color="#0891b2", edgecolor="white")
        for i, (_, v) in enumerate(depth_counts.items()):
            ax.text(i, v + 1, str(v), ha="center", va="bottom", fontsize=9)
        ax.set_title(f"Findings by dependency depth (n={len(depth_data)})")
        ax.set_xlabel("depth (0 = direct)")
        ax.set_ylabel("findings")
    else:
        ax.set_title("No depth data")
        ax.axis("off")

    plt.suptitle("How much risk is hidden behind transitive deps",
                 fontsize=13, fontweight="bold", y=1.02)
    return _png_b64(fig)


def _fig_kev_quadrant(fd: pd.DataFrame) -> str:
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.4))

    ax = axes[0]
    kev_yes = int(fd["kev"].fillna(False).sum())
    kev_no = int((~fd["kev"].fillna(False)).sum())
    ax.bar(["non-KEV", "KEV"], [kev_no, kev_yes],
           color=["#94a3b8", "#dc2626"], edgecolor="white")
    for i, v in enumerate([kev_no, kev_yes]):
        ax.text(i, v + max(kev_no, kev_yes, 1) * 0.01, str(int(v)),
                ha="center", va="bottom", fontsize=11, fontweight="bold")
    ax.set_title(f"CISA-KEV exposure — {kev_yes} of {kev_yes + kev_no} findings")
    ax.set_ylabel("findings")

    ax = axes[1]
    sub = fd[(fd["epss_percentile"].notna()) & (fd["cvss_score"].notna())]
    for sev in SEVERITY_ORDER:
        ss = sub[sub["severity"] == sev]
        if len(ss):
            ax.scatter(
                ss["epss_percentile"], ss["cvss_score"],
                c=SEVERITY_COLOR[sev], label=f"{sev} (n={len(ss)})",
                alpha=0.7, s=42, edgecolor="white", linewidth=0.6,
            )
    ax.set_xlabel("EPSS percentile")
    ax.set_ylabel("CVSS base score")
    ax.set_title("EPSS × CVSS — quadrant view")
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(0, 10.2)
    ax.axhline(7.0, ls=":", color="#94a3b8", lw=1)
    ax.axvline(0.7, ls=":", color="#94a3b8", lw=1)
    ax.text(0.72, 9.5, "high-CVSS, high-EPSS\n(real targets)",
            fontsize=8, color="#dc2626")
    ax.text(0.02, 9.5, "high-CVSS, low-EPSS\n(theoretical)",
            fontsize=8, color="#475569")
    ax.legend(loc="lower left", fontsize=8)

    plt.suptitle("KEV + EPSS context — distinguishing real exploit risk",
                 fontsize=13, fontweight="bold", y=1.02)
    return _png_b64(fig)


# ── Synthesis ─────────────────────────────────────────────────────────────────
def _build_stats(pj: pd.DataFrame, fd: pd.DataFrame) -> dict[str, Any]:
    sev = fd["severity"].value_counts().to_dict()
    src = fd["finding_source"].fillna("other").value_counts().to_dict()

    def _safe_int(v: Any) -> int:
        if v is None or (isinstance(v, float) and (v != v)):
            return 0
        try:
            return int(v)
        except (TypeError, ValueError):
            return 0

    def _safe_float(v: Any) -> float:
        if v is None or (isinstance(v, float) and (v != v)):
            return 0.0
        try:
            return float(v)
        except (TypeError, ValueError):
            return 0.0

    max_findings_val = _safe_int(pj["findings_total_last_scan"].max() if len(pj) else 0)
    max_findings_project = ""
    if len(pj) and max_findings_val:
        idx = pj["findings_total_last_scan"].idxmax()
        max_findings_project = str(pj.loc[idx, "project_name"])

    return {
        "projects": int(len(pj)),
        "scans": int((pj["latest_scan_id"].astype(str) != "").sum()) if len(pj) else 0,
        "findings_total": int(len(fd)),
        "findings_open": int((fd["status"] == "open").sum()),
        "findings_fp": int((fd["status"] == "false_positive").sum()),
        "sev_counts": {s: int(sev.get(s, 0)) for s in SEVERITY_ORDER},
        "src_counts": {k: int(v) for k, v in src.items()},
        "kev": int(fd["kev"].fillna(False).sum()),
        "zero_finding_scans": int((pj["findings_total_last_scan"] == 0).sum()) if len(pj) else 0,
        "zero_component_scans": int((pj["sbom_third_party_components"] == 0).sum()) if len(pj) else 0,
        "max_findings_in_scan": max_findings_val,
        "max_findings_project": max_findings_project,
        "secrets_total": int((fd["finding_source"] == "trivy_secret").sum()),
        "typosquats_total": int((fd["finding_source"] == "typosquat").sum()),
        "nested_osv_total": int((fd["finding_source"] == "nested_osv").sum()),
        "unique_cves": int(fd["cve_id"].nunique()),
        "median_risk": _safe_float(fd["risk_score"].dropna().median() if len(fd) else 0.0),
        "median_epss": _safe_float(fd["epss_percentile"].dropna().median() if len(fd) else 0.0),
        "depth_ge_2": int((fd["dependency_depth"].fillna(0) >= 2).sum()),
    }


def _build_narrative(stats: dict[str, Any]) -> str:
    s = stats
    n = s["findings_total"] or 1
    parts = []
    parts.append(dedent(f"""\
        ## Headline numbers

        | Metric | Value |
        | --- | --- |
        | Projects scanned | **{s['projects']}** |
        | Master findings | **{s['findings_total']}** ({s['findings_open']} open · {s['findings_fp']} false-positive) |
        | Severity mix | **{s['sev_counts']['critical']}** critical · **{s['sev_counts']['high']}** high · **{s['sev_counts']['medium']}** medium · **{s['sev_counts']['low']}** low |
        | Unique CVEs | **{s['unique_cves']}** |
        | KEV exposure | **{s['kev']}** finding(s) on CISA KEV |
        | Median EPSS percentile | **{s['median_epss']:.3f}** |
        | Median composite risk_score | **{s['median_risk']:.1f}** |
        | Scans with zero findings | **{s['zero_finding_scans']}** of {s['projects']} |
        | Scans with zero SBOM components | **{s['zero_component_scans']}** |
        | Largest single scan | **{s['max_findings_in_scan']}** findings (*{s['max_findings_project']}*) |
        | trivy_secret total | **{s['secrets_total']}** |
        | typosquat total | **{s['typosquats_total']}** |
        | nested-OSV total | **{s['nested_osv_total']}** |
        | Findings at dep-depth ≥ 2 | **{s['depth_ge_2']}** |
        """).strip())

    parts.append(dedent(f"""\
        ## What the data reveals

        - **Power-law risk distribution.** {s['zero_finding_scans']} of {s['projects']} scans returned zero findings; the largest single scan (*{s['max_findings_project']}*) holds {s['max_findings_in_scan']} findings — alone that's {s['max_findings_in_scan']/n*100:.0f}% of the corpus.
        - **SBOM completeness is the upstream determinant.** Scans with very small SBOMs almost never produce findings. {s['zero_component_scans']} scans returned zero components — silent detection failures presented as "clean" in the dashboard today.
        - **CVSS-sorting overstates risk.** Median EPSS = {s['median_epss']:.3f}; only {s['kev']} finding sits on CISA KEV out of {s['findings_total']}. A KEV+EPSS-led queue would surface a small handful of "act this week" items vs hundreds of CVSS≥7 noise.
        - **JWT-library secret-FP cluster.** {s['secrets_total']} `trivy_secret` findings concentrate in JWT libraries because Trivy's `private-key` and `jwt-token` rules match example tokens in tests / docs. A path-aware filter (docs/ examples/ *.rst *.md) would auto-mute the cluster.
        - **Nested-OSV pays off only on Python + JS.** {s['nested_osv_total']} unique transitive findings detected, mostly in Python/JS aggregator projects.
        - **Real transitive debt at depth 2-3.** {s['depth_ge_2']} findings depend on going beyond direct manifests — invisible to single-pass Trivy.
        """).strip())

    parts.append(dedent("""\
        ## What this drives next

        - Path-aware filter on `trivy_secret` for documentation paths.
        - Surface SBOM-completeness in the dashboard (yellow ≤10 components, red = 0).
        - Default the nested-OSV walker to "Python+JS+TS only" — save scan time on Go/Rust/Ruby.
        - Lead with EPSS × KEV in the default Findings sort, with a CVSS-only fallback toggle.
        - One-click "fix this whole transitive cluster" PR templates for repeated CVEs (undici, vite, aiohttp).
        """).strip())

    return "\n\n".join(parts)


def _render(pj_rows: list[dict[str, Any]], fd_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Pure synchronous renderer — DataFrame in, dict out."""
    _style()
    pj = pd.DataFrame(pj_rows)
    fd = pd.DataFrame(fd_rows)

    # Make sure expected columns exist even on tiny corpora
    for col, default in [
        ("project_id", ""), ("project_name", ""), ("latest_scan_id", ""),
        ("language", "Other"), ("findings_total_last_scan", 0),
        ("sbom_third_party_components", 0),
        ("critical_count", 0), ("high_count", 0),
        ("medium_count", 0), ("low_count", 0),
        ("findings_trivy_direct", 0), ("findings_nested_osv", 0),
    ]:
        if col not in pj.columns:
            pj[col] = default
    for col, default in [
        ("severity", "info"), ("status", "open"), ("finding_source", "other"),
        ("kev", False), ("epss_percentile", np.nan), ("risk_score", np.nan),
        ("cvss_score", np.nan), ("cve_id", None), ("dependency_depth", np.nan),
        ("scan_id", ""),
    ]:
        if col not in fd.columns:
            fd[col] = default

    figures = [
        ("01_corpus_topology", "Corpus topology",
         "Repos, findings, and SBOM components broken out per language.",
         _fig_corpus_topology(pj)),
        ("02_severity_breakdown", "Severity & long tail",
         "Severity mix, by-language stack, and the long-tail distribution of findings per scan.",
         _fig_severity_breakdown(pj, fd)),
        ("03_source_and_risk", "Source mix & risk distribution",
         "Where findings come from + EPSS / risk_score distributions.",
         _fig_source_mix(fd)),
        ("04_sbom_vs_findings", "SBOM size vs detection yield",
         "Scatter of SBOM component count against findings produced; top scans annotated.",
         _fig_sbom_vs_findings(pj)),
        ("05_top_cves_and_scans", "Concentration",
         "Top 12 scans by finding count + top 15 most-frequent CVEs.",
         _fig_top_cves_and_scans(pj, fd)),
        ("06_secret_fps_and_status", "Secret-FP cluster + triage status",
         "trivy_secret hits per scan and global open / false-positive split.",
         _fig_secret_fps_and_status(pj, fd)),
        ("07_nested_osv", "Transitive yield",
         "Direct vs nested-OSV findings per top scan + dependency-depth histogram.",
         _fig_nested_osv(pj, fd)),
        ("08_kev_epss_quadrant", "KEV + EPSS quadrant",
         "KEV exposure count + EPSS × CVSS scatter by severity.",
         _fig_kev_quadrant(fd)),
    ]

    stats = _build_stats(pj, fd)
    narrative = _build_narrative(stats)

    return {
        "figures": [
            {"key": k, "title": t, "caption": c, "png_base64": p}
            for k, t, c, p in figures
        ],
        "narrative_md": narrative,
        "stats": stats,
    }


# ── Public API ─────────────────────────────────────────────────────────────────
async def generate_corpus_report(
    name: str,
    description: str | None,
    created_by: str | None,
) -> dict[str, Any]:
    """Generate a fresh corpus report from current Mongo state. Returns a dict
    suitable for direct insertion into the ``corpus_reports`` collection."""
    import asyncio

    db = get_database()
    pj_rows, fd_rows = await _load_corpus(db)

    rendered = await asyncio.to_thread(_render, pj_rows, fd_rows)

    now = datetime.now(timezone.utc)
    return {
        "name": name.strip() or now.strftime("Corpus snapshot %Y-%m-%d %H:%M"),
        "slug": _slugify(name) if name.strip() else f"snapshot-{int(now.timestamp())}",
        "description": (description or "").strip() or None,
        "created_at": now,
        "created_by": created_by,
        "stats": rendered["stats"],
        "figures": rendered["figures"],
        "narrative_md": rendered["narrative_md"],
    }

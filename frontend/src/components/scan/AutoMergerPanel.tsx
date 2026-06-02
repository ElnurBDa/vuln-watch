import { Link } from "react-router-dom";

import type { AutoMergerHistory, AutoMergerPr } from "../../api/projects";

const ACTION_LABEL: Record<string, string> = {
  "finding.auto_merge_agent_merged": "auto-merged",
  "finding.auto_merge_agent_failed": "merge failed",
  "finding.auto_merge_agent_skipped": "skipped",
  "finding.auto_merge_agent_closed_conflict": "closed (conflict)",
  "finding.auto_merged": "auto-merged (CI-gate)",
  "finding.auto_merge_blocked": "blocked",
  "finding.auto_merge_failed": "merge failed",
  "finding.pr_merged": "merged",
  "finding.pr_merged_externally": "merged externally",
  "finding.pr_closed_without_merge": "closed",
};

const ACTION_COLOR: Record<string, { bg: string; fg: string; border: string }> = {
  merged: { bg: "#0f2a14", fg: "#86efac", border: "#22c55e55" },
  failed: { bg: "#2a0f0f", fg: "#fca5a5", border: "#ef444455" },
  skipped: { bg: "#2a1f08", fg: "#fbbf24", border: "#f59e0b55" },
  external: { bg: "#0f1f2a", fg: "#7dd3fc", border: "#0ea5e955" },
  default: { bg: "#18181f", fg: "var(--muted)", border: "#3f3f46" },
};

function actionColor(action: string) {
  if (action.includes("merged") && !action.includes("external")) return ACTION_COLOR.merged;
  if (action.includes("external")) return ACTION_COLOR.external;
  if (action.includes("failed") || action.includes("blocked") || action.includes("conflict"))
    return ACTION_COLOR.failed;
  if (action.includes("skipped") || action.includes("closed")) return ACTION_COLOR.skipped;
  return ACTION_COLOR.default;
}

function sevColor(sev: string | null | undefined): string {
  switch ((sev || "").toLowerCase()) {
    case "critical":
      return "#dc2626";
    case "high":
      return "#ea580c";
    case "medium":
      return "#eab308";
    case "low":
      return "#0891b2";
    default:
      return "var(--muted)";
  }
}

function PrRow({ pr }: { pr: AutoMergerPr }) {
  return (
    <tr style={{ borderTop: "1px solid #1f1f26" }}>
      <td style={{ padding: "6px 10px" }}>
        {pr.pr_url ? (
          <a href={pr.pr_url} target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>
            #{pr.pr_number ?? "?"}
          </a>
        ) : (
          "—"
        )}
      </td>
      <td className="mono" style={{ padding: "6px 10px", fontSize: 12 }}>
        {pr.cve_id ?? "—"}
      </td>
      <td style={{ padding: "6px 10px" }}>{pr.package_name ?? "—"}</td>
      <td style={{ padding: "6px 10px", color: sevColor(pr.severity) }}>{pr.severity ?? "—"}</td>
      <td style={{ padding: "6px 10px" }}>
        {pr.package_target_version ? (
          <span className="mono" style={{ fontSize: 12 }}>
            → {pr.package_target_version}
          </span>
        ) : (
          "—"
        )}
      </td>
      <td style={{ padding: "6px 10px", fontSize: 12, color: "var(--muted)" }}>
        {pr.pr_merged
          ? pr.pr_merged_externally
            ? "merged (external)"
            : pr.pr_auto_merged_at
              ? "auto-merged"
              : "merged"
          : pr.pr_state === "closed"
            ? pr.pr_closed_without_merge
              ? "closed (no merge)"
              : "closed"
            : pr.pr_ci_status
              ? `open · CI ${pr.pr_ci_status}`
              : "open"}
      </td>
      <td style={{ padding: "6px 10px", fontSize: 11, color: "var(--muted)", whiteSpace: "nowrap" }}>
        {pr.pr_merged_at
          ? new Date(pr.pr_merged_at).toLocaleString()
          : pr.pr_auto_merged_at
            ? new Date(pr.pr_auto_merged_at).toLocaleString()
            : "—"}
      </td>
      <td style={{ padding: "6px 10px" }}>
        <Link to={`/findings/${pr.finding_id}`} style={{ fontSize: 12 }}>
          detail
        </Link>
      </td>
    </tr>
  );
}

function PrTable({ prs, title }: { prs: AutoMergerPr[]; title: string }) {
  if (prs.length === 0) {
    return (
      <div style={{ marginBottom: "1rem" }}>
        <h4 style={{ fontSize: 13, color: "var(--muted)", margin: "0 0 0.3rem" }}>{title}</h4>
        <p style={{ fontSize: 12, color: "var(--muted)", margin: 0 }}>None.</p>
      </div>
    );
  }
  return (
    <div style={{ marginBottom: "1rem", overflowX: "auto" }}>
      <h4 style={{ fontSize: 13, color: "var(--muted)", margin: "0 0 0.3rem" }}>
        {title} ({prs.length})
      </h4>
      <table style={{ width: "100%", fontSize: 13, borderCollapse: "collapse", border: "1px solid #27272f", borderRadius: 6 }}>
        <thead>
          <tr style={{ background: "#18181f" }}>
            <th style={th}>PR</th>
            <th style={th}>CVE</th>
            <th style={th}>Package</th>
            <th style={th}>Severity</th>
            <th style={th}>Target</th>
            <th style={th}>Outcome</th>
            <th style={th}>When</th>
            <th style={th}></th>
          </tr>
        </thead>
        <tbody>
          {prs.map((pr) => (
            <PrRow key={pr.finding_id} pr={pr} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

const th = {
  textAlign: "left" as const,
  padding: "6px 10px",
  color: "var(--muted)",
  fontSize: 11,
  textTransform: "uppercase" as const,
  letterSpacing: 0.5,
  fontWeight: 600,
};

function Badge({
  on,
  label,
}: {
  on: boolean;
  label: string;
}) {
  return (
    <span
      style={{
        display: "inline-block",
        padding: "3px 10px",
        fontSize: 11,
        fontWeight: 600,
        borderRadius: 999,
        background: on ? "#0f2a14" : "#2a0f0f",
        color: on ? "#86efac" : "#fca5a5",
        border: `1px solid ${on ? "#22c55e55" : "#ef444455"}`,
      }}
    >
      {label}: {on ? "ON" : "OFF"}
    </span>
  );
}

function Counter({ label, value, highlight }: { label: string; value: number; highlight?: boolean }) {
  return (
    <div
      style={{
        flex: "1 1 110px",
        padding: "0.55rem 0.75rem",
        borderRadius: 8,
        border: `1px solid ${highlight && value > 0 ? "#22c55e55" : "#27272f"}`,
        background: highlight && value > 0 ? "#0a1a0a" : "#111118",
      }}
    >
      <div style={{ fontSize: 10, color: "var(--muted)", textTransform: "uppercase", letterSpacing: 0.5 }}>
        {label}
      </div>
      <div
        style={{
          fontSize: 20,
          fontWeight: 600,
          marginTop: 2,
          color: highlight && value > 0 ? "#86efac" : "var(--fg)",
        }}
      >
        {value}
      </div>
    </div>
  );
}

export function AutoMergerPanel({ history }: { history: AutoMergerHistory }) {
  return (
    <section
      style={{
        marginTop: "1.5rem",
        padding: "1rem 1.1rem",
        borderRadius: 10,
        border: "1px solid #27272f",
        background: "#0e0e13",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap", marginBottom: "0.75rem" }}>
        <h2 style={{ margin: 0, fontSize: 16 }}>Auto-Merger agent</h2>
        <Badge on={history.auto_merge_enabled} label="CI-gate merge" />
        <Badge on={history.auto_merge_agent_enabled} label="Agent cron" />
        <span className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
          method: {history.merge_method}
        </span>
      </div>
      <p style={{ color: "var(--muted)", fontSize: 12, margin: "0 0 0.8rem" }}>
        Everything the auto-merger has done on this project. Merged PRs close co-located CVEs via
        same-package consolidation — check the <strong>Target</strong> column for the version VulnWatch
        bumped to.
      </p>

      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginBottom: "1rem" }}>
        <Counter label="Merged" value={history.totals.merged ?? 0} highlight />
        <Counter label="Open" value={history.totals.open ?? 0} />
        <Counter label="Closed (conflict)" value={history.totals.closed_for_conflict ?? 0} />
        <Counter label="Merge failed" value={history.totals.merge_failed ?? 0} />
      </div>

      <PrTable prs={history.merged_prs} title="Merged PRs" />
      <PrTable prs={history.open_prs} title="Open PRs" />

      {history.recent_events.length > 0 && (
        <details style={{ marginTop: "1rem" }}>
          <summary style={{ cursor: "pointer", fontSize: 12, color: "var(--muted)" }}>
            Recent events ({history.recent_events.length})
          </summary>
          <ul
            style={{
              listStyle: "none",
              margin: "0.5rem 0 0",
              fontSize: 12,
              lineHeight: 1.6,
              maxHeight: 280,
              overflow: "auto",
              border: "1px solid #1f1f26",
              borderRadius: 6,
              padding: "0.5rem 0.75rem",
            }}
          >
            {history.recent_events.map((ev, i) => {
              const c = actionColor(ev.action);
              return (
                <li key={i} style={{ borderBottom: "1px solid #1f1f26", padding: "4px 0" }}>
                  <span
                    style={{
                      display: "inline-block",
                      padding: "1px 6px",
                      borderRadius: 999,
                      background: c.bg,
                      color: c.fg,
                      border: `1px solid ${c.border}`,
                      fontSize: 10,
                      fontWeight: 600,
                      marginRight: 8,
                    }}
                  >
                    {ACTION_LABEL[ev.action] ?? ev.action.replace("finding.", "")}
                  </span>
                  <span className="mono" style={{ color: "var(--muted)", fontSize: 11 }}>
                    {new Date(ev.ts).toLocaleString()}
                  </span>
                  {ev.pr_url && (
                    <>
                      {" · "}
                      <a href={ev.pr_url} target="_blank" rel="noreferrer">
                        {ev.pr_url.split("/").pop()}
                      </a>
                    </>
                  )}
                  {ev.finding_id && (
                    <>
                      {" · "}
                      <Link to={`/findings/${ev.finding_id}`} style={{ fontSize: 11 }}>
                        finding
                      </Link>
                    </>
                  )}
                  {ev.reason && <span style={{ color: "var(--muted)" }}> — {ev.reason}</span>}
                  {typeof ev.siblings_remediated === "number" && ev.siblings_remediated > 0 && (
                    <span style={{ color: "#86efac" }}> · +{ev.siblings_remediated} siblings</span>
                  )}
                </li>
              );
            })}
          </ul>
        </details>
      )}
    </section>
  );
}

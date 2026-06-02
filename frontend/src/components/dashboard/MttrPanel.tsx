import { useEffect, useState, type CSSProperties } from "react";

import { fetchDashboardMttr, type DashboardMttr } from "../../api/dashboard";

const SEV_COLOUR: Record<string, string> = {
  critical: "#ff5577",
  high: "#ff8844",
  medium: "#ffd166",
  low: "#5ae8b5",
  info: "#7c7c87",
};

function formatDuration(seconds: number | null | undefined): string {
  if (seconds == null) return "—";
  if (seconds < 60) return `${seconds.toFixed(0)}s`;
  if (seconds < 3600) return `${(seconds / 60).toFixed(1)}m`;
  if (seconds < 86400) return `${(seconds / 3600).toFixed(1)}h`;
  return `${(seconds / 86400).toFixed(1)}d`;
}

export function MttrPanel({ projectId }: { projectId?: string }) {
  const [data, setData] = useState<DashboardMttr | null>(null);
  const [days, setDays] = useState<number>(90);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const d = await fetchDashboardMttr(days, projectId);
        if (!cancelled) setData(d);
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load MTTR");
      }
    })();
    return () => { cancelled = true; };
  }, [days, projectId]);

  if (error) return <p style={{ color: "var(--critical)" }}>{error}</p>;
  if (!data) return <p style={{ color: "var(--muted)" }}>Loading…</p>;

  return (
    <section style={{ padding: "1rem", background: "#111118", border: "1px solid #27272f", borderRadius: 8 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
        <h2 style={{ fontSize: 16, margin: 0 }}>Mean Time To Remediate (MTTR)</h2>
        <select
          value={days}
          onChange={(e) => setDays(Number(e.target.value))}
          style={{ padding: "0.3rem 0.5rem", borderRadius: 6, border: "1px solid #3f3f46", background: "#0a0a0f", color: "var(--fg)", fontSize: 12 }}
        >
          <option value={30}>last 30 days</option>
          <option value={90}>last 90 days</option>
          <option value={180}>last 6 months</option>
          <option value={365}>last year</option>
        </select>
      </div>

      <div style={{ marginTop: "0.75rem", display: "flex", gap: "1.5rem", flexWrap: "wrap" }}>
        <Stat label="Overall mean" value={formatDuration(data.overall_mean_seconds)} sub={`${data.overall_sample_size} findings`} />
        <Stat label="Overall median" value={formatDuration(data.overall_median_seconds)} />
      </div>

      <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13, marginTop: "1rem" }}>
        <thead>
          <tr style={{ textAlign: "left", color: "var(--muted)", borderBottom: "1px solid #27272f" }}>
            <th style={th}>Severity</th>
            <th style={th}>n</th>
            <th style={th}>Mean</th>
            <th style={th}>Median</th>
            <th style={th}>p95</th>
          </tr>
        </thead>
        <tbody>
          {data.by_severity.map((b) => (
            <tr key={b.severity} style={{ borderBottom: "1px solid #1f1f26" }}>
              <td style={td}>
                <span style={{ color: SEV_COLOUR[b.severity] ?? "var(--fg)", fontWeight: 600, textTransform: "capitalize" }}>
                  {b.severity}
                </span>
              </td>
              <td style={td}>{b.sample_size}</td>
              <td style={td}>{formatDuration(b.mean_seconds)}</td>
              <td style={td}>{formatDuration(b.median_seconds)}</td>
              <td style={td}>{formatDuration(b.p95_seconds)}</td>
            </tr>
          ))}
        </tbody>
      </table>

      {data.overall_sample_size === 0 && (
        <p style={{ fontSize: 12, color: "var(--muted)", marginTop: 8 }}>
          No findings remediated in this window. Numbers will populate as PRs land.
        </p>
      )}
    </section>
  );
}

function Stat({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div>
      <div style={{ fontSize: 11, color: "var(--muted)" }}>{label}</div>
      <div style={{ fontSize: 22, fontWeight: 700 }}>{value}</div>
      {sub ? <div style={{ fontSize: 11, color: "var(--muted)" }}>{sub}</div> : null}
    </div>
  );
}

const th: CSSProperties = { padding: "0.4rem 0.5rem", fontWeight: 500 };
const td: CSSProperties = { padding: "0.5rem", verticalAlign: "middle" };

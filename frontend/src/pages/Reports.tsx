import { useEffect, useState, type CSSProperties } from "react";

import {
  liveReportHtmlUrl,
  listPersistedReports,
  openReportInNewTab,
  persistedReportHtmlUrl,
  type ExecutiveReportSummary,
  type ReportPeriod,
} from "../api/reports";

export function Reports() {
  const [items, setItems] = useState<ExecutiveReportSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function reload() {
    setLoading(true);
    setError(null);
    try {
      setItems(await listPersistedReports(50));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load reports");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void reload(); }, []);

  async function openLive(period: ReportPeriod) {
    try {
      await openReportInNewTab(liveReportHtmlUrl(period));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to open report");
    }
  }

  async function openStored(id: string) {
    try {
      await openReportInNewTab(persistedReportHtmlUrl(id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to open report");
    }
  }

  return (
    <div>
      <h1 style={{ marginTop: 0 }}>Executive reports</h1>
      <p style={{ color: "var(--muted)", fontSize: 14, maxWidth: 720, marginTop: "-0.25rem" }}>
        Print-friendly weekly and monthly digest. The cron generates the workspace-
        wide report on Mondays at 09:00 UTC (and on the 1st of each month for the
        monthly variant). Generate a fresh one on demand below — open in a new tab
        and use the browser's "Save as PDF" to archive.
      </p>

      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: "1rem" }}>
        <button type="button" onClick={() => void openLive("weekly")} style={btn}>
          📄 Generate weekly now
        </button>
        <button type="button" onClick={() => void openLive("monthly")} style={btn}>
          📄 Generate monthly now
        </button>
      </div>

      {error && <p style={{ color: "var(--critical)", fontSize: 13 }}>{error}</p>}

      <h2 style={{ fontSize: 18, marginTop: "2rem" }}>Past reports</h2>
      {loading ? (
        <p style={{ color: "var(--muted)" }}>Loading…</p>
      ) : items.length === 0 ? (
        <p style={{ color: "var(--muted)", fontSize: 13 }}>
          No persisted reports yet — the first weekly report runs Monday 09:00 UTC,
          or click "Generate weekly now" to render one immediately.
        </p>
      ) : (
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
          <thead>
            <tr style={{ textAlign: "left", color: "var(--muted)", borderBottom: "1px solid #27272f" }}>
              <th style={th}>Generated</th>
              <th style={th}>Period</th>
              <th style={th}>Headline</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {items.map((r) => (
              <tr key={r.id} style={{ borderBottom: "1px solid #1f1f26" }}>
                <td style={td}>{new Date(r.generated_at).toLocaleString()}</td>
                <td style={td}>{r.period}</td>
                <td style={td}>{r.headline}</td>
                <td style={td}>
                  <button type="button" onClick={() => void openStored(r.id)} style={btn}>
                    Open
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

const th: CSSProperties = { padding: "0.4rem 0.5rem", fontWeight: 500 };
const td: CSSProperties = { padding: "0.5rem", verticalAlign: "middle" };
const btn: CSSProperties = {
  padding: "0.4rem 0.85rem",
  borderRadius: 6,
  border: "1px solid #3f3f46",
  background: "#0a0a0f",
  color: "var(--fg)",
  fontSize: 13,
  cursor: "pointer",
};

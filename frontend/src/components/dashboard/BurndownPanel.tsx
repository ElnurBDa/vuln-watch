import { useEffect, useState } from "react";

import { fetchDashboardBurndown, type BurndownPoint, type DashboardBurndown } from "../../api/dashboard";

const SEV_ORDER: Array<"critical" | "high" | "medium" | "low" | "info"> = [
  "critical", "high", "medium", "low", "info",
];

const SEV_COLOUR: Record<string, string> = {
  critical: "#ff5577",
  high: "#ff8844",
  medium: "#ffd166",
  low: "#5ae8b5",
  info: "#7c7c87",
};

export function BurndownPanel({ projectId }: { projectId?: string }) {
  const [data, setData] = useState<DashboardBurndown | null>(null);
  const [days, setDays] = useState<number>(30);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const d = await fetchDashboardBurndown(days, projectId);
        if (!cancelled) setData(d);
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load burn-down");
      }
    })();
    return () => { cancelled = true; };
  }, [days, projectId]);

  if (error) return <p style={{ color: "var(--critical)" }}>{error}</p>;
  if (!data) return <p style={{ color: "var(--muted)" }}>Loading…</p>;

  const max = Math.max(
    1,
    ...data.points.map((p) => p.critical + p.high + p.medium + p.low + p.info),
  );

  return (
    <section style={{ padding: "1rem", background: "#111118", border: "1px solid #27272f", borderRadius: 8 }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "baseline" }}>
        <h2 style={{ fontSize: 16, margin: 0 }}>Open-finding burn-down</h2>
        <select
          value={days}
          onChange={(e) => setDays(Number(e.target.value))}
          style={{ padding: "0.3rem 0.5rem", borderRadius: 6, border: "1px solid #3f3f46", background: "#0a0a0f", color: "var(--fg)", fontSize: 12 }}
        >
          <option value={14}>last 14 days</option>
          <option value={30}>last 30 days</option>
          <option value={60}>last 60 days</option>
          <option value={90}>last 90 days</option>
        </select>
      </div>
      <p style={{ fontSize: 12, color: "var(--muted)", margin: "4px 0 0.75rem" }}>
        Each bar is one day. Stack height = open findings on that day; segments split by severity (critical at the bottom).
      </p>

      <div style={{ display: "flex", alignItems: "flex-end", gap: 2, height: 160 }}>
        {data.points.map((p) => (
          <DayBar key={p.date} point={p} max={max} />
        ))}
      </div>

      <div style={{ display: "flex", gap: "1rem", flexWrap: "wrap", marginTop: 8, fontSize: 11 }}>
        {SEV_ORDER.map((sev) => (
          <span key={sev} style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
            <span style={{ width: 10, height: 10, background: SEV_COLOUR[sev], display: "inline-block", borderRadius: 2 }} />
            <span style={{ color: "var(--muted)", textTransform: "capitalize" }}>{sev}</span>
          </span>
        ))}
      </div>

      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 10, color: "var(--muted)", marginTop: 4 }}>
        <span>{data.points[0]?.date ?? ""}</span>
        <span>{data.points[data.points.length - 1]?.date ?? ""}</span>
      </div>
    </section>
  );
}

function DayBar({ point, max }: { point: BurndownPoint; max: number }) {
  const total = point.critical + point.high + point.medium + point.low + point.info;
  const pct = (n: number) => `${(n / max) * 100}%`;
  const tooltip =
    `${point.date}\n` +
    SEV_ORDER.map((sev) => `${sev}: ${point[sev]}`).join("\n") +
    `\ntotal: ${total}`;
  return (
    <div
      title={tooltip}
      style={{
        flex: 1,
        minWidth: 4,
        // ↓ critical for percentage-height children to render: without
        //   explicit height the column collapses to its content (0).
        alignSelf: "stretch",
        height: "100%",
        display: "flex",
        flexDirection: "column-reverse",
        background: "#0a0a0f",
        borderRadius: 2,
        overflow: "hidden",
      }}
    >
      {total === 0 ? null : SEV_ORDER.map((sev) => (
        <div
          key={sev}
          style={{
            height: pct(point[sev]),
            background: SEV_COLOUR[sev],
          }}
        />
      ))}
    </div>
  );
}

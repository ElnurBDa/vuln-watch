import { type CSSProperties, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import {
  fetchDashboardRecent,
  fetchDashboardStats,
  type DashboardRecentItem,
  type DashboardStats,
} from "../api/dashboard";
import { type HealthResponse, getHealth } from "../api/client";
import { Badge } from "../components/ui/Badge";
import { BurndownPanel } from "../components/dashboard/BurndownPanel";
import { MttrPanel } from "../components/dashboard/MttrPanel";
import { FindingStatusBadge } from "../components/ui/FindingStatusBadge";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { Term } from "../components/ui/Term";
import {
  CHART_FINDING_STATUS,
  CHART_SEVERITY,
  formatFindingStatusLabel,
  formatSeverityLabel,
} from "../theme/severityStatus";

/** Recharts SVG text defaults to black — never rely on implicit fill. */
const TICK = { fill: "#e4e4e7", fontSize: 12, fontFamily: "Inter, system-ui, sans-serif" } as const;

const TOOLTIP_PROPS = {
  contentStyle: {
    background: "#18181b",
    border: "1px solid #3f3f46",
    borderRadius: 8,
    color: "#f4f4f5",
  },
  labelStyle: { color: "#e4e4e7", fontWeight: 600 },
  itemStyle: { color: "#e4e4e7" },
  cursor: { fill: "rgba(255,255,255,0.06)" },
} as const;

/** Recharts + flex layouts: parent needs minWidth + framed panel so SVG is not 0×0. */
const CHART_PANEL: CSSProperties = {
  minWidth: 280,
  width: "100%",
  background: "#111118",
  border: "1px solid #3f3f46",
  borderRadius: 10,
  padding: "4px 4px 8px",
};

type ChartDatum = { name: string; value: number };

function chartDataFromCounts(rec: Record<string, number>): ChartDatum[] {
  return Object.entries(rec)
    .filter(([, v]) => v > 0)
    .map(([name, value]) => ({ name, value }));
}

/** Recharts default legend can inherit bad colors in SVG/flex; render HTML with explicit fg. */
function ChartLegendRows(props: {
  payload?: ReadonlyArray<{ value?: string; color?: string }>;
  formatLabel: (raw: string) => string;
}) {
  const { payload, formatLabel } = props;
  if (!payload?.length) return null;
  return (
    <ul
      style={{
        listStyle: "none",
        padding: "12px 8px 0",
        margin: 0,
        display: "flex",
        flexWrap: "wrap",
        gap: "10px 14px",
        justifyContent: "center",
        color: "#e4e4e7",
        fontSize: 12,
        fontFamily: "Inter, system-ui, sans-serif",
      }}
    >
      {payload.map((entry, i) => (
        <li key={`${String(entry.value)}-${i}`} style={{ display: "flex", alignItems: "center", gap: 6 }}>
          <span
            style={{
              width: 10,
              height: 10,
              borderRadius: 999,
              background: entry.color ?? "#71717a",
              flexShrink: 0,
            }}
          />
          <span>{formatLabel(String(entry.value ?? ""))}</span>
        </li>
      ))}
    </ul>
  );
}

export function Dashboard() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [recent, setRecent] = useState<DashboardRecentItem[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      setError(null);
      try {
        const [h, st, rec] = await Promise.all([
          getHealth(),
          fetchDashboardStats(),
          fetchDashboardRecent(8),
        ]);
        if (!cancelled) {
          setHealth(h);
          setStats(st);
          setRecent(rec.items);
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load dashboard");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const severityData: ChartDatum[] | null = stats ? chartDataFromCounts(stats.severity) : null;
  const statusData: ChartDatum[] | null = stats ? chartDataFromCounts(stats.status) : null;

  return (
    <div style={{ color: "var(--fg)" }}>
      <h1 style={{ marginTop: 0 }}>Dashboard</h1>
      <p style={{ color: "#c4c4cc", fontSize: 14, maxWidth: 720, marginTop: "-0.25rem" }}>
        Overview of findings, infrastructure health, and the most recent vulnerability rows.
      </p>

      {error && <p style={{ color: "var(--critical)" }}>{error}</p>}

      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center", marginBottom: "1.5rem" }}>
        <span style={{ color: "#c4c4cc", fontSize: 14 }}>API</span>
        {health && (
          <>
            <Badge variant={health.status === "ok" ? "ok" : health.status === "degraded" ? "warning" : "critical"}>
              {health.status}
            </Badge>
            <Badge variant={health.mongo ? "ok" : "critical"}>mongo</Badge>
            <Badge variant={health.redis ? "ok" : "critical"}>redis</Badge>
          </>
        )}
      </div>

      {stats && (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))",
            gap: "1rem",
            marginBottom: "1.5rem",
          }}
        >
          <StatCard label="Findings" value={stats.total_findings} />
          <StatCard label="Open" value={stats.open_findings} />
          <StatCard label="Projects" value={stats.projects_count} />
          <StatCard label="Scans" value={stats.scans_count} />
        </div>
      )}

      {stats?.triage_sla && <SlaPanel sla={stats.triage_sla} />}

      <section style={{ marginBottom: "2rem" }}>
        <h2 style={{ fontSize: 18, color: "#fafafa" }}>Recent findings</h2>
        {recent.length === 0 ? (
          <p style={{ color: "#c4c4cc" }}>
            No findings in the database yet. Add a project, run a scan, then check back—or open the{" "}
            <Link to="/findings" style={{ color: "#22d3ee" }}>
              Findings
            </Link>{" "}
            page after scans complete.
          </p>
        ) : (
          <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8 }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14, color: "#e4e4e7" }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.65rem", color: "#fafafa", fontWeight: 600 }}>CVE</th>
                  <th style={{ padding: "0.65rem", color: "#fafafa", fontWeight: 600 }}>Severity</th>
                  <th style={{ padding: "0.65rem", color: "#fafafa", fontWeight: 600 }}>Status</th>
                  <th style={{ padding: "0.65rem", color: "#fafafa", fontWeight: 600 }}>First seen</th>
                  <th style={{ padding: "0.65rem" }} />
                </tr>
              </thead>
              <tbody>
                {recent.map((r) => (
                  <tr key={r.id} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td className="mono" style={{ padding: "0.65rem" }}>
                      {r.cve_id ?? "—"}
                    </td>
                    <td style={{ padding: "0.65rem" }}>
                      <SeverityBadge severity={r.severity} />
                    </td>
                    <td style={{ padding: "0.65rem" }}>
                      <FindingStatusBadge status={r.status} />
                    </td>
                    <td style={{ padding: "0.65rem", color: "#a1a1aa", fontSize: 13 }} title={r.created_at ?? ""}>
                      {formatRelativeTimestamp(r.created_at)}
                    </td>
                    <td style={{ padding: "0.65rem" }}>
                      <Link to={`/findings/${r.id}`} style={{ color: "#22d3ee", fontWeight: 600 }}>
                        Open
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {stats && (
        <section style={{ marginBottom: "2rem" }}>
          <h2 style={{ fontSize: 18, color: "#fafafa" }}>Severity mix</h2>
          <p style={{ fontSize: 13, color: "#c4c4cc", marginTop: "-0.25rem", maxWidth: 520 }}>
            Distribution of deduplicated findings by scanner severity (see legend for mapping).
          </p>
          <div style={{ ...CHART_PANEL, maxWidth: 480, height: 320 }}>
            {severityData && severityData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%" debounce={50}>
                <PieChart margin={{ top: 8, right: 8, bottom: 8, left: 8 }}>
                  <Pie
                    data={severityData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="45%"
                    innerRadius={48}
                    outerRadius={88}
                    paddingAngle={2}
                    label={false}
                    isAnimationActive={false}
                  >
                    {severityData.map((entry: ChartDatum) => (
                      <Cell
                        key={entry.name}
                        fill={CHART_SEVERITY[entry.name] ?? "#71717a"}
                        stroke="#27272f"
                        strokeWidth={1}
                      />
                    ))}
                  </Pie>
                  <Legend
                    verticalAlign="bottom"
                    align="center"
                    content={(props) => (
                      <ChartLegendRows payload={props.payload} formatLabel={formatSeverityLabel} />
                    )}
                    iconType="circle"
                  />
                  <Tooltip
                    {...TOOLTIP_PROPS}
                    formatter={(value: number, name: string) => [value, formatSeverityLabel(name)]}
                  />
                </PieChart>
              </ResponsiveContainer>
            ) : stats.total_findings === 0 ? (
              <div
                style={{
                  height: "100%",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  color: "#a1a1aa",
                  fontSize: 13,
                  padding: "1rem",
                }}
              >
                No findings yet — run a scan to populate severity mix.
              </div>
            ) : (
              <div
                style={{
                  height: "100%",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  color: "#a1a1aa",
                  fontSize: 13,
                  padding: "1rem",
                  textAlign: "center",
                }}
              >
                Severity buckets are empty while findings exist. Refresh after redeploying the API, or check
                stored <span className="mono">severity</span> values on findings.
              </div>
            )}
          </div>
        </section>
      )}

      {stats && statusData && statusData.length > 0 && (
        <section style={{ marginBottom: "2rem" }}>
          <h2 style={{ fontSize: 18, color: "#fafafa" }}>Findings by status</h2>
          <p style={{ fontSize: 13, color: "#c4c4cc", marginTop: "-0.25rem", maxWidth: 640 }}>
            Count of deduplicated findings in each workflow status.
          </p>
          <div style={{ height: 300, width: "100%", maxWidth: 680 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={statusData}
                layout="vertical"
                margin={{ left: 4, right: 24, top: 8, bottom: 8 }}
                barCategoryGap="12%"
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#3f3f46" horizontal={false} />
                <XAxis
                  type="number"
                  tick={TICK}
                  stroke="#52525b"
                  allowDecimals={false}
                  domain={[0, "dataMax + 1"]}
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={132}
                  tick={TICK}
                  tickFormatter={(v: string) => formatFindingStatusLabel(v)}
                  stroke="#52525b"
                />
                <Tooltip
                  {...TOOLTIP_PROPS}
                  formatter={(value: number, name: string) => [value, formatFindingStatusLabel(name)]}
                />
                <Bar dataKey="value" name="Findings" radius={[0, 4, 4, 0]} maxBarSize={36}>
                  {statusData.map((entry: ChartDatum) => (
                    <Cell
                      key={entry.name}
                      fill={CHART_FINDING_STATUS[entry.name] ?? "#a1a1aa"}
                      stroke="#0a0a0f"
                      strokeWidth={1}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      )}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))", gap: "1rem", marginBottom: "1.5rem" }}>
        <MttrPanel />
        <BurndownPanel />
      </div>

    </div>
  );
}

/** Compact "n minutes ago / Apr 4" formatter. Returns "—" when the
 * timestamp is missing (older recent-findings rows pre-date the
 * `created_at` projection). */
function formatRelativeTimestamp(iso: string | null | undefined): string {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const now = Date.now();
  const diffSec = Math.max(0, Math.round((now - t) / 1000));
  if (diffSec < 60) return "just now";
  if (diffSec < 3600) return `${Math.round(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.round(diffSec / 3600)}h ago`;
  if (diffSec < 30 * 86400) return `${Math.round(diffSec / 86400)}d ago`;
  return new Date(iso).toLocaleDateString();
}

function StatCard({ label, value }: { label: string; value: number }) {
  return (
    <div style={{ padding: "1rem", borderRadius: 8, border: "1px solid #27272f", background: "#111118" }}>
      <div style={{ fontSize: 12, color: "#c4c4cc" }}>{label}</div>
      <div style={{ fontSize: 24, fontWeight: 700, marginTop: 4, color: "#fafafa" }}>{value}</div>
    </div>
  );
}

function SlaPanel({ sla }: { sla: NonNullable<DashboardStats["triage_sla"]> }) {
  const fmt = (n: number | null) => (n === null ? "—" : `${n.toFixed(1)}s`);
  const rate =
    sla.window_scans > 0 ? ((sla.breached_scans / sla.window_scans) * 100).toFixed(1) : "—";
  const breached = sla.breached_scans > 0;
  return (
    <section
      style={{
        marginBottom: "1.5rem",
        padding: "0.85rem 1rem",
        border: `1px solid ${breached ? "#b91c1c" : "#27272f"}`,
        borderRadius: 8,
        background: breached ? "#1f0d0d" : "#111118",
      }}
    >
      <div style={{ display: "flex", alignItems: "baseline", gap: "0.75rem", flexWrap: "wrap" }}>
        <h3 style={{ margin: 0, fontSize: 15, color: "#fafafa" }}>
          <Term term="triage-sla">Triage SLA</Term>
        </h3>
        <span style={{ fontSize: 12, color: "#a1a1aa" }}>
          last {sla.window_scans} terminal scan{sla.window_scans === 1 ? "" : "s"}
        </span>
      </div>
      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))",
          gap: "0.6rem",
          marginTop: "0.6rem",
          fontSize: 13,
        }}
      >
        <KV k="SLA" v={`${sla.sla_seconds}s`} />
        <KV k="p50" v={fmt(sla.p50_seconds)} />
        <KV k="p95" v={fmt(sla.p95_seconds)} />
        <KV
          k="Breached"
          v={`${sla.breached_scans} / ${sla.window_scans} (${rate}%)`}
          alert={breached}
        />
        <KV
          k="Last breach"
          v={sla.last_breach_at ? new Date(sla.last_breach_at).toLocaleString() : "—"}
          alert={breached}
        />
      </div>
    </section>
  );
}

function KV({ k, v, alert = false }: { k: string; v: string; alert?: boolean }) {
  return (
    <div>
      <div style={{ fontSize: 11, color: "#a1a1aa", textTransform: "uppercase", letterSpacing: 0.5 }}>
        {k}
      </div>
      <div
        className="mono"
        style={{ fontSize: 14, fontWeight: 600, color: alert ? "#fecaca" : "#fafafa", marginTop: 2 }}
      >
        {v}
      </div>
    </div>
  );
}

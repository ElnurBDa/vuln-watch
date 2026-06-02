import { useEffect, useState, type CSSProperties } from "react";

import {
  fetchComplianceReport,
  fetchGapAudit,
  fetchTrajectory,
  listFrameworks,
  openComplianceHtml,
  openGapAuditHtml,
  snapshotTrajectoryNow,
  type ComplianceReport,
  type Framework,
  type FrameworkSummary,
  type GapAuditOut,
  type TrajectoryOut,
} from "../api/compliance";
import { fetchProjects, type ProjectOut } from "../api/projects";
import { useAuthStore } from "../store/auth";

const SEV_COLOUR: Record<string, string> = {
  critical: "#ff5577",
  high: "#ff8844",
  medium: "#ffd166",
  low: "#5ae8b5",
  info: "#7c7c87",
};

type ComplianceTab = "coverage" | "gap" | "trajectory";

export function Compliance() {
  const role = useAuthStore((s) => s.user?.role);
  const isAdmin = role === "admin";

  const [tab, setTab] = useState<ComplianceTab>("coverage");
  const [frameworks, setFrameworks] = useState<FrameworkSummary[]>([]);
  const [framework, setFramework] = useState<Framework>("nist_800_53");
  const [projects, setProjects] = useState<ProjectOut[]>([]);
  const [projectId, setProjectId] = useState<string>("");
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showEmpty, setShowEmpty] = useState<boolean>(true);

  // Track H1
  const [gapAudit, setGapAudit] = useState<GapAuditOut | null>(null);
  const [gapBusy, setGapBusy] = useState(false);

  // Track H2
  const [trajectory, setTrajectory] = useState<TrajectoryOut | null>(null);
  const [trajectoryBusy, setTrajectoryBusy] = useState(false);
  const [trajectoryDays, setTrajectoryDays] = useState<number>(90);
  const [snapMsg, setSnapMsg] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const [fws, pjs] = await Promise.all([listFrameworks(), fetchProjects().catch(() => [])]);
        if (cancelled) return;
        setFrameworks(fws);
        setProjects(pjs);
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load frameworks");
      }
    })();
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (tab !== "coverage") return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    void (async () => {
      try {
        const r = await fetchComplianceReport(framework, projectId || undefined);
        if (!cancelled) setReport(r);
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load report");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => { cancelled = true; };
  }, [framework, projectId, tab]);

  useEffect(() => {
    if (tab !== "gap" || gapAudit) return;
    setGapBusy(true);
    void (async () => {
      try {
        const ga = await fetchGapAudit();
        setGapAudit(ga);
      } catch (e) {
        setError(e instanceof Error ? e.message : "Failed to load gap audit");
      } finally {
        setGapBusy(false);
      }
    })();
  }, [tab, gapAudit]);

  useEffect(() => {
    if (tab !== "trajectory") return;
    setTrajectoryBusy(true);
    void (async () => {
      try {
        const t = await fetchTrajectory(framework, projectId || undefined, trajectoryDays);
        setTrajectory(t);
      } catch (e) {
        setError(e instanceof Error ? e.message : "Failed to load trajectory");
      } finally {
        setTrajectoryBusy(false);
      }
    })();
  }, [tab, framework, projectId, trajectoryDays]);

  const visible = (report?.coverage ?? []).filter((c) => showEmpty || c.finding_count > 0);

  async function onSnapshotNow() {
    setSnapMsg(null);
    try {
      const r = await snapshotTrajectoryNow();
      setSnapMsg(`Snapshot ok — ${JSON.stringify(r.counters)}`);
      // Force-refresh the trajectory view.
      const t = await fetchTrajectory(framework, projectId || undefined, trajectoryDays);
      setTrajectory(t);
    } catch (e) {
      setSnapMsg(e instanceof Error ? e.message : "snapshot failed");
    }
  }

  return (
    <div>
      <h1 style={{ marginTop: 0 }}>Compliance — control coverage</h1>
      <p style={{ color: "var(--muted)", fontSize: 14, marginTop: "-0.25rem", maxWidth: 720 }}>
        Maps current open findings to NIST 800-53 / ISO 27001 / SOC 2 / PCI-DSS
        controls. Coverage is a curated kind+severity → control overlay; auditor
        working papers should reference VulnWatch finding IDs directly.
      </p>

      <div role="tablist" style={{ display: "flex", gap: 8, marginBottom: "0.75rem" }}>
        {(
          [
            ["coverage", "Coverage"],
            ["gap", "Mapping defensibility (H1)"],
            ["trajectory", "Trajectory (H2)"],
          ] as [ComplianceTab, string][]
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            role="tab"
            aria-selected={tab === id}
            onClick={() => setTab(id)}
            style={{
              padding: "0.4rem 0.85rem",
              borderRadius: 6,
              border: "1px solid #3f3f46",
              background: tab === id ? "#27272f" : "transparent",
              color: "var(--fg)",
              fontSize: 12,
              cursor: "pointer",
            }}
          >
            {label}
          </button>
        ))}
      </div>

      {tab !== "gap" && (
        <div style={{ display: "flex", gap: 8, alignItems: "end", flexWrap: "wrap", marginBottom: "1rem" }}>
          <label style={lab}>
            Framework
            <select
              value={framework}
              onChange={(e) => setFramework(e.target.value as Framework)}
              style={input}
            >
              {frameworks.map((fw) => (
                <option key={fw.id} value={fw.id}>
                  {fw.label} ({fw.controls_total} controls)
                </option>
              ))}
            </select>
          </label>
          <label style={lab}>
            Project (optional)
            <select
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              style={input}
            >
              <option value="">All projects</option>
              {projects.map((p) => (
                <option key={p.id} value={p.id}>{p.name}</option>
              ))}
            </select>
          </label>
          {tab === "coverage" && (
            <>
              <label style={{ ...lab, flexDirection: "row", alignItems: "center", gap: 6 }}>
                <input
                  type="checkbox"
                  checked={showEmpty}
                  onChange={(e) => setShowEmpty(e.target.checked)}
                />
                show empty controls
              </label>
              <button
                type="button"
                onClick={() => void openComplianceHtml(framework, projectId || undefined)}
                style={btn}
              >
                Open printable HTML
              </button>
            </>
          )}
          {tab === "trajectory" && (
            <>
              <label style={lab}>
                Window (days)
                <input
                  type="number"
                  min={7}
                  max={730}
                  value={trajectoryDays}
                  onChange={(e) => setTrajectoryDays(Number(e.target.value) || 90)}
                  style={{ ...input, minWidth: 120 }}
                />
              </label>
              {isAdmin && (
                <button type="button" onClick={() => void onSnapshotNow()} style={btn}>
                  Snapshot now
                </button>
              )}
            </>
          )}
        </div>
      )}

      {error && <p style={{ color: "var(--critical)" }}>{error}</p>}

      {tab === "coverage" && (
        loading && !report ? (
          <p style={{ color: "var(--muted)" }}>Loading…</p>
        ) : report ? (
          <>
            <div style={{ display: "flex", gap: "1.5rem", flexWrap: "wrap", marginBottom: "1rem" }}>
              <Stat label="Open findings" value={report.total_open_findings.toString()} />
              <Stat label="Controls covered" value={`${report.controls_covered} / ${report.controls_total}`} />
              <Stat
                label="Coverage"
                value={`${Math.round((report.controls_covered / Math.max(1, report.controls_total)) * 100)}%`}
              />
            </div>
            <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8 }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
                <thead>
                  <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                    <th style={th}>Control</th>
                    <th style={th}>Title &amp; sample evidence</th>
                    <th style={th}>Family</th>
                    <th style={{ ...th, textAlign: "right" }}>Findings</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((c) => (
                    <tr key={c.control_id} style={{ borderBottom: "1px solid #1f1f26", opacity: c.finding_count === 0 ? 0.5 : 1 }}>
                      <td className="mono" style={{ ...td, fontWeight: 600 }}>{c.control_id}</td>
                      <td style={td}>
                        {c.title}
                        {c.sample_findings.length > 0 && (
                          <ul style={{ margin: "4px 0 0", paddingLeft: "1rem", color: "var(--muted)" }}>
                            {c.sample_findings.map((s) => (
                              <li key={s.id} style={{ fontSize: 11, marginBottom: 2 }}>
                                <strong style={{ color: SEV_COLOUR[(s.severity || "info").toLowerCase()] || "var(--muted)" }}>
                                  {(s.severity || "?").toUpperCase()}
                                </strong>{" "}
                                <code className="mono">{s.cve_id || s.rule_id || s.id.slice(0, 8)}</code>
                                {s.package_name ? <> · pkg <code className="mono">{s.package_name}</code></> : null}
                                {s.project_name ? <> · {s.project_name}</> : null}
                              </li>
                            ))}
                          </ul>
                        )}
                      </td>
                      <td style={{ ...td, color: "var(--muted)" }}>{c.family}</td>
                      <td style={{ ...td, textAlign: "right", fontWeight: 700, color: c.finding_count > 0 ? "#ff8844" : "var(--muted)" }}>
                        {c.finding_count}
                      </td>
                    </tr>
                  ))}
                  {visible.length === 0 && (
                    <tr><td colSpan={4} style={{ ...td, textAlign: "center", color: "var(--muted)" }}>
                      No controls have evidence yet — toggle "show empty controls" to see the full catalogue.
                    </td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </>
        ) : null
      )}

      {tab === "gap" && (
        gapBusy && !gapAudit ? (
          <p style={{ color: "var(--muted)" }}>Loading…</p>
        ) : gapAudit ? (
          <>
            <p style={{ fontSize: 12, color: "var(--muted)", maxWidth: 760 }}>
              Walks every control and classifies how the curated kind+severity
              overlay reaches it. <strong>base</strong>: any finding kind
              produces evidence. <strong>boost-only</strong>: only critical/high
              severity vulnerabilities will land here. <strong>unmapped</strong>:
              the control is in the catalogue but no mapping currently routes
              evidence to it — gap list to walk with the auditor.
            </p>
            <div style={{ marginBottom: "0.75rem" }}>
              <button type="button" onClick={() => void openGapAuditHtml()} style={btn}>
                Open printable HTML
              </button>
            </div>
            {Object.values(gapAudit.frameworks).map((fw) => (
              <details key={fw.framework} open style={{ border: "1px solid #27272f", borderRadius: 8, marginBottom: "0.75rem" }}>
                <summary style={{ padding: "0.6rem 0.85rem", cursor: "pointer", fontWeight: 600 }}>
                  {fw.framework_label}
                  <span style={{ fontWeight: 400, color: "var(--muted)", marginLeft: 8, fontSize: 12 }}>
                    {fw.controls_total} controls · base {fw.controls_base} · boost-only {fw.controls_boost_only} · unmapped {fw.controls_unmapped}
                  </span>
                </summary>
                <div style={{ overflowX: "auto", padding: "0 0.5rem 0.5rem" }}>
                  <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                    <thead>
                      <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                        <th style={th}>Control</th>
                        <th style={th}>Title</th>
                        <th style={th}>Family</th>
                        <th style={th}>Status</th>
                        <th style={th}>Base kinds</th>
                        <th style={th}>Boost severities</th>
                      </tr>
                    </thead>
                    <tbody>
                      {fw.controls.map((c) => (
                        <tr key={`${fw.framework}:${c.control_id}`} style={{ borderBottom: "1px solid #1f1f26" }}>
                          <td className="mono" style={{ ...td, fontWeight: 600 }}>{c.control_id}</td>
                          <td style={td}>{c.title}</td>
                          <td style={{ ...td, color: "var(--muted)" }}>{c.family}</td>
                          <td style={td}>
                            <span style={{
                              padding: "1px 6px",
                              borderRadius: 3,
                              fontSize: 11,
                              background:
                                c.status === "unmapped" ? "#5a1f24" :
                                c.status === "boost-only" ? "#5a4520" :
                                "#1f4a30",
                              color: "#fafafa",
                            }}>{c.status}</span>
                          </td>
                          <td className="mono" style={{ ...td, fontSize: 11 }}>{c.base_kinds.join(", ") || "—"}</td>
                          <td className="mono" style={{ ...td, fontSize: 11 }}>{c.boost_severities.join(", ") || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            ))}
            {gapAudit.interpretation && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "8px 0 0" }}>{gapAudit.interpretation}</p>
            )}
          </>
        ) : null
      )}

      {tab === "trajectory" && (
        trajectoryBusy && !trajectory ? (
          <p style={{ color: "var(--muted)" }}>Loading…</p>
        ) : trajectory ? (
          <>
            {snapMsg && <p style={{ fontSize: 12, color: "var(--muted)" }}>{snapMsg}</p>}
            <p style={{ fontSize: 12, color: "var(--muted)", maxWidth: 760 }}>
              Persisted weekly snapshots of per-control coverage. The cron runs
              Mondays 09:30 UTC; admins can also trigger one manually with
              "Snapshot now". Empty? Take a snapshot or wait for Monday.
            </p>
            {trajectory.n_snapshots === 0 ? (
              <p style={{ color: "var(--muted)" }}>{trajectory.note ?? "no snapshots yet"}</p>
            ) : (
              <>
                <h3 style={{ fontSize: 14, marginTop: "1rem" }}>Headline coverage</h3>
                <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8, marginBottom: "1rem" }}>
                  <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                    <thead>
                      <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                        <th style={th}>Snapshot</th>
                        <th style={th}>Coverage</th>
                        <th style={th}>Controls covered</th>
                        <th style={th}>Open findings</th>
                      </tr>
                    </thead>
                    <tbody>
                      {trajectory.headline.map((p) => (
                        <tr key={p.snapshot_date} style={{ borderBottom: "1px solid #1f1f26" }}>
                          <td className="mono" style={td}>{p.snapshot_date.slice(0, 10)}</td>
                          <td className="mono" style={td}>{p.coverage_pct.toFixed(1)}%</td>
                          <td className="mono" style={td}>{p.controls_covered} / {p.controls_total}</td>
                          <td className="mono" style={td}>{p.total_open_findings}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>

                <h3 style={{ fontSize: 14 }}>Per-control finding counts</h3>
                {Object.keys(trajectory.per_control).length === 0 ? (
                  <p style={{ fontSize: 12, color: "var(--muted)" }}>
                    No control had evidence in the window.
                  </p>
                ) : (
                  <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8 }}>
                    <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11 }}>
                      <thead>
                        <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                          <th style={th}>Control</th>
                          {trajectory.headline.map((p) => (
                            <th key={p.snapshot_date} style={{ ...th, fontFamily: "monospace" }}>
                              {p.snapshot_date.slice(5, 10)}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {Object.entries(trajectory.per_control).map(([cid, series]) => (
                          <tr key={cid} style={{ borderBottom: "1px solid #1f1f26" }}>
                            <td className="mono" style={{ ...td, fontWeight: 600 }}>{cid}</td>
                            {series.map((pt) => (
                              <td
                                key={pt.snapshot_date}
                                className="mono"
                                style={{
                                  ...td,
                                  color: pt.finding_count > 0 ? "#ff8844" : "var(--muted)",
                                }}
                              >
                                {pt.finding_count}
                              </td>
                            ))}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </>
            )}
          </>
        ) : null
      )}
    </div>
  );
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <div style={{ fontSize: 11, color: "var(--muted)" }}>{label}</div>
      <div style={{ fontSize: 22, fontWeight: 700 }}>{value}</div>
    </div>
  );
}

const lab: CSSProperties = { display: "flex", flexDirection: "column", gap: 4, fontSize: 12, color: "var(--muted)" };
const input: CSSProperties = { padding: "0.4rem 0.6rem", borderRadius: 6, border: "1px solid #3f3f46", background: "#0a0a0f", color: "var(--fg)", fontSize: 13, minWidth: 220 };
const btn: CSSProperties = { padding: "0.45rem 0.85rem", borderRadius: 6, border: "1px solid #3f3f46", background: "transparent", color: "var(--fg)", fontSize: 13, cursor: "pointer" };
const th: CSSProperties = { padding: "0.5rem 0.65rem", color: "var(--muted)", fontWeight: 500 };
const td: CSSProperties = { padding: "0.6rem 0.65rem", verticalAlign: "top" };

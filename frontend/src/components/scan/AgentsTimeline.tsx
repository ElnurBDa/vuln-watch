import type { AgentActivity, AgentLogEntry, AgentPipelineStep } from "../../api/scans";

const ROLE_ORDER = ["scanner", "classifier", "policy", "remediation"] as const;
type Role = (typeof ROLE_ORDER)[number];

const ROLE_LABEL: Record<Role, string> = {
  scanner: "Scanner",
  classifier: "Classifier",
  policy: "Policy",
  remediation: "Remediation",
};

const ROLE_ICON: Record<Role, string> = {
  scanner: "◉",
  classifier: "◑",
  policy: "◧",
  remediation: "◆",
};

const ROLE_DESC: Record<Role, string> = {
  scanner: "Inspects the scan snapshot — SBOM coverage, finding counts, severity spread.",
  classifier: "Enriches findings with NVD / OSV / GHSA context and records reachability.",
  policy: "Evaluates active governance rules against each finding.",
  remediation: "Writes remediation markdown and — when allowed — opens GitHub PRs.",
};

const STATUS_COLOR: Record<string, string> = {
  completed: "#22c55e",
  running: "#fbbf24",
  failed: "#ef4444",
  pending: "#3f3f46",
};

type RoleState = {
  role: Role;
  status: "pending" | "running" | "completed" | "failed";
  ts_start: string | null;
  ts_end: string | null;
  duration_sec: number | null;
  output_excerpt: string | null;
  error: string | null;
  log_lines: AgentLogEntry[];
};

function collapseSteps(
  steps: AgentPipelineStep[],
  log: AgentLogEntry[],
): RoleState[] {
  const map = new Map<Role, RoleState>();
  for (const role of ROLE_ORDER) {
    map.set(role, {
      role,
      status: "pending",
      ts_start: null,
      ts_end: null,
      duration_sec: null,
      output_excerpt: null,
      error: null,
      log_lines: [],
    });
  }
  for (const step of steps) {
    const entry = map.get(step.role as Role);
    if (!entry) continue;
    if (step.status === "running") {
      entry.status =
        entry.status === "completed" || entry.status === "failed" ? entry.status : "running";
      entry.ts_start = step.ts;
    } else if (step.status === "completed") {
      entry.status = "completed";
      entry.ts_end = step.ts;
      entry.duration_sec = step.duration_sec;
      if (step.output_excerpt) entry.output_excerpt = step.output_excerpt;
    } else if (step.status === "failed") {
      entry.status = "failed";
      entry.ts_end = step.ts;
      entry.duration_sec = step.duration_sec;
      entry.error = step.error;
    }
  }
  for (const line of log) {
    if (line.role) {
      map.get(line.role as Role)?.log_lines.push(line);
    }
  }
  return ROLE_ORDER.map((r) => map.get(r)!);
}

function formatDuration(sec: number | null): string {
  if (sec == null) return "—";
  if (sec < 1) return `${Math.round(sec * 1000)} ms`;
  if (sec < 60) return `${sec.toFixed(1)} s`;
  const m = Math.floor(sec / 60);
  const s = Math.round(sec - m * 60);
  return `${m}m ${s}s`;
}

function parseRoleMetrics(state: RoleState, activity: AgentActivity): string[] {
  const text = (state.output_excerpt || "").toLowerCase();
  const metrics: string[] = [];
  if (state.role === "scanner") {
    const comps = text.match(/(\d+)\s+components?/);
    const finds = text.match(/(\d+)\s+(?:vulnerabilit|finding)/);
    if (comps) metrics.push(`${comps[1]} components`);
    if (finds) metrics.push(`${finds[1]} findings`);
  }
  if (state.role === "classifier") {
    metrics.push(`${activity.findings_enriched} enriched`);
    if (activity.findings_with_reachability > 0) {
      metrics.push(`${activity.findings_with_reachability} reachability`);
    }
    const nvd = text.match(/(\d+)\s*nvd\s*lookups?/);
    if (nvd) metrics.push(`${nvd[1]} NVD`);
  }
  if (state.role === "policy") {
    metrics.push(`${activity.policy_decisions} decisions`);
    const rules = text.match(/rules\s*evaluated\s*\((\d+)\)/);
    if (rules) metrics.push(`${rules[1]} rules`);
    const examined = text.match(/findings\s*examined\s*\((\d+)\)/);
    if (examined) metrics.push(`${examined[1]} examined`);
  }
  if (state.role === "remediation") {
    const suggestBlock = (state.output_excerpt || "").match(
      /remediation suggestions:\s*\n([\s\S]*?)(?:findings that received pr|$)/i,
    );
    const suggestions = suggestBlock
      ? (suggestBlock[1].match(/^\s*-\s+/gm) || []).length
      : 0;
    if (suggestions > 0) metrics.push(`${suggestions} suggestions`);
    metrics.push(`${activity.prs_opened} PRs opened`);
    if (activity.prs_merged > 0) metrics.push(`${activity.prs_merged} merged`);
  }
  return metrics;
}

function parseRemediationTable(state: RoleState):
  | { finding_id: string; cve: string; package: string; result: string }[]
  | null {
  if (state.role !== "remediation" || !state.output_excerpt) return null;
  const prBlock = state.output_excerpt.match(
    /findings that received pr attempts:\s*\n([\s\S]+?)$/i,
  );
  if (!prBlock) return null;
  const rows: { finding_id: string; cve: string; package: string; result: string }[] = [];
  for (const line of prBlock[1].split("\n")) {
    const m = line.match(
      /^\s*-\s+([a-f0-9]{8,})\s+(\S+)\s+\(([^)]+)\):\s*(.+?)\s*$/,
    );
    if (m) {
      rows.push({
        finding_id: m[1],
        cve: m[2],
        package: m[3],
        result: m[4],
      });
    }
  }
  return rows.length ? rows : null;
}

function StepIndicator({ roles }: { roles: RoleState[] }) {
  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        gap: 0,
        marginBottom: "1.5rem",
        padding: "0 4px",
      }}
    >
      {roles.map((r, i) => {
        const color = STATUS_COLOR[r.status] || "#3f3f46";
        const isLast = i === roles.length - 1;
        return (
          <div key={r.role} style={{ display: "flex", alignItems: "center", flex: isLast ? "0 0 auto" : "1 1 auto" }}>
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", minWidth: 70 }}>
              <div
                style={{
                  width: 32,
                  height: 32,
                  borderRadius: "50%",
                  background: r.status === "pending" ? "#0a0a0f" : color,
                  border: `2px solid ${color}`,
                  color: r.status === "pending" ? color : "#0a0a0f",
                  fontSize: 14,
                  fontWeight: 700,
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "center",
                  boxShadow: r.status === "running" ? `0 0 0 6px ${color}22` : "none",
                  transition: "all 0.3s",
                }}
                aria-label={`${r.role} ${r.status}`}
              >
                {ROLE_ICON[r.role]}
              </div>
              <div
                style={{
                  fontSize: 11,
                  marginTop: 6,
                  color: r.status === "pending" ? "var(--muted)" : "var(--fg)",
                  fontWeight: 600,
                  textTransform: "uppercase",
                  letterSpacing: 0.5,
                  whiteSpace: "nowrap",
                }}
              >
                {r.role}
              </div>
              {r.duration_sec != null && (
                <div style={{ fontSize: 10, color: "var(--muted)", marginTop: 2 }}>
                  {formatDuration(r.duration_sec)}
                </div>
              )}
            </div>
            {!isLast && (
              <div
                style={{
                  flex: "1 1 auto",
                  height: 2,
                  marginBottom: 22,
                  background:
                    r.status === "completed"
                      ? STATUS_COLOR.completed
                      : r.status === "running"
                        ? `linear-gradient(90deg, ${color} 50%, #3f3f46 50%)`
                        : "#27272f",
                  minWidth: 20,
                }}
              />
            )}
          </div>
        );
      })}
    </div>
  );
}

function Counter({ label, value, highlight }: { label: string; value: number; highlight?: boolean }) {
  return (
    <div
      style={{
        flex: "1 1 120px",
        padding: "0.65rem 0.85rem",
        borderRadius: 8,
        border: `1px solid ${highlight ? "#22c55e55" : "#27272f"}`,
        background: highlight ? "#0a1a0a" : "#111118",
      }}
    >
      <div style={{ fontSize: 10, color: "var(--muted)", textTransform: "uppercase", letterSpacing: 0.5 }}>
        {label}
      </div>
      <div style={{ fontSize: 22, fontWeight: 600, marginTop: 2, color: highlight ? "#86efac" : "var(--fg)" }}>
        {value}
      </div>
    </div>
  );
}

function StatusPill({ status }: { status: RoleState["status"] }) {
  const color = STATUS_COLOR[status] ?? "#6b7280";
  const bg =
    status === "completed"
      ? "#0f2a14"
      : status === "failed"
        ? "#2a0f0f"
        : status === "running"
          ? "#2a1f08"
          : "#18181f";
  return (
    <span
      style={{
        display: "inline-block",
        padding: "2px 8px",
        fontSize: 11,
        fontWeight: 600,
        borderRadius: 999,
        background: bg,
        color,
        border: `1px solid ${color}55`,
        textTransform: "uppercase",
        letterSpacing: 0.5,
      }}
    >
      {status}
    </span>
  );
}

function Chip({ text, kind }: { text: string; kind?: "default" | "success" | "warn" }) {
  const map = {
    default: { bg: "#18181f", fg: "var(--fg)", border: "#3f3f46" },
    success: { bg: "#0f2a14", fg: "#86efac", border: "#22c55e55" },
    warn: { bg: "#2a1f08", fg: "#fbbf24", border: "#f59e0b55" },
  } as const;
  const c = map[kind ?? "default"];
  return (
    <span
      style={{
        display: "inline-block",
        padding: "3px 10px",
        fontSize: 11,
        borderRadius: 999,
        background: c.bg,
        color: c.fg,
        border: `1px solid ${c.border}`,
        fontWeight: 600,
        marginRight: 6,
        marginBottom: 4,
      }}
    >
      {text}
    </span>
  );
}

function AgentCard({ state, activity }: { state: RoleState; activity: AgentActivity }) {
  const color = STATUS_COLOR[state.status] || "#3f3f46";
  const metrics = parseRoleMetrics(state, activity);
  const prTable = parseRemediationTable(state);
  return (
    <div
      style={{
        padding: "0.85rem 1rem",
        borderRadius: 10,
        border: `1px solid ${state.status === "pending" ? "#1f1f26" : "#27272f"}`,
        background: state.status === "pending" ? "#0a0a0f" : "#111118",
        borderLeft: `3px solid ${color}`,
        marginBottom: "0.85rem",
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
        <span style={{ fontSize: 18, color }}>{ROLE_ICON[state.role]}</span>
        <strong style={{ fontSize: 15 }}>{ROLE_LABEL[state.role]}</strong>
        <StatusPill status={state.status} />
        {state.duration_sec != null && (
          <span className="mono" style={{ fontSize: 12, color: "var(--muted)" }}>
            {formatDuration(state.duration_sec)}
          </span>
        )}
        {state.ts_start && (
          <span className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
            {new Date(state.ts_start).toLocaleTimeString()}
          </span>
        )}
      </div>
      <p style={{ margin: "0.4rem 0 0.6rem", fontSize: 12, color: "var(--muted)" }}>
        {ROLE_DESC[state.role]}
      </p>
      {metrics.length > 0 && (
        <div style={{ margin: "0 0 0.6rem" }}>
          {metrics.map((m) => (
            <Chip key={m} text={m} kind={state.status === "completed" ? "success" : "default"} />
          ))}
        </div>
      )}
      {state.error && (
        <pre
          className="mono"
          style={{
            margin: "0.5rem 0 0",
            padding: "0.5rem 0.75rem",
            background: "#2a0f0f",
            border: "1px solid #7f1d1d",
            borderRadius: 6,
            color: "#fecaca",
            fontSize: 12,
            whiteSpace: "pre-wrap",
            overflow: "auto",
            maxHeight: 180,
          }}
        >
          {state.error}
        </pre>
      )}
      {prTable && (
        <div style={{ marginTop: "0.5rem" }}>
          <div
            style={{
              fontSize: 10,
              color: "var(--muted)",
              marginBottom: 4,
              textTransform: "uppercase",
              letterSpacing: 0.5,
            }}
          >
            PR attempts
          </div>
          <table
            style={{
              width: "100%",
              fontSize: 12,
              borderCollapse: "collapse",
              border: "1px solid #27272f",
              borderRadius: 6,
            }}
          >
            <thead>
              <tr style={{ background: "#18181f" }}>
                <th style={{ textAlign: "left", padding: "4px 8px", color: "var(--muted)" }}>CVE</th>
                <th style={{ textAlign: "left", padding: "4px 8px", color: "var(--muted)" }}>Package</th>
                <th style={{ textAlign: "left", padding: "4px 8px", color: "var(--muted)" }}>Result</th>
              </tr>
            </thead>
            <tbody>
              {prTable.map((r) => {
                const ok = /opened|already linked|merged/i.test(r.result);
                const skip = /skipped/i.test(r.result);
                return (
                  <tr key={r.finding_id + r.cve} style={{ borderTop: "1px solid #1f1f26" }}>
                    <td className="mono" style={{ padding: "4px 8px" }}>{r.cve}</td>
                    <td style={{ padding: "4px 8px" }}>{r.package}</td>
                    <td style={{ padding: "4px 8px", color: ok ? "#86efac" : skip ? "#fbbf24" : "#fca5a5" }}>
                      {r.result}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {state.output_excerpt && !prTable && (
        <div style={{ marginTop: "0.5rem" }}>
          <details>
            <summary style={{ cursor: "pointer", fontSize: 11, color: "var(--muted)" }}>Agent output</summary>
            <div
              className="mono"
              style={{
                padding: "0.5rem 0.75rem",
                background: "#0a0a0f",
                border: "1px solid #27272f",
                borderRadius: 6,
                fontSize: 12,
                whiteSpace: "pre-wrap",
                maxHeight: 240,
                overflow: "auto",
                lineHeight: 1.5,
                marginTop: 4,
              }}
            >
              {state.output_excerpt}
            </div>
          </details>
        </div>
      )}
      {state.log_lines.length > 0 && (
        <details style={{ marginTop: "0.4rem" }}>
          <summary style={{ cursor: "pointer", fontSize: 11, color: "var(--muted)" }}>
            {state.log_lines.length} log line{state.log_lines.length === 1 ? "" : "s"}
          </summary>
          <div
            className="mono"
            style={{
              padding: "0.5rem 0.75rem",
              background: "#0a0a0f",
              border: "1px solid #27272f",
              borderRadius: 6,
              fontSize: 11,
              marginTop: 4,
              maxHeight: 200,
              overflow: "auto",
              lineHeight: 1.5,
            }}
          >
            {state.log_lines.map((l, i) => (
              <div key={i} style={{ marginBottom: 2 }}>
                <span style={{ color: "var(--muted)" }}>
                  {l.ts ? `[${new Date(l.ts).toLocaleTimeString()}] ` : ""}
                </span>
                {l.message}
              </div>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

export function AgentsTimeline({ activity }: { activity: AgentActivity }) {
  const roles = collapseSteps(activity.steps, activity.log);
  const allPending = roles.every((r) => r.status === "pending");

  return (
    <div>
      {!allPending && <StepIndicator roles={roles} />}

      <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap", marginBottom: "1.25rem" }}>
        <Counter label="Enriched" value={activity.findings_enriched} />
        <Counter label="Reachability" value={activity.findings_with_reachability} />
        <Counter label="Policy" value={activity.policy_decisions} />
        <Counter label="PRs opened" value={activity.prs_opened} />
        <Counter label="PRs merged" value={activity.prs_merged} highlight={activity.prs_merged > 0} />
      </div>

      {activity.crew_error && (
        <div
          style={{
            padding: "0.6rem 0.85rem",
            marginBottom: "1rem",
            borderRadius: 8,
            border: "1px solid #7f1d1d",
            background: "#1c0a0a",
            color: "#fecaca",
            fontSize: 13,
          }}
        >
          <strong>Crew error: </strong>
          {activity.crew_error}
        </div>
      )}

      <div>
        {roles.map((r) => (
          <AgentCard key={r.role} state={r} activity={activity} />
        ))}
      </div>

      {allPending && (
        <p style={{ color: "var(--muted)", fontSize: 13 }}>
          No crew activity yet. Agents run after scanners finish; open the <strong>log</strong> tab while
          the scan is still running.
        </p>
      )}
    </div>
  );
}

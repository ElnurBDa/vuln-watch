import { useEffect, useState, type CSSProperties, type FormEvent, type ReactNode } from "react";
import { Link, useParams } from "react-router-dom";

import {
  addFindingNote,
  assignFinding,
  fetchFinding,
  refreshFindingPrState,
  triggerFindingRemediationPr,
  updateFindingStatus,
  type FindingDetail,
  type FindingStatus,
} from "../api/findings";
import { FindingStatusBadge } from "../components/ui/FindingStatusBadge";
import { Markdown } from "../components/ui/Markdown";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { Term } from "../components/ui/Term";
import { useAuthStore } from "../store/auth";

const STATUSES: FindingStatus[] = ["open", "accepted", "resolved", "false_positive", "remediated"];

function Field({
  label,
  children,
}: {
  label: ReactNode;
  children: ReactNode;
}) {
  return (
    <div style={{ marginBottom: "1rem" }}>
      <div style={{ fontSize: 12, color: "var(--muted)", marginBottom: 4 }}>{label}</div>
      <div style={{ color: "var(--fg)" }}>{children}</div>
    </div>
  );
}

export function FindingDetail() {
  const { id } = useParams();
  const user = useAuthStore((s) => s.user);
  const canEdit = user?.role === "admin" || user?.role === "analyst";

  const [finding, setFinding] = useState<FindingDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusLocal, setStatusLocal] = useState<FindingStatus>("open");
  const [statusBusy, setStatusBusy] = useState(false);
  const [noteText, setNoteText] = useState("");
  const [noteBusy, setNoteBusy] = useState(false);
  const [assignBusy, setAssignBusy] = useState(false);
  const [prBusy, setPrBusy] = useState(false);
  const [prRefreshBusy, setPrRefreshBusy] = useState(false);
  const [prRefreshMsg, setPrRefreshMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    void (async () => {
      setLoading(true);
      setError(null);
      try {
        const f = await fetchFinding(id);
        if (!cancelled) {
          setFinding(f);
          setStatusLocal(f.status as FindingStatus);
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [id]);

  async function onSaveStatus() {
    if (!id || !finding) return;
    setStatusBusy(true);
    setError(null);
    try {
      const f = await updateFindingStatus(id, statusLocal);
      setFinding(f);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Update failed");
    } finally {
      setStatusBusy(false);
    }
  }

  async function onAddNote(ev: FormEvent) {
    ev.preventDefault();
    if (!id || !noteText.trim()) return;
    setNoteBusy(true);
    setError(null);
    try {
      const f = await addFindingNote(id, noteText.trim());
      setFinding(f);
      setNoteText("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Note failed");
    } finally {
      setNoteBusy(false);
    }
  }

  async function onAssignSelf() {
    if (!id || !user) return;
    setAssignBusy(true);
    setError(null);
    try {
      const f = await assignFinding(id, user.id);
      setFinding(f);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Assign failed");
    } finally {
      setAssignBusy(false);
    }
  }

  async function onUnassign() {
    if (!id) return;
    setAssignBusy(true);
    setError(null);
    try {
      const f = await assignFinding(id, null);
      setFinding(f);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Unassign failed");
    } finally {
      setAssignBusy(false);
    }
  }

  async function onTriggerRemediationPr() {
    if (!id) return;
    setPrBusy(true);
    setError(null);
    try {
      await triggerFindingRemediationPr(id);
      const f = await fetchFinding(id);
      setFinding(f);
    } catch (e) {
      setError(e instanceof Error ? e.message : "PR request failed");
    } finally {
      setPrBusy(false);
    }
  }

  async function onRefreshPrState() {
    if (!id) return;
    setPrRefreshBusy(true);
    setPrRefreshMsg(null);
    setError(null);
    try {
      const r = await refreshFindingPrState(id);
      const fresh = await fetchFinding(id);
      setFinding(fresh);
      setPrRefreshMsg(
        r.outcome === "merged_externally"
          ? "PR was merged on GitHub (outside VulnWatch). Finding marked remediated."
          : r.outcome === "closed_without_merge"
            ? "PR was closed without merging."
            : r.outcome === "merged_via_auto_merge"
              ? "Merge confirmed."
              : r.outcome === "no_pr"
                ? "No PR linked yet."
                : r.outcome === "github_unreachable"
                  ? "GitHub unreachable — try again later."
                  : `PR state: ${r.state ?? "unknown"}${r.merged ? ", merged" : ""}.`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Refresh failed");
    } finally {
      setPrRefreshBusy(false);
    }
  }

  if (!id) return null;
  if (loading) return <p style={{ color: "var(--muted)" }}>Loading…</p>;
  if (!finding) return <p style={{ color: "var(--critical)" }}>{error ?? "Not found"}</p>;

  return (
    <div>
      <p style={{ marginTop: 0 }}>
        <Link to="/findings" style={{ color: "var(--muted)", fontSize: 14 }}>
          ← Findings
        </Link>
        {finding.project_id ? (
          <>
            {" · "}
            <Link to={`/projects/${finding.project_id}`} style={{ color: "var(--muted)", fontSize: 14 }}>
              Project
            </Link>
          </>
        ) : null}
        {finding.scan_id ? (
          <>
            {" · "}
            <Link to={`/scans/${finding.scan_id}`} style={{ color: "var(--muted)", fontSize: 14 }}>
              Scan
            </Link>
          </>
        ) : null}
      </p>

      <div style={{ display: "flex", flexWrap: "wrap", gap: "0.75rem", alignItems: "center" }}>
        <h1 style={{ margin: 0, fontFamily: "Syne, sans-serif", flex: "1 1 200px" }} className="mono">
          {finding.cve_id ?? finding.rule_id ?? finding.id}
        </h1>
        <SeverityBadge severity={finding.severity} />
        <FindingStatusBadge status={finding.status} />
        {finding.kind === "misconfig" ? <KindBadge label="Misconfig" colour="#ffd166" /> : null}
        {finding.kind === "secret" ? <KindBadge label="Secret" colour="#ff5577" /> : null}
      </div>
      {finding.title ? (
        <p style={{ fontSize: 14, color: "var(--fg)", marginTop: 4 }}>{finding.title}</p>
      ) : null}
      <p className="mono" style={{ fontSize: 12, color: "var(--muted)" }}>
        Finding {finding.id}
      </p>

      {error && <p style={{ color: "var(--critical)" }}>{error}</p>}

      {canEdit && (
        <section
          style={{
            marginTop: "1.5rem",
            padding: "1rem",
            border: "1px solid #27272f",
            borderRadius: 8,
            maxWidth: 480,
          }}
        >
          <h2 style={{ fontSize: 16, marginTop: 0 }}>Triage</h2>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.5rem", alignItems: "center" }}>
            <select
              value={statusLocal}
              onChange={(e) => setStatusLocal(e.target.value as FindingStatus)}
              style={controlStyle}
            >
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <button
              type="button"
              onClick={() => void onSaveStatus()}
              disabled={statusBusy || statusLocal === (finding.status as FindingStatus)}
              style={primaryBtn(statusBusy || statusLocal === (finding.status as FindingStatus))}
            >
              {statusBusy ? "Saving…" : "Save status"}
            </button>
          </div>
          <div style={{ marginTop: "1rem", display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
            <button
              type="button"
              onClick={() => void onAssignSelf()}
              disabled={assignBusy}
              style={secondaryBtn}
            >
              Assign to me
            </button>
            <button type="button" onClick={() => void onUnassign()} disabled={assignBusy} style={secondaryBtn}>
              Unassign
            </button>
          </div>
        </section>
      )}

      {finding.risk_score != null ? <RiskBreakdownPanel finding={finding} /> : null}

      {finding.kind && finding.kind !== "vulnerability" ? (
        <section
          style={{
            marginTop: "1.5rem",
            padding: "1rem",
            background: "#111118",
            border: "1px solid #27272f",
            borderRadius: 8,
          }}
        >
          <h2 style={{ fontSize: 16, marginTop: 0 }}>
            {finding.kind === "misconfig" ? "Misconfiguration details" : "Secret details"}
          </h2>
          {finding.rule_id ? (
            <Field label="Rule">
              <span className="mono">{finding.rule_id}</span>
            </Field>
          ) : null}
          {finding.file_path ? (
            <Field label="File">
              <span className="mono" style={{ wordBreak: "break-all" }}>
                {finding.file_path}
                {finding.start_line ? `:${finding.start_line}` : ""}
                {finding.end_line && finding.end_line !== finding.start_line
                  ? `-${finding.end_line}`
                  : ""}
              </span>
            </Field>
          ) : null}
          {finding.resolution ? (
            <Field label="Resolution">
              <span style={{ whiteSpace: "pre-wrap" }}>{finding.resolution}</span>
            </Field>
          ) : null}
          {finding.kind === "secret" ? (
            <p style={{ fontSize: 12, color: "var(--muted)", marginTop: "0.5rem" }}>
              The secret literal is not stored. Open the file at the line range above to view
              the match.
            </p>
          ) : null}
        </section>
      ) : null}

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", gap: "1.5rem", marginTop: "1.5rem" }}>
        <section>
          <h2 style={{ fontSize: 16 }}>Details</h2>
          <Field label="CVSS">{finding.cvss_score != null ? finding.cvss_score.toFixed(1) : "—"}</Field>
          {finding.kind === "vulnerability" || !finding.kind ? (
            <>
              <Field label="Affected version">{finding.affected_versions ?? "—"}</Field>
              <Field label="Fixed version">{finding.fixed_version ?? "—"}</Field>
            </>
          ) : null}
          <Field label={<><Term term="reachability">Reachability</Term></>}>{finding.reachability ?? "—"}</Field>
          <Field label="Exploit maturity">{finding.exploit_maturity ?? "—"}</Field>
          <Field label="Analysis scope">
            {finding.kind === "misconfig"
              ? "IaC misconfiguration (Trivy config)"
              : finding.kind === "secret"
              ? "Committed secret (Trivy secret)"
              : finding.finding_source === "nested_osv" || finding.analysis_scope === "nested_osv" ? (
              <>
                Nested dependency (OSV) — level {finding.dependency_depth ?? "?"}
              </>
            ) : (
              "Direct (Trivy filesystem)"
            )}
          </Field>
          {finding.dependency_chain && finding.dependency_chain.length > 0 ? (
            <Field label="Dependency chain">
              <span style={{ wordBreak: "break-word" }}>{finding.dependency_chain.join(" → ")}</span>
            </Field>
          ) : null}
          <Field label="Assigned to">
            {finding.assigned_to ? <span className="mono">{finding.assigned_to}</span> : "—"}
          </Field>
        </section>

        {(finding.package_name || finding.dedupe_key || finding.first_seen_at || finding.last_seen_at || finding.remediated_at) && (
          <section style={{ marginTop: "1.5rem" }}>
            <h2 style={{ fontSize: 16 }}>Traceability</h2>
            {finding.package_name ? <Field label="Package (scanner)">{finding.package_name}</Field> : null}
            {finding.dedupe_key ? (
              <Field label="Dedupe key">
                <span className="mono" style={{ wordBreak: "break-all", fontSize: 12 }}>
                  {finding.dedupe_key}
                </span>
              </Field>
            ) : null}
            {finding.first_seen_at ? <Field label="First seen">{new Date(finding.first_seen_at).toLocaleString()}</Field> : null}
            {finding.last_seen_at ? <Field label="Last seen on scan">{new Date(finding.last_seen_at).toLocaleString()}</Field> : null}
            {finding.remediated_at ? (
              <Field label="Marked remediated (not in latest scan)">
                {new Date(finding.remediated_at).toLocaleString()}
              </Field>
            ) : null}
          </section>
        )}

        <section>
          <h2 style={{ fontSize: 16 }}>Component</h2>
          {finding.component ? (
            <>
              <Field label="Name">{finding.component.name}</Field>
              <Field label="Version">
                <span className="mono">{finding.component.version ?? "—"}</span>
              </Field>
              <Field label="PURL">
                <span className="mono" style={{ wordBreak: "break-all" }}>
                  {finding.component.purl ?? "—"}
                </span>
              </Field>
            </>
          ) : (
            <p style={{ color: "var(--muted)" }}>No linked SBOM component.</p>
          )}
        </section>
      </div>

      <section style={{ marginTop: "1.5rem" }}>
        <h2 style={{ fontSize: 16 }}>Description</h2>
        {finding.description?.trim() ? (
          <Markdown>{finding.description}</Markdown>
        ) : (
          <span style={{ color: "var(--muted)" }}>—</span>
        )}
      </section>

      {(finding.agent_summary || finding.remediation_suggestion) && (
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(300px, 1fr))", gap: "1.5rem", marginTop: "1.5rem" }}>
          {finding.agent_summary ? (
            <section>
              <h2 style={{ fontSize: 16 }}>Agent summary</h2>
              <Markdown>{finding.agent_summary}</Markdown>
            </section>
          ) : null}
          {finding.remediation_suggestion ? (
            <section>
              <h2 style={{ fontSize: 16 }}>Remediation suggestion</h2>
              <Markdown>{finding.remediation_suggestion}</Markdown>
            </section>
          ) : null}
        </div>
      )}

      <section style={{ marginTop: "1.5rem" }}>
        <h2 style={{ fontSize: 16 }}>Pull request</h2>
        {finding.pr_url ? (
          <>
            <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
              <a href={finding.pr_url} target="_blank" rel="noreferrer">
                {finding.pr_number != null ? `PR #${finding.pr_number}` : finding.pr_url}
              </a>
              {prStateBadge(finding)}
              {finding.pr_ci_status ? (
                <span
                  style={{
                    fontSize: 11,
                    padding: "2px 8px",
                    borderRadius: 999,
                    background: "#18181f",
                    color: "var(--muted)",
                    border: "1px solid #27272f",
                    textTransform: "capitalize",
                  }}
                >
                  CI: {finding.pr_ci_status}
                </span>
              ) : null}
            </div>
            <dl style={{ margin: "0.8rem 0 0", display: "grid", gridTemplateColumns: "160px 1fr", gap: "4px 12px", fontSize: 13 }}>
              {finding.pr_state && (
                <>
                  <dt style={dtStyle}>GitHub state</dt>
                  <dd style={ddStyle}>
                    <span className="mono">{finding.pr_state}</span>
                  </dd>
                </>
              )}
              {finding.pr_merged_at && (
                <>
                  <dt style={dtStyle}>Merged at</dt>
                  <dd style={ddStyle}>{new Date(finding.pr_merged_at).toLocaleString()}</dd>
                </>
              )}
              {finding.pr_merged_by && (
                <>
                  <dt style={dtStyle}>Merged by</dt>
                  <dd style={ddStyle}>
                    <span className="mono">{finding.pr_merged_by}</span>
                    {finding.pr_merged_externally ? " (outside VulnWatch)" : null}
                  </dd>
                </>
              )}
              {finding.pr_closed_at && !finding.pr_merged && (
                <>
                  <dt style={dtStyle}>Closed at</dt>
                  <dd style={ddStyle}>
                    {new Date(finding.pr_closed_at).toLocaleString()}
                    {finding.pr_closed_without_merge ? " · no merge" : null}
                  </dd>
                </>
              )}
              {finding.pr_merge_commit_sha && (
                <>
                  <dt style={dtStyle}>Merge commit</dt>
                  <dd style={ddStyle}>
                    <span className="mono">{finding.pr_merge_commit_sha.slice(0, 10)}</span>
                  </dd>
                </>
              )}
              {finding.pr_auto_merged_at && (
                <>
                  <dt style={dtStyle}>Auto-merged</dt>
                  <dd style={ddStyle}>{new Date(finding.pr_auto_merged_at).toLocaleString()}</dd>
                </>
              )}
              {finding.pr_state_checked_at && (
                <>
                  <dt style={dtStyle}>State last checked</dt>
                  <dd style={ddStyle}>{new Date(finding.pr_state_checked_at).toLocaleString()}</dd>
                </>
              )}
            </dl>
          </>
        ) : (
          <p style={{ color: "var(--muted)", margin: 0 }}>No PR linked yet.</p>
        )}
        {finding.pr_triggered_at ? (
          <p style={{ fontSize: 12, color: "var(--muted)", marginTop: "0.35rem" }}>
            Last remediation attempt: {new Date(finding.pr_triggered_at).toLocaleString()}
            {finding.pr_triggered_by ? (
              <>
                {" "}
                · user <span className="mono">{finding.pr_triggered_by}</span>
              </>
            ) : null}
          </p>
        ) : null}
        {canEdit && (
          <div style={{ marginTop: "0.65rem", display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button type="button" disabled={prBusy} onClick={() => void onTriggerRemediationPr()} style={secondaryBtn}>
              {prBusy ? "Opening PR…" : "Try remediation PR"}
            </button>
            {finding.pr_url && (
              <button
                type="button"
                disabled={prRefreshBusy}
                onClick={() => void onRefreshPrState()}
                style={secondaryBtn}
              >
                {prRefreshBusy ? "Checking GitHub…" : "Refresh PR state"}
              </button>
            )}
          </div>
        )}
        {prRefreshMsg && (
          <p style={{ fontSize: 12, color: "var(--muted)", marginTop: "0.5rem" }}>{prRefreshMsg}</p>
        )}
        <p style={{ fontSize: 12, color: "var(--muted)", marginTop: "0.5rem", maxWidth: 520 }}>
          VulnWatch auto-checks PR state every few minutes (merge / close / external merge). Use
          Refresh to re-check now.
        </p>
      </section>

      <section style={{ marginTop: "1.5rem" }}>
        <h2 style={{ fontSize: 16 }}>Notes</h2>
        {finding.notes.length === 0 ? (
          <p style={{ color: "var(--muted)" }}>No notes yet.</p>
        ) : (
          <ul style={{ listStyle: "none", padding: 0, margin: 0 }}>
            {finding.notes.map((n, i) => (
              <li
                key={`${n.created_at}-${i}`}
                style={{
                  marginBottom: "0.75rem",
                  padding: "0.75rem",
                  background: "#111118",
                  borderRadius: 8,
                  border: "1px solid #27272f",
                }}
              >
                <div style={{ fontSize: 12, color: "var(--muted)" }}>
                  {n.author_email || n.author_id || "Unknown"} · {n.created_at ? new Date(n.created_at).toLocaleString() : ""}
                </div>
                <p style={{ margin: "0.35rem 0 0", whiteSpace: "pre-wrap" }}>{n.text}</p>
              </li>
            ))}
          </ul>
        )}

        {canEdit && (
          <form onSubmit={(ev) => void onAddNote(ev)} style={{ marginTop: "1rem", maxWidth: 560 }}>
            <textarea
              value={noteText}
              onChange={(e) => setNoteText(e.target.value)}
              placeholder="Context for triage (e.g. owner, risk call, ticket link)…"
              rows={3}
              style={{
                width: "100%",
                padding: "0.6rem",
                borderRadius: 8,
                border: "1px solid #27272f",
                background: "#18181b",
                color: "var(--fg)",
                resize: "vertical",
              }}
            />
            <button type="submit" disabled={noteBusy || !noteText.trim()} style={{ ...primaryBtn(noteBusy || !noteText.trim()), marginTop: "0.5rem" }}>
              {noteBusy ? "Adding…" : "Add note"}
            </button>
          </form>
        )}
      </section>
    </div>
  );
}

const controlStyle: CSSProperties = {
  padding: "0.45rem 0.5rem",
  borderRadius: 6,
  border: "1px solid #27272f",
  background: "#18181b",
  color: "var(--fg)",
};

function primaryBtn(disabled: boolean): CSSProperties {
  return {
    padding: "0.45rem 0.9rem",
    borderRadius: 6,
    border: "none",
    background: disabled ? "#3f3f46" : "var(--accent)",
    color: disabled ? "var(--muted)" : "#0a0a0f",
    fontWeight: 600,
    cursor: disabled ? "not-allowed" : "pointer",
  };
}

const secondaryBtn: CSSProperties = {
  padding: "0.45rem 0.9rem",
  borderRadius: 6,
  border: "1px solid #27272f",
  background: "transparent",
  color: "var(--fg)",
  fontWeight: 600,
  cursor: "pointer",
};

const dtStyle: CSSProperties = {
  color: "var(--muted)",
  fontSize: 12,
  margin: 0,
};

const ddStyle: CSSProperties = {
  margin: 0,
  color: "var(--fg)",
  fontSize: 13,
};

function prStateBadge(f: FindingDetail): ReactNode {
  if (f.pr_merged) {
    const label = f.pr_merged_externally ? "merged (external)" : "merged";
    return (
      <span
        style={{
          fontSize: 11,
          padding: "2px 8px",
          borderRadius: 999,
          background: "#0f2a14",
          color: "#86efac",
          border: "1px solid #22c55e55",
          fontWeight: 600,
        }}
      >
        {label}
      </span>
    );
  }
  if (f.pr_closed_without_merge) {
    return (
      <span
        style={{
          fontSize: 11,
          padding: "2px 8px",
          borderRadius: 999,
          background: "#2a0f0f",
          color: "#fca5a5",
          border: "1px solid #ef444455",
          fontWeight: 600,
        }}
      >
        closed (no merge)
      </span>
    );
  }
  if (f.pr_state === "closed") {
    return (
      <span
        style={{
          fontSize: 11,
          padding: "2px 8px",
          borderRadius: 999,
          background: "#18181f",
          color: "var(--muted)",
          border: "1px solid #3f3f46",
        }}
      >
        closed
      </span>
    );
  }
  if (f.pr_state === "open") {
    return (
      <span
        style={{
          fontSize: 11,
          padding: "2px 8px",
          borderRadius: 999,
          background: "#0f1f2a",
          color: "#7dd3fc",
          border: "1px solid #0ea5e955",
          fontWeight: 600,
        }}
      >
        open
      </span>
    );
  }
  return null;
}

function KindBadge({ label, colour }: { label: string; colour: string }) {
  return (
    <span
      style={{
        background: colour,
        color: "#0a0a0f",
        padding: "2px 8px",
        borderRadius: 4,
        fontSize: 11,
        fontWeight: 700,
        letterSpacing: 0.5,
      }}
    >
      {label}
    </span>
  );
}

type FindingRiskShape = {
  risk_score?: number | null;
  risk_score_breakdown?: Record<string, unknown> | null;
  epss_score?: number | null;
  epss_percentile?: number | null;
  kev?: boolean | null;
  kev_date_added?: string | null;
};

function RiskBreakdownPanel({ finding }: { finding: FindingRiskShape }) {
  const score = finding.risk_score ?? 0;
  const bd = (finding.risk_score_breakdown ?? {}) as Record<string, unknown>;
  const num = (k: string): number | null => {
    const v = bd[k];
    return typeof v === "number" ? v : null;
  };
  const str = (k: string): string => {
    const v = bd[k];
    return typeof v === "string" ? v : "—";
  };
  const ring = score >= 80 ? "#ff5577" : score >= 50 ? "#ffd166" : score >= 25 ? "#5ae8b5" : "#7c7c87";
  return (
    <section
      style={{
        marginTop: "1.5rem",
        padding: "1rem",
        background: "#111118",
        border: "1px solid #27272f",
        borderRadius: 8,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: "1.25rem", flexWrap: "wrap" }}>
        <div
          style={{
            width: 80,
            height: 80,
            borderRadius: "50%",
            border: `4px solid ${ring}`,
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            fontSize: 22,
            fontWeight: 700,
            color: ring,
          }}
        >
          {score.toFixed(0)}
        </div>
        <div style={{ flex: 1, minWidth: 240 }}>
          <h2 style={{ fontSize: 16, margin: 0 }}>
            Composite <Term term="risk-score">risk score</Term>
          </h2>
          <p style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
            severity × <Term term="reachability">reachability</Term> ×{" "}
            <Term term="epss">EPSS</Term> × <Term term="kev">KEV</Term> ×{" "}
            <Term term="exposure">exposure</Term> ×{" "}
            <Term term="business-criticality">business criticality</Term>, clamped to 0–100.
            {bd.kev_floor_applied ? " KEV floor applied (actively exploited — minimum score enforced)." : ""}
          </p>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 6 }}>
            {finding.kev ? (
              <span style={{ background: "#ff5577", color: "#0a0a0f", padding: "1px 6px", borderRadius: 4, fontSize: 11, fontWeight: 700 }}>
                KEV
              </span>
            ) : null}
            {finding.epss_percentile != null ? (
              <span style={{ border: "1px solid #5ae8b5", color: "#5ae8b5", padding: "0 6px", borderRadius: 4, fontSize: 11, fontWeight: 600 }}>
                EPSS {Math.round((finding.epss_percentile ?? 0) * 100)}% ({(finding.epss_score ?? 0).toFixed(4)})
              </span>
            ) : (
              <span style={{ color: "var(--muted)", fontSize: 11 }}>EPSS unknown</span>
            )}
          </div>
        </div>
      </div>

      <table style={{ width: "100%", marginTop: "1rem", borderCollapse: "collapse", fontSize: 13 }}>
        <thead>
          <tr style={{ textAlign: "left", color: "var(--muted)" }}>
            <th style={{ padding: "0.4rem 0.5rem", fontWeight: 500 }}>Input</th>
            <th style={{ padding: "0.4rem 0.5rem", fontWeight: 500 }}>Value</th>
            <th style={{ padding: "0.4rem 0.5rem", fontWeight: 500, textAlign: "right" }}>Multiplier</th>
          </tr>
        </thead>
        <tbody>
          <tr style={{ borderTop: "1px solid #1f1f26" }}>
            <td style={{ padding: "0.4rem 0.5rem" }}>Severity (base)</td>
            <td style={{ padding: "0.4rem 0.5rem" }}>{str("severity_key")}</td>
            <td className="mono" style={{ padding: "0.4rem 0.5rem", textAlign: "right" }}>
              base = {(num("base") ?? 0).toFixed(1)}
            </td>
          </tr>
          <tr style={{ borderTop: "1px solid #1f1f26" }}>
            <td style={{ padding: "0.4rem 0.5rem" }}><Term term="reachability">Reachability</Term></td>
            <td style={{ padding: "0.4rem 0.5rem" }}>{str("reach_key")}</td>
            <td className="mono" style={{ padding: "0.4rem 0.5rem", textAlign: "right" }}>
              ×{(num("reach_mult") ?? 1).toFixed(2)}
            </td>
          </tr>
          <tr style={{ borderTop: "1px solid #1f1f26" }}>
            <td style={{ padding: "0.4rem 0.5rem" }}><Term term="epss">EPSS</Term> percentile</td>
            <td style={{ padding: "0.4rem 0.5rem" }}>
              {num("epss_percentile") != null
                ? `${Math.round((num("epss_percentile") ?? 0) * 100)}%`
                : "unknown (neutral)"}
            </td>
            <td className="mono" style={{ padding: "0.4rem 0.5rem", textAlign: "right" }}>
              ×{(num("epss_mult") ?? 1).toFixed(2)}
            </td>
          </tr>
          <tr style={{ borderTop: "1px solid #1f1f26" }}>
            <td style={{ padding: "0.4rem 0.5rem" }}>CISA <Term term="kev">KEV</Term></td>
            <td style={{ padding: "0.4rem 0.5rem" }}>
              {bd.kev ? "Listed (actively exploited)" : "Not listed"}
            </td>
            <td className="mono" style={{ padding: "0.4rem 0.5rem", textAlign: "right" }}>
              ×{(num("kev_mult") ?? 1).toFixed(2)}
            </td>
          </tr>
          <tr style={{ borderTop: "1px solid #1f1f26" }}>
            <td style={{ padding: "0.4rem 0.5rem" }}>Project <Term term="exposure">exposure</Term></td>
            <td style={{ padding: "0.4rem 0.5rem" }}>{str("exposure_key")}</td>
            <td className="mono" style={{ padding: "0.4rem 0.5rem", textAlign: "right" }}>
              ×{(num("exposure_mult") ?? 1).toFixed(2)}
            </td>
          </tr>
          <tr style={{ borderTop: "1px solid #1f1f26" }}>
            <td style={{ padding: "0.4rem 0.5rem" }}><Term term="business-criticality">Business criticality</Term></td>
            <td style={{ padding: "0.4rem 0.5rem" }}>{num("criticality") ?? "—"} / 5</td>
            <td className="mono" style={{ padding: "0.4rem 0.5rem", textAlign: "right" }}>
              ×{(num("crit_mult") ?? 1).toFixed(2)}
            </td>
          </tr>
          <tr style={{ borderTop: "1px solid #27272f", fontWeight: 700 }}>
            <td style={{ padding: "0.4rem 0.5rem" }}>Raw / clamped</td>
            <td style={{ padding: "0.4rem 0.5rem", color: "var(--muted)" }}>
              {bd.kev_floor_applied ? `floor ${(num("floor") ?? 0).toFixed(0)} applied` : ""}
            </td>
            <td className="mono" style={{ padding: "0.4rem 0.5rem", textAlign: "right" }}>
              raw {(num("raw") ?? 0).toFixed(1)} → {score.toFixed(1)}
            </td>
          </tr>
        </tbody>
      </table>
    </section>
  );
}

import { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import {
  cancelScan,
  deleteScan,
  downloadScanSarif,
  fetchScan,
  fetchScanAgents,
  fetchScanComponents,
  fetchScanFindings,
  fetchScanSummary,
  scanLogEventSourceUrl,
  type AgentActivity,
  type ScanAgentSummary,
  type ScanDetail,
  type SBOMComponentOut,
  type FindingRow,
} from "../api/scans";
import { fetchPolicyPreview, type PolicyPreviewResult } from "../api/policy";
import { AgentsTimeline } from "../components/scan/AgentsTimeline";
import { SbomDiffPanel } from "../components/scan/SbomDiffPanel";
import { FindingStatusBadge } from "../components/ui/FindingStatusBadge";
import { ScanStatusBadge } from "../components/ui/ScanStatusBadge";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { useAuthStore } from "../store/auth";

type TabKey = "summary" | "agents" | "log" | "components" | "findings" | "diff";

export function ScanDetail() {
  const { id } = useParams();
  const user = useAuthStore((s) => s.user);
  const canPolicyPreview = user?.role === "admin" || user?.role === "analyst";
  const canCancelScan = canPolicyPreview;
  const [tab, setTab] = useState<TabKey>("summary");
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [agentSummary, setAgentSummary] = useState<ScanAgentSummary | undefined>(undefined);
  const [agentActivity, setAgentActivity] = useState<AgentActivity | undefined>(undefined);
  const [components, setComponents] = useState<SBOMComponentOut[]>([]);
  const [findings, setFindings] = useState<FindingRow[]>([]);
  const [findingScope, setFindingScope] = useState<"all" | "direct" | "nested">("all");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [logLines, setLogLines] = useState<string[]>([]);
  const logRef = useRef<HTMLDivElement>(null);
  const [policyPreview, setPolicyPreview] = useState<PolicyPreviewResult | null>(null);
  const [policyPreviewBusy, setPolicyPreviewBusy] = useState(false);
  const [cancelBusy, setCancelBusy] = useState<false | "soft" | "force">(false);
  const [deleteBusy, setDeleteBusy] = useState(false);
  const navigate = useNavigate();

  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    void (async () => {
      try {
        const d = await fetchScan(id);
        if (!cancelled) setDetail(d);
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load scan");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [id]);

  useEffect(() => {
    if (!id || tab !== "components") return;
    void (async () => {
      try {
        const page = await fetchScanComponents(id);
        setComponents(page.items);
      } catch {
        setComponents([]);
      }
    })();
  }, [id, tab]);

  useEffect(() => {
    if (!id || tab !== "findings") return;
    void (async () => {
      try {
        const page = await fetchScanFindings(id, { scope: findingScope });
        setFindings(page.items);
      } catch {
        setFindings([]);
      }
    })();
  }, [id, tab, findingScope]);

  useEffect(() => {
    if (!id || tab !== "summary") return;
    setAgentSummary(undefined);
    void (async () => {
      try {
        const s = await fetchScanSummary(id);
        setAgentSummary(s);
      } catch {
        setAgentSummary({
          crew_narrative: null,
          crew_finished_at: null,
          pull_requests: [],
          finding_intel: [],
        });
      }
    })();
  }, [id, tab]);

  useEffect(() => {
    if (!id || tab !== "agents") return;
    setAgentActivity(undefined);
    let cancelled = false;
    let timer: ReturnType<typeof setInterval> | null = null;
    const load = async () => {
      try {
        const a = await fetchScanAgents(id);
        if (!cancelled) setAgentActivity(a);
      } catch {
        if (!cancelled) setAgentActivity({
          steps: [],
          log: [],
          crew_started_at: null,
          crew_finished_at: null,
          crew_error: null,
          scan_status: detail?.status ?? "unknown",
          findings_enriched: 0,
          findings_with_reachability: 0,
          policy_decisions: 0,
          prs_opened: 0,
          prs_merged: 0,
        });
      }
    };
    void load();
    if (detail?.status === "running" || detail?.status === "pending") {
      timer = setInterval(() => void load(), 3000);
    }
    return () => {
      cancelled = true;
      if (timer != null) clearInterval(timer);
    };
  }, [id, tab, detail?.status]);

  useEffect(() => {
    if (!id || tab !== "log") return;
    setLogLines([]);
    let es: EventSource | null = null;
    try {
      es = new EventSource(scanLogEventSourceUrl(id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Cannot open log stream");
      return;
    }
    es.onmessage = (ev) => {
      try {
        const data = JSON.parse(ev.data as string) as Record<string, unknown>;
        if (data.error) {
          setError(String(data.error));
          es?.close();
          return;
        }
        if (data.done) {
          es?.close();
          void (async () => {
            try {
              const d = await fetchScan(id);
              setDetail(d);
              try {
                setAgentSummary(await fetchScanSummary(id));
              } catch {
                /* keep prior summary */
              }
            } catch {
              /* keep previous detail */
            }
          })();
          return;
        }
        if (typeof data.message === "string" && typeof data.ts === "string") {
          setLogLines((prev) => [...prev, `[${data.ts}] ${data.message}`]);
        } else {
          setLogLines((prev) => [...prev, ev.data as string]);
        }
      } catch {
        setLogLines((prev) => [...prev, ev.data as string]);
      }
    };
    es.onerror = () => {
      es?.close();
    };
    return () => {
      es?.close();
    };
  }, [id, tab]);

  useEffect(() => {
    if (logRef.current) {
      logRef.current.scrollTop = logRef.current.scrollHeight;
    }
  }, [logLines]);

  async function onCancelScan(force: boolean) {
    if (!id || !detail) return;
    const ok = window.confirm(
      force
        ? "Force cancel? Status flips to cancelled immediately and the worker SIGKILLs the running subprocess (git/Syft/Trivy)."
        : "Cancel this scan? Running work may stop after the current step.",
    );
    if (!ok) return;
    setCancelBusy(force ? "force" : "soft");
    setError(null);
    try {
      await cancelScan(id, { force });
      setDetail(await fetchScan(id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Cancel failed");
    } finally {
      setCancelBusy(false);
    }
  }

  async function onDeleteScan() {
    if (!id || !detail) return;
    const ok = window.confirm(
      "Delete this scan?\n\n" +
        "This permanently removes the scan, its SBOM components, and its per-scan finding rows. " +
        "Master findings only seen on this scan are deleted; findings also seen on other scans " +
        "are re-pointed to the latest one. This cannot be undone.",
    );
    if (!ok) return;
    setDeleteBusy(true);
    setError(null);
    try {
      const summary = await deleteScan(id);
      navigate(`/projects/${detail.project_id}`, {
        replace: true,
        state: {
          flash:
            `Deleted scan. Removed ${summary.sbom_components_deleted} SBOM components, ` +
            `${summary.scan_findings_deleted} per-scan finding rows, ` +
            `${summary.master_findings_deleted} master findings; ` +
            `re-pointed ${summary.master_findings_repointed} to a prior scan.`,
        },
      });
    } catch (e) {
      setError(e instanceof Error ? e.message : "Delete failed");
      setDeleteBusy(false);
    }
  }

  async function onPolicyPreview() {
    if (!id) return;
    setPolicyPreviewBusy(true);
    setError(null);
    try {
      const r = await fetchPolicyPreview(id);
      setPolicyPreview(r);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Policy preview failed");
      setPolicyPreview(null);
    } finally {
      setPolicyPreviewBusy(false);
    }
  }

  if (!id) return null;
  if (loading) return <p style={{ color: "var(--muted)" }}>Loading scan…</p>;
  if (!detail) return <p style={{ color: "var(--critical)" }}>{error ?? "Not found"}</p>;

  return (
    <div>
      <p style={{ marginTop: 0 }}>
        <Link to={`/projects/${detail.project_id}`} style={{ color: "var(--muted)", fontSize: 14 }}>
          ← Project
        </Link>
      </p>
      <h1 style={{ margin: "0 0 0.5rem", fontFamily: "Syne, sans-serif" }}>Scan</h1>
      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", alignItems: "center" }}>
        <ScanStatusBadge status={detail.status} />
        <span className="mono" style={{ fontSize: 13, color: "var(--muted)" }}>
          {detail.id}
        </span>
        {canCancelScan && (detail.status === "pending" || detail.status === "running") && (
          <>
            <button
              type="button"
              onClick={() => void onCancelScan(false)}
              disabled={cancelBusy !== false}
              style={{
                padding: "0.35rem 0.65rem",
                borderRadius: 6,
                border: "1px solid #7f1d1d",
                background: cancelBusy === "soft" ? "#3f3f46" : "#451a1a",
                color: "#fecaca",
                fontSize: 12,
                cursor: cancelBusy !== false ? "not-allowed" : "pointer",
              }}
            >
              {cancelBusy === "soft" ? "Cancelling…" : "Cancel scan"}
            </button>
            <button
              type="button"
              onClick={() => void onCancelScan(true)}
              disabled={cancelBusy !== false}
              title="SIGKILL subprocess and flip status now"
              style={{
                padding: "0.35rem 0.65rem",
                borderRadius: 6,
                border: "1px solid #b91c1c",
                background: cancelBusy === "force" ? "#3f3f46" : "#7f1d1d",
                color: "#fecaca",
                fontSize: 12,
                fontWeight: 600,
                cursor: cancelBusy !== false ? "not-allowed" : "pointer",
              }}
            >
              {cancelBusy === "force" ? "Killing…" : "Force cancel"}
            </button>
          </>
        )}
        {canCancelScan && (detail.status === "completed" || detail.status === "failed" || detail.status === "cancelled") && (
          <button
            type="button"
            onClick={() => void onDeleteScan()}
            disabled={deleteBusy}
            title="Hard-delete this scan and its findings (cascade-aware)"
            style={{
              padding: "0.35rem 0.65rem",
              borderRadius: 6,
              border: "1px solid #b91c1c",
              background: deleteBusy ? "#3f3f46" : "#7f1d1d",
              color: "#fecaca",
              fontSize: 12,
              fontWeight: 600,
              cursor: deleteBusy ? "not-allowed" : "pointer",
            }}
          >
            {deleteBusy ? "Deleting…" : "Delete scan"}
          </button>
        )}
        {id && detail.status && ["completed", "failed"].includes(detail.status) ? (
          <button
            type="button"
            onClick={async () => {
              try {
                const { filename, blob } = await downloadScanSarif(id);
                const url = URL.createObjectURL(blob);
                const a = document.createElement("a");
                a.href = url;
                a.download = filename;
                document.body.appendChild(a);
                a.click();
                a.remove();
                URL.revokeObjectURL(url);
              } catch (e) {
                alert(e instanceof Error ? e.message : "SARIF download failed");
              }
            }}
            title="Download SARIF 2.1.0 — upload to GitHub's Security tab via the codeql-action/upload-sarif action"
            style={{
              padding: "0.4rem 0.85rem",
              borderRadius: 6,
              border: "1px solid #3f3f46",
              background: "#0a0a0f",
              color: "var(--fg)",
              fontSize: 12,
              cursor: "pointer",
            }}
          >
            ⬇ SARIF
          </button>
        ) : null}
      </div>
      {detail.cancel_requested && detail.status === "running" && (
        <p style={{ fontSize: 12, color: "#fbbf24", margin: "0.35rem 0 0" }}>
          Stop requested — the worker will exit after the current step.
        </p>
      )}
      <p className="mono" style={{ fontSize: 13, color: "var(--muted)" }}>
        Components: {detail.total_components} · Findings: {detail.total_findings}
        {detail.nested_finding_count != null && detail.nested_finding_count > 0 ? (
          <>
            {" "}
            · Nested (OSV): {detail.nested_finding_count}
          </>
        ) : null}
      </p>
      {detail.pipeline && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "0.65rem 0.85rem",
            borderRadius: 8,
            border: "1px solid #27272f",
            background: "#111118",
            fontSize: 12,
            color: "var(--muted)",
            maxWidth: 640,
          }}
        >
          <strong style={{ color: "var(--fg)" }}>Pipeline: </strong>
          {[
            detail.pipeline.syft_enabled !== false ? "Syft" : null,
            detail.pipeline.trivy_fs_enabled !== false ? "Trivy" : null,
            detail.pipeline.transitive_enabled ? "Nested OSV" : null,
            detail.pipeline.crew_enabled !== false ? "Crew" : null,
          ]
            .filter(Boolean)
            .join(" · ") || "—"}
          {detail.pipeline.crew_include_nested_findings ? " · agents+ nested" : ""}
        </div>
      )}
      {detail.sbom_quality && detail.sbom_quality.level !== "ok" && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "0.75rem 1rem",
            borderRadius: 8,
            border: `1px solid ${detail.sbom_quality.level === "bad" ? "#b91c1c" : "#ca8a04"}`,
            background: detail.sbom_quality.level === "bad" ? "#1c0a0a" : "#1a1508",
            maxWidth: 720,
          }}
        >
          <strong style={{ fontSize: 14 }}>SBOM data quality ({detail.sbom_quality.level})</strong>
          <ul style={{ margin: "0.5rem 0 0", paddingLeft: "1.25rem", color: "var(--muted)", fontSize: 13 }}>
            {detail.sbom_quality.warnings.map((w) => (
              <li key={w} style={{ marginBottom: 4 }}>
                {w}
              </li>
            ))}
          </ul>
        </div>
      )}
      {detail.slsa_attestations && <SlsaPanel slsa={detail.slsa_attestations} />}
      {detail.crew_error && (
        <p style={{ color: "var(--critical)", marginTop: "0.75rem", maxWidth: 720, whiteSpace: "pre-wrap" }}>
          Crew error: {detail.crew_error}
        </p>
      )}
      {detail.error_message && <p style={{ color: "var(--critical)" }}>{detail.error_message}</p>}
      {error && tab !== "log" && <p style={{ color: "var(--critical)" }}>{error}</p>}

      <div style={{ display: "flex", gap: "0.5rem", marginTop: "1.25rem", borderBottom: "1px solid #27272f" }}>
        {(["summary", "agents", "log", "components", "findings", "diff"] as const).map((k) => (
          <button
            key={k}
            type="button"
            onClick={() => setTab(k)}
            style={{
              padding: "0.5rem 0.75rem",
              border: "none",
              background: "transparent",
              color: tab === k ? "var(--accent)" : "var(--muted)",
              borderBottom: tab === k ? "2px solid var(--accent)" : "2px solid transparent",
              marginBottom: -1,
              cursor: "pointer",
              textTransform: "capitalize",
            }}
          >
            {k}
          </button>
        ))}
      </div>

      {tab === "summary" && (
        <div style={{ marginTop: "1rem" }}>
          {agentSummary === undefined ? (
            <p style={{ color: "var(--muted)" }}>Loading agent summary…</p>
          ) : (
            <>
              {canPolicyPreview && (
                <section style={{ marginBottom: "1.5rem" }}>
                  <h2 style={{ fontSize: 16, margin: "0 0 0.5rem" }}>Policy preview (dry-run)</h2>
                  <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
                    See which <strong>open</strong> findings would match active rules — nothing is written to the database.
                  </p>
                  <button
                    type="button"
                    disabled={policyPreviewBusy}
                    onClick={() => void onPolicyPreview()}
                    style={{
                      padding: "0.45rem 0.9rem",
                      borderRadius: 6,
                      border: "1px solid #27272f",
                      background: "transparent",
                      color: "var(--fg)",
                      fontWeight: 600,
                      cursor: policyPreviewBusy ? "not-allowed" : "pointer",
                    }}
                  >
                    {policyPreviewBusy ? "Evaluating…" : "Run policy preview"}
                  </button>
                  {policyPreview && (
                    <p style={{ fontSize: 13, color: "var(--muted)", marginTop: "0.65rem" }}>
                      Examined {policyPreview.findings_examined} open finding(s); {policyPreview.matches.length} match row(s).
                    </p>
                  )}
                  {policyPreview && policyPreview.matches.length > 0 && (
                    <div style={{ overflowX: "auto", marginTop: "0.5rem", border: "1px solid #27272f", borderRadius: 8 }}>
                      <table style={{ width: "100%", fontSize: 12, borderCollapse: "collapse" }}>
                        <thead>
                          <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                            <th style={{ padding: "0.45rem" }}>Rule</th>
                            <th style={{ padding: "0.45rem" }}>CVE</th>
                            <th style={{ padding: "0.45rem" }}>Proposed</th>
                            <th style={{ padding: "0.45rem" }}>Note</th>
                          </tr>
                        </thead>
                        <tbody>
                          {policyPreview.matches.map((m) => (
                            <tr key={`${m.rule_id}-${m.finding_id}`} style={{ borderBottom: "1px solid #1f1f26", verticalAlign: "top" }}>
                              <td style={{ padding: "0.45rem" }}>{m.rule_name}</td>
                              <td className="mono" style={{ padding: "0.45rem" }}>
                                {m.cve_id ?? "—"}
                              </td>
                              <td style={{ padding: "0.45rem" }}>
                                <FindingStatusBadge status={m.proposed_status} />
                              </td>
                              <td style={{ padding: "0.45rem", color: "var(--muted)" }}>{m.note}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              )}

              <section style={{ marginBottom: "1.5rem" }}>
                <h2 style={{ fontSize: 16, margin: "0 0 0.5rem" }}>Crew output</h2>
                {agentSummary.crew_finished_at && (
                  <p style={{ fontSize: 12, color: "var(--muted)", margin: "0 0 0.5rem" }}>
                    Finished {new Date(agentSummary.crew_finished_at).toLocaleString()}
                  </p>
                )}
                {agentSummary.crew_narrative?.trim() ? (
                  <div
                    className="mono"
                    style={{
                      fontSize: 12,
                      lineHeight: 1.55,
                      whiteSpace: "pre-wrap",
                      padding: "1rem",
                      background: "#0a0a0f",
                      border: "1px solid #27272f",
                      borderRadius: 8,
                      maxHeight: 360,
                      overflow: "auto",
                    }}
                  >
                    {agentSummary.crew_narrative}
                  </div>
                ) : (
                  <p style={{ color: "var(--muted)", fontSize: 14 }}>
                    No CrewAI narrative is stored for this scan yet. Open the <strong>log</strong> tab while the scan runs, or
                    rerun the scan if agents were disabled.
                  </p>
                )}
              </section>

              <section style={{ marginBottom: "1.5rem" }}>
                <h2 style={{ fontSize: 16, margin: "0 0 0.5rem" }}>Remediation pull requests</h2>
                {agentSummary.pull_requests.length === 0 ? (
                  <p style={{ color: "var(--muted)", fontSize: 14 }}>No GitHub PR links were recorded for findings in this scan.</p>
                ) : (
                  <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8 }}>
                    <table style={{ width: "100%", fontSize: 13, borderCollapse: "collapse" }}>
                      <thead>
                        <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                          <th style={{ padding: "0.5rem" }}>CVE</th>
                          <th style={{ padding: "0.5rem" }}>Package</th>
                          <th style={{ padding: "0.5rem" }}>Pull request</th>
                          <th style={{ padding: "0.5rem" }} />
                        </tr>
                      </thead>
                      <tbody>
                        {agentSummary.pull_requests.map((pr) => (
                          <tr key={`${pr.finding_id}-${pr.pr_url}`} style={{ borderBottom: "1px solid #1f1f26" }}>
                            <td className="mono" style={{ padding: "0.5rem" }}>
                              {pr.cve_id ?? "—"}
                            </td>
                            <td style={{ padding: "0.5rem" }}>{pr.package_name ?? "—"}</td>
                            <td className="mono" style={{ padding: "0.5rem" }}>
                              {pr.pr_number != null ? `#${pr.pr_number}` : "—"}
                            </td>
                            <td style={{ padding: "0.5rem" }}>
                              <a href={pr.pr_url} target="_blank" rel="noreferrer">
                                Open PR
                              </a>
                              {" · "}
                              <Link to={`/findings/${pr.finding_id}`}>Finding</Link>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>

              <section>
                <h2 style={{ fontSize: 16, margin: "0 0 0.5rem" }}>Findings intel</h2>
                <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
                  Agent summaries and remediation hints recorded for vulnerabilities seen on this scan (severity descending).
                </p>
                {agentSummary.finding_intel.length === 0 ? (
                  <p style={{ color: "var(--muted)", fontSize: 14 }}>No findings linked to this scan.</p>
                ) : (
                  <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8 }}>
                    <table style={{ width: "100%", fontSize: 13, borderCollapse: "collapse" }}>
                      <thead>
                        <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                          <th style={{ padding: "0.5rem" }}>Severity</th>
                          <th style={{ padding: "0.5rem" }}>CVE</th>
                          <th style={{ padding: "0.5rem" }}>Package</th>
                          <th style={{ padding: "0.5rem" }}>Notes</th>
                          <th style={{ padding: "0.5rem" }} />
                        </tr>
                      </thead>
                      <tbody>
                        {agentSummary.finding_intel.map((row) => (
                          <tr key={row.finding_id} style={{ borderBottom: "1px solid #1f1f26", verticalAlign: "top" }}>
                            <td style={{ padding: "0.5rem" }}>
                              <SeverityBadge severity={row.severity} />
                            </td>
                            <td className="mono" style={{ padding: "0.5rem" }}>
                              {row.cve_id ?? "—"}
                            </td>
                            <td style={{ padding: "0.5rem" }}>{row.package_name ?? "—"}</td>
                            <td style={{ padding: "0.5rem", color: "var(--muted)", maxWidth: 420 }}>
                              {row.agent_summary_excerpt && (
                                <div style={{ marginBottom: row.remediation_excerpt ? 6 : 0 }}>
                                  <strong style={{ color: "var(--fg)" }}>Agent: </strong>
                                  {row.agent_summary_excerpt}
                                </div>
                              )}
                              {row.remediation_excerpt && (
                                <div>
                                  <strong style={{ color: "var(--fg)" }}>Remediation: </strong>
                                  {row.remediation_excerpt}
                                </div>
                              )}
                              {!row.agent_summary_excerpt && !row.remediation_excerpt && "—"}
                            </td>
                            <td style={{ padding: "0.5rem", whiteSpace: "nowrap" }}>
                              <Link to={`/findings/${row.finding_id}`}>Detail</Link>
                              {row.pr_url && (
                                <>
                                  {" · "}
                                  <a href={row.pr_url} target="_blank" rel="noreferrer">
                                    PR{row.pr_number != null ? ` #${row.pr_number}` : ""}
                                  </a>
                                </>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            </>
          )}
        </div>
      )}

      {tab === "agents" && (
        <div style={{ marginTop: "1rem" }}>
          {agentActivity === undefined ? (
            <p style={{ color: "var(--muted)" }}>Loading agent activity…</p>
          ) : (
            <AgentsTimeline activity={agentActivity} />
          )}
        </div>
      )}

      {tab === "diff" && id && detail?.project_id ? (
        <SbomDiffPanel headScanId={id} projectId={detail.project_id} />
      ) : null}

      {tab === "log" && (
        <div
          ref={logRef}
          className="mono"
          style={{
            marginTop: "1rem",
            padding: "1rem",
            background: "#0a0a0f",
            border: "1px solid #27272f",
            borderRadius: 8,
            height: 320,
            overflow: "auto",
            fontSize: 12,
            lineHeight: 1.5,
            whiteSpace: "pre-wrap",
          }}
        >
          {logLines.length === 0 && (detail.status === "pending" || detail.status === "running") ? (
            <span style={{ color: "var(--muted)" }}>{detail.status === "pending" ? "Waiting for worker…" : "Running…"}</span>
          ) : (
            logLines.join("\n")
          )}
        </div>
      )}

      {tab === "components" && (
        <div style={{ marginTop: "1rem", overflowX: "auto" }}>
          {components.length === 0 ? (
            <p style={{ color: "var(--muted)" }}>
              No SBOM components for this scan. If the scan finished successfully, Syft may have produced an empty SBOM—check
              the worker log for Syft errors.
            </p>
          ) : (
            <table style={{ width: "100%", fontSize: 13, borderCollapse: "collapse" }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.5rem" }}>Name</th>
                  <th style={{ padding: "0.5rem" }}>Version</th>
                  <th style={{ padding: "0.5rem" }}>PURL</th>
                </tr>
              </thead>
              <tbody>
                {components.map((c) => (
                  <tr key={c.id} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td style={{ padding: "0.5rem" }}>{c.name}</td>
                    <td className="mono" style={{ padding: "0.5rem" }}>
                      {c.version ?? "—"}
                    </td>
                    <td className="mono" style={{ padding: "0.5rem", color: "var(--muted)" }}>
                      {c.purl ?? "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {tab === "findings" && (
        <div style={{ marginTop: "1rem" }}>
          <div style={{ marginBottom: "0.75rem", display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <span style={{ fontSize: 12, color: "var(--muted)" }}>Show</span>
            <select
              value={findingScope}
              onChange={(e) => setFindingScope(e.target.value as "all" | "direct" | "nested")}
              style={{
                padding: "4px 8px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 13,
              }}
            >
              <option value="all">All findings</option>
              <option value="direct">Direct (Trivy / app)</option>
              <option value="nested">Nested (OSV graph)</option>
            </select>
          </div>
          {findings.length === 0 ? (
            <p style={{ color: "var(--muted)" }}>
              No vulnerabilities in this filter. Trivy lists repo-scoped CVEs; nested rows come from the SBOM graph + OSV when
              enabled in scan options.
            </p>
          ) : (
            <table style={{ width: "100%", fontSize: 13, borderCollapse: "collapse" }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.5rem" }}>CVE</th>
                  <th style={{ padding: "0.5rem" }}>Scope</th>
                  <th style={{ padding: "0.5rem" }}>Severity</th>
                  <th style={{ padding: "0.5rem" }}>Status</th>
                  <th style={{ padding: "0.5rem" }} />
                </tr>
              </thead>
              <tbody>
                {findings.map((f) => (
                  <tr key={f.id} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td className="mono" style={{ padding: "0.5rem" }}>
                      {f.cve_id ?? "—"}
                    </td>
                    <td style={{ padding: "0.5rem", color: "var(--muted)", fontSize: 12 }}>
                      {f.finding_source === "nested_osv" || f.analysis_scope === "nested_osv"
                        ? `Nested${f.dependency_depth != null ? ` · L${f.dependency_depth}` : ""}`
                        : "Direct"}
                    </td>
                    <td style={{ padding: "0.5rem" }}>
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td style={{ padding: "0.5rem" }}>
                      <FindingStatusBadge status={f.status} />
                    </td>
                    <td style={{ padding: "0.5rem" }}>
                      <Link to={`/findings/${f.id}`}>Detail</Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
}

function SlsaPanel({ slsa }: { slsa: import("../api/scans").SlsaAttestations }) {
  if (!slsa.checked) {
    return (
      <div
        style={{
          marginTop: "0.75rem",
          padding: "0.6rem 0.85rem",
          borderRadius: 6,
          border: "1px solid #3f3f46",
          background: "#111118",
          maxWidth: 720,
          fontSize: 13,
          color: "var(--muted)",
        }}
        title="cosign was not on PATH on the worker, so signature / SLSA-provenance status could not be determined."
      >
        🔐 SLSA / sigstore: <em>{slsa.reason ?? "not checked"}</em>
        {" — install cosign on the worker to surface signature + SLSA-provenance status."}
      </div>
    );
  }
  const total = slsa.total ?? 0;
  const signed = slsa.signed ?? 0;
  const attested = slsa.attested_provenance ?? 0;
  const allGood = total > 0 && signed === total && attested === total;
  const colour = allGood ? "#5ae8b5" : signed === 0 ? "#ff5577" : "#ffd166";
  return (
    <div
      style={{
        marginTop: "0.75rem",
        padding: "0.6rem 0.85rem",
        borderRadius: 6,
        border: `1px solid ${colour}55`,
        background: "#111118",
        maxWidth: 720,
        fontSize: 13,
      }}
    >
      <strong style={{ color: colour }}>🔐 SLSA / sigstore</strong>
      <span style={{ color: "var(--muted)", marginLeft: 8 }}>
        {signed}/{total} signed · {attested}/{total} with SLSA provenance
      </span>
      {slsa.per_image && slsa.per_image.length > 0 && (
        <ul style={{ marginTop: 6, paddingLeft: "1rem", color: "var(--muted)", fontSize: 12 }}>
          {slsa.per_image.map((p) => (
            <li key={p.image} style={{ marginBottom: 2 }}>
              <code className="mono">{p.image}</code>{" "}
              {p.checked ? (
                <>
                  {p.signed ? "✅ signed" : "⚠ unsigned"}
                  {p.attested_provenance ? " · 📜 SLSA provenance" : ""}
                </>
              ) : (
                <em>{p.error ?? "skipped"}</em>
              )}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

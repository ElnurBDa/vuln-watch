import { useEffect, useState, type CSSProperties } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import { cancelScan } from "../api/scans";
import {
  downloadProjectVex,
  fetchProject,
  fetchProjectAutoMerger,
  fetchProjectScans,
  triggerProjectScan,
  updateProject,
  uploadProjectSbom,
  type AutoMergerHistory,
  type ProjectOut,
  type ScanPipeline,
  type ScanSummary,
  type VexFormat,
} from "../api/projects";
import { AutoMergerPanel } from "../components/scan/AutoMergerPanel";
import { ProjectTokensPanel } from "../components/scan/ProjectTokensPanel";
import { ScanStatusBadge } from "../components/ui/ScanStatusBadge";
import { Term } from "../components/ui/Term";
import { useAuthStore } from "../store/auth";

type ActionPanel = null | "pipeline" | "settings" | "export" | "upload";

export function ProjectDetail() {
  const { id } = useParams();
  const navigate = useNavigate();
  const user = useAuthStore((s) => s.user);
  const canTrigger = user?.role === "admin" || user?.role === "analyst";

  const [project, setProject] = useState<ProjectOut | null>(null);
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [scanBusy, setScanBusy] = useState(false);
  const [cancelBusy, setCancelBusy] = useState<{ id: string; force: boolean } | null>(null);
  const [panel, setPanel] = useState<ActionPanel>(null);
  const [pipeline, setPipeline] = useState<ScanPipeline>({
    syft_enabled: true,
    trivy_fs_enabled: true,
    trivy_iac_enabled: true,
    trivy_secret_enabled: true,
    full_git_clone: false,
    transitive_enabled: false,
    transitive_min_depth: 2,
    transitive_max_depth: 4,
    max_transitive_nodes: 500,
    crew_enabled: true,
    crew_include_nested_findings: false,
    crew_pr_enabled: true,
    crew_pr_min_severity: "high",
  });
  const [settingsBusy, setSettingsBusy] = useState(false);
  const [settingsMsg, setSettingsMsg] = useState<string | null>(null);
  const [automation, setAutomation] = useState<AutoMergerHistory | null>(null);
  const [automationError, setAutomationError] = useState<string | null>(null);

  useEffect(() => {
    if (!id) return;
    let cancelled = false;
    void (async () => {
      try {
        const [p, s, am] = await Promise.all([
          fetchProject(id),
          fetchProjectScans(id),
          fetchProjectAutoMerger(id).catch((err) => {
            setAutomationError(err instanceof Error ? err.message : "auto-merger fetch failed");
            return null;
          }),
        ]);
        if (!cancelled) {
          setProject(p);
          setScans(s);
          setAutomation(am);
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

  async function reloadAutomation() {
    if (!id) return;
    try {
      setAutomation(await fetchProjectAutoMerger(id));
      setAutomationError(null);
    } catch (err) {
      setAutomationError(err instanceof Error ? err.message : "auto-merger fetch failed");
    }
  }

  async function onCancelScanRow(scanId: string, force: boolean) {
    const ok = window.confirm(
      force
        ? "Force cancel? Status flips to cancelled immediately and the worker SIGKILLs the running subprocess."
        : "Cancel this scan?",
    );
    if (!ok) return;
    setCancelBusy({ id: scanId, force });
    setError(null);
    try {
      await cancelScan(scanId, { force });
      if (id) setScans(await fetchProjectScans(id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Cancel failed");
    } finally {
      setCancelBusy(null);
    }
  }

  async function onScan() {
    if (!id) return;
    setScanBusy(true);
    setError(null);
    try {
      const res = await triggerProjectScan(id, { pipeline });
      navigate(`/scans/${res.scan_id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Scan failed");
    } finally {
      setScanBusy(false);
    }
  }

  if (!id) return null;
  if (loading) return <p style={{ color: "var(--muted)" }}>Loading…</p>;
  if (!project) return <p style={{ color: "var(--critical)" }}>{error ?? "Not found"}</p>;

  return (
    <div>
      <p style={{ marginTop: 0 }}>
        <Link to="/projects" style={{ color: "var(--muted)", fontSize: 14 }}>
          ← Projects
        </Link>
      </p>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: "1rem", flexWrap: "wrap" }}>
        <div>
          <h1 style={{ margin: "0 0 0.5rem", fontFamily: "Syne, sans-serif" }}>{project.name}</h1>
          <p className="mono" style={{ fontSize: 13, color: "var(--muted)", margin: 0, wordBreak: "break-all" }}>
            {project.repo_url}
          </p>
          {project.description && <p style={{ color: "var(--fg)", maxWidth: 720 }}>{project.description}</p>}
          {project.has_github_token ? (
            <p style={{ fontSize: 13, color: "var(--muted)", marginTop: "0.35rem" }}>
              GitHub token on file
              {project.github_token_last4 ? (
                <>
                  {" "}
                  (ends with <span className="mono">{project.github_token_last4}</span>)
                </>
              ) : null}
            </p>
          ) : (
            <p style={{ fontSize: 13, color: "var(--muted)", marginTop: "0.35rem" }}>
              No per-project GitHub token — remediation may use <span className="mono">GITHUB_APP_TOKEN</span> only.
            </p>
          )}
        </div>
      </div>
      {error && <p style={{ color: "var(--critical)" }}>{error}</p>}

      {canTrigger && (
        <div
          style={{
            marginTop: "1rem",
            display: "flex",
            gap: "0.5rem",
            flexWrap: "wrap",
            alignItems: "center",
            padding: "0.65rem 0.85rem",
            borderRadius: 10,
            border: "1px solid #27272f",
            background: "#0e0e13",
          }}
        >
          <button
            type="button"
            onClick={() => void onScan()}
            disabled={scanBusy}
            style={{
              padding: "0.6rem 1.3rem",
              borderRadius: 8,
              border: "none",
              background: scanBusy ? "#3f3f46" : "var(--accent)",
              color: scanBusy ? "var(--muted)" : "#0a0a0f",
              fontWeight: 700,
              fontSize: 14,
              cursor: scanBusy ? "not-allowed" : "pointer",
            }}
          >
            {scanBusy ? "Starting…" : "▶ Trigger scan"}
          </button>
          <div style={{ width: 1, height: 24, background: "#27272f", margin: "0 4px" }} />
          <button
            type="button"
            onClick={() => {
              setPanel((p) => (p === "pipeline" ? null : "pipeline"));
              setSettingsMsg(null);
            }}
            style={tabBtn(panel === "pipeline")}
          >
            ⚙ Scan options
          </button>
          <button
            type="button"
            onClick={() => {
              setPanel((p) => (p === "settings" ? null : "settings"));
              setSettingsMsg(null);
            }}
            style={tabBtn(panel === "settings")}
          >
            ⚡ Project settings
          </button>
          <button
            type="button"
            onClick={() => {
              setPanel((p) => (p === "export" ? null : "export"));
              setSettingsMsg(null);
            }}
            style={tabBtn(panel === "export")}
          >
            📤 Export
          </button>
          {canTrigger && (
            <button
              type="button"
              onClick={() => {
                setPanel((p) => (p === "upload" ? null : "upload"));
                setSettingsMsg(null);
              }}
              style={tabBtn(panel === "upload")}
            >
              📥 Upload SBOM
            </button>
          )}
          {panel !== null && (
            <button
              type="button"
              onClick={() => setPanel(null)}
              style={{
                marginLeft: "auto",
                padding: "0.3rem 0.55rem",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "transparent",
                color: "var(--muted)",
                fontSize: 11,
                cursor: "pointer",
              }}
              title="Collapse"
            >
              × close
            </button>
          )}
        </div>
      )}

      {canTrigger && panel === "pipeline" && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "1rem 1.1rem",
            borderRadius: 10,
            border: "1px solid #27272f",
            background: "#111118",
            maxWidth: 720,
            fontSize: 13,
            color: "var(--fg)",
          }}
        >
          <h3 style={{ margin: "0 0 0.25rem", fontSize: 14, color: "#fafafa" }}>Scan options</h3>
          <p style={{ margin: "0 0 0.75rem", color: "var(--muted)", fontSize: 12 }}>
            Tools to run on the next scan. Selections are not saved to the project — every run uses the
            current values. Nested analysis walks the CycloneDX dependency graph and queries OSV.dev (extra
            API traffic).
          </p>
          <label style={lab}>
            <input
              type="checkbox"
              checked={pipeline.syft_enabled !== false}
              onChange={(e) => {
                const syft = e.target.checked;
                setPipeline((p) => ({
                  ...p,
                  syft_enabled: syft,
                  transitive_enabled: syft ? p.transitive_enabled : false,
                }));
              }}
            />{" "}
            Syft (SBOM / CycloneDX)
          </label>
          <label style={lab}>
            <input
              type="checkbox"
              checked={pipeline.trivy_fs_enabled !== false}
              onChange={(e) => setPipeline((p) => ({ ...p, trivy_fs_enabled: e.target.checked }))}
            />{" "}
            Trivy (filesystem CVE scan)
          </label>
          <label style={{ ...lab, opacity: pipeline.trivy_fs_enabled === false ? 0.45 : 1 }}>
            <input
              type="checkbox"
              disabled={pipeline.trivy_fs_enabled === false}
              checked={pipeline.trivy_iac_enabled !== false}
              onChange={(e) => setPipeline((p) => ({ ...p, trivy_iac_enabled: e.target.checked }))}
            />{" "}
            Trivy IaC misconfig (Terraform / k8s / Dockerfile)
          </label>
          <label style={{ ...lab, opacity: pipeline.trivy_fs_enabled === false ? 0.45 : 1 }}>
            <input
              type="checkbox"
              disabled={pipeline.trivy_fs_enabled === false}
              checked={pipeline.trivy_secret_enabled !== false}
              onChange={(e) => setPipeline((p) => ({ ...p, trivy_secret_enabled: e.target.checked }))}
            />{" "}
            Trivy secrets (committed credentials / API keys)
          </label>
          <label style={lab}>
            <input
              type="checkbox"
              checked={pipeline.trivy_image_enabled === true}
              onChange={(e) => setPipeline((p) => ({ ...p, trivy_image_enabled: e.target.checked }))}
            />{" "}
            Trivy container images (Dockerfile FROM / k8s manifests / compose)
          </label>
          <label style={lab}>
            <input
              type="checkbox"
              checked={pipeline.full_git_clone === true}
              onChange={(e) => setPipeline((p) => ({ ...p, full_git_clone: e.target.checked }))}
            />{" "}
            Full git clone (not shallow — slower; use if SBOM misses lockfiles)
          </label>
          <label style={{ ...lab, opacity: pipeline.syft_enabled === false ? 0.45 : 1 }}>
            <input
              type="checkbox"
              disabled={pipeline.syft_enabled === false}
              checked={pipeline.transitive_enabled === true}
              onChange={(e) => setPipeline((p) => ({ ...p, transitive_enabled: e.target.checked }))}
            />{" "}
            Nested dependencies (OSV by graph depth)
          </label>
          <div style={{ display: "flex", gap: 12, flexWrap: "wrap", marginTop: 8 }}>
            <label style={labSmall}>
              Min depth
              <input
                type="number"
                min={1}
                max={20}
                value={pipeline.transitive_min_depth ?? 2}
                onChange={(e) =>
                  setPipeline((p) => ({ ...p, transitive_min_depth: Number(e.target.value) || 1 }))
                }
                style={numIn}
              />
            </label>
            <label style={labSmall}>
              Max depth
              <input
                type="number"
                min={1}
                max={20}
                value={pipeline.transitive_max_depth ?? 4}
                onChange={(e) =>
                  setPipeline((p) => ({ ...p, transitive_max_depth: Number(e.target.value) || 1 }))
                }
                style={numIn}
              />
            </label>
            <label style={labSmall}>
              Max nodes
              <input
                type="number"
                min={1}
                max={10000}
                value={pipeline.max_transitive_nodes ?? 500}
                onChange={(e) =>
                  setPipeline((p) => ({ ...p, max_transitive_nodes: Number(e.target.value) || 1 }))
                }
                style={numIn}
              />
            </label>
          </div>
          <label style={{ ...lab, marginTop: 10 }}>
            <input
              type="checkbox"
              checked={pipeline.crew_enabled !== false}
              onChange={(e) => setPipeline((p) => ({ ...p, crew_enabled: e.target.checked }))}
            />{" "}
            CrewAI agents (if enabled globally)
          </label>
          <label style={lab}>
            <input
              type="checkbox"
              checked={pipeline.crew_include_nested_findings === true}
              onChange={(e) =>
                setPipeline((p) => ({ ...p, crew_include_nested_findings: e.target.checked }))
              }
            />{" "}
            Agents include nested findings (not only Trivy/direct)
          </label>
          <label style={{ ...lab, opacity: pipeline.crew_enabled === false ? 0.45 : 1 }}>
            <input
              type="checkbox"
              disabled={pipeline.crew_enabled === false}
              checked={pipeline.crew_pr_enabled !== false}
              onChange={(e) => setPipeline((p) => ({ ...p, crew_pr_enabled: e.target.checked }))}
            />{" "}
            Allow Crew to open GitHub PRs (remediation)
          </label>
          <label style={{ ...lab, flexDirection: "column", alignItems: "flex-start", gap: 4, opacity: pipeline.crew_pr_enabled === false ? 0.45 : 1 }}>
            <span style={{ color: "var(--muted)", fontSize: 12 }}>
              Minimum severity that receives a PR
            </span>
            <select
              disabled={pipeline.crew_pr_enabled === false}
              value={pipeline.crew_pr_min_severity ?? "high"}
              onChange={(e) =>
                setPipeline((p) => ({
                  ...p,
                  crew_pr_min_severity: e.target.value as ScanPipeline["crew_pr_min_severity"],
                }))
              }
              style={{
                padding: "4px 8px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 13,
              }}
            >
              <option value="critical">Critical only</option>
              <option value="high">High + Critical (default)</option>
              <option value="medium">Medium and above</option>
              <option value="low">Low and above</option>
              <option value="info">All (info and above)</option>
            </select>
          </label>
        </div>
      )}

      {canTrigger && panel === "settings" && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "1rem 1.1rem",
            borderRadius: 10,
            border: "1px solid #27272f",
            background: "#111118",
            maxWidth: 720,
            fontSize: 13,
          }}
        >
          <h3 style={{ margin: "0 0 0.25rem", fontSize: 14, color: "#fafafa" }}>Project settings</h3>
          <p style={{ margin: "0 0 0.75rem", color: "var(--muted)", fontSize: 12 }}>
            Stored on the project record. Apply to every future scan and to the composite{" "}
            <Term term="risk-score">risk score</Term> calculation. Click <strong>Save settings</strong> at the
            bottom to persist.
          </p>
          <label style={{ ...lab, flexDirection: "column", alignItems: "flex-start", gap: 4 }}>
            <span style={{ color: "var(--muted)", fontSize: 12 }}>
              Minimum PR severity (default for this project)
            </span>
            <select
              value={project.min_pr_severity ?? ""}
              onChange={(e) => {
                const v = e.target.value;
                setProject((p) => (p ? { ...p, min_pr_severity: v || null } : p));
              }}
              style={{
                padding: "4px 8px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 13,
              }}
            >
              <option value="">Use pipeline default</option>
              <option value="critical">Critical only</option>
              <option value="high">High + Critical</option>
              <option value="medium">Medium and above</option>
              <option value="low">Low and above</option>
              <option value="info">All (info and above)</option>
            </select>
          </label>
          <label style={lab}>
            <input
              type="checkbox"
              checked={project.auto_merge_enabled === true}
              onChange={(e) =>
                setProject((p) => (p ? { ...p, auto_merge_enabled: e.target.checked } : p))
              }
            />{" "}
            Allow CI-gated auto-merge (needs pipeline + infra opt-in)
          </label>
          <label style={lab}>
            <input
              type="checkbox"
              checked={project.auto_merge_agent_enabled === true}
              onChange={(e) =>
                setProject((p) =>
                  p ? { ...p, auto_merge_agent_enabled: e.target.checked } : p,
                )
              }
            />{" "}
            Auto-merge agent: periodically try to merge every open VulnWatch PR (stops when none remain)
          </label>
          <label style={{ ...lab, flexDirection: "column", alignItems: "flex-start", gap: 4 }}>
            <span style={{ color: "var(--muted)", fontSize: 12 }}>
              Project <Term term="exposure">exposure</Term> (feeds composite{" "}
              <Term term="risk-score">risk score</Term>)
            </span>
            <select
              value={project.exposure ?? ""}
              onChange={(e) => {
                const v = e.target.value;
                setProject((p) =>
                  p
                    ? {
                        ...p,
                        exposure:
                          v === "" ? null : (v as "internet_facing" | "internal" | "dev"),
                      }
                    : p,
                );
              }}
              style={{
                padding: "4px 8px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 13,
              }}
            >
              <option value="">Unset (treated as internal)</option>
              <option value="internet_facing">Internet-facing</option>
              <option value="internal">Internal</option>
              <option value="dev">Dev / sandbox</option>
            </select>
          </label>
          <label style={{ ...lab, flexDirection: "column", alignItems: "flex-start", gap: 4 }}>
            <span style={{ color: "var(--muted)", fontSize: 12 }}>
              <Term term="business-criticality">Business criticality</Term> (1=throw-away, 5=mission-critical)
            </span>
            <select
              value={project.business_criticality ?? ""}
              onChange={(e) => {
                const v = e.target.value;
                setProject((p) =>
                  p ? { ...p, business_criticality: v === "" ? null : Number(v) } : p,
                );
              }}
              style={{
                padding: "4px 8px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 13,
              }}
            >
              <option value="">Unset (treated as 3)</option>
              <option value="1">1 — throw-away</option>
              <option value="2">2 — low</option>
              <option value="3">3 — standard</option>
              <option value="4">4 — important</option>
              <option value="5">5 — mission-critical</option>
            </select>
          </label>
          <button
            type="button"
            disabled={settingsBusy}
            onClick={async () => {
              if (!id || !project) return;
              setSettingsBusy(true);
              setSettingsMsg(null);
              try {
                const updated = await updateProject(id, {
                  auto_merge_enabled: !!project.auto_merge_enabled,
                  auto_merge_agent_enabled: !!project.auto_merge_agent_enabled,
                  min_pr_severity: project.min_pr_severity ?? "",
                  exposure: project.exposure ?? "",
                  business_criticality: project.business_criticality ?? 0,
                });
                setProject(updated);
                setSettingsMsg("Saved.");
                void reloadAutomation();
              } catch (err) {
                setSettingsMsg(err instanceof Error ? err.message : "Save failed");
              } finally {
                setSettingsBusy(false);
              }
            }}
            style={{
              marginTop: 8,
              padding: "0.4rem 0.85rem",
              borderRadius: 6,
              border: "none",
              background: settingsBusy ? "#3f3f46" : "var(--accent)",
              color: "#0a0a0f",
              fontWeight: 600,
              cursor: settingsBusy ? "not-allowed" : "pointer",
            }}
          >
            {settingsBusy ? "Saving…" : "Save settings"}
          </button>
          {settingsMsg && (
            <p style={{ marginTop: 6, fontSize: 12, color: "var(--muted)" }}>{settingsMsg}</p>
          )}
        </div>
      )}

      {id && panel === "export" && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "1rem 1.1rem",
            borderRadius: 10,
            border: "1px solid #27272f",
            background: "#111118",
            maxWidth: 720,
            fontSize: 13,
          }}
        >
          <h3 style={{ margin: "0 0 0.25rem", fontSize: 14, color: "#fafafa" }}>Export</h3>
          <p style={{ margin: "0 0 0.75rem", color: "var(--muted)", fontSize: 12 }}>
            Share triage decisions with downstream consumers. <Term term="vex">VEX</Term> formats encode which CVEs
            you've marked <em>not affected</em> / <em>fixed</em> / <em>under investigation</em> so a partner can
            ingest your triage state directly. Pick the format your consumer accepts.
          </p>
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <VexFormatButton projectId={id} fmt="openvex" label="OpenVEX (.json)" />
            <VexFormatButton projectId={id} fmt="cyclonedx" label="CycloneDX-VEX (.json)" />
            <VexFormatButton projectId={id} fmt="csaf" label="CSAF 2.0 (.json)" />
          </div>
        </div>
      )}

      {id && canTrigger && panel === "upload" && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "1rem 1.1rem",
            borderRadius: 10,
            border: "1px solid #27272f",
            background: "#111118",
            maxWidth: 720,
            fontSize: 13,
          }}
        >
          <h3 style={{ margin: "0 0 0.25rem", fontSize: 14, color: "#fafafa" }}>Upload SBOM</h3>
          <p style={{ margin: "0 0 0.75rem", color: "var(--muted)", fontSize: 12 }}>
            Skip the clone + Syft + Trivy filesystem-scan stages and run the rest of the pipeline (
            <Term term="nested-osv">nested OSV</Term>, <Term term="ghsa-enrichment">GHSA enrichment</Term>,{" "}
            <Term term="risk-score">risk scoring</Term>) directly against an SBOM you already have. Useful for
            closed-source / binary artefacts and for customers handing you their CycloneDX or SPDX file.
          </p>
          <SbomUploadInput projectId={id} />
        </div>
      )}

      {automation && <AutoMergerPanel history={automation} />}
      {automationError && !automation && (
        <p style={{ color: "var(--muted)", fontSize: 12, marginTop: "1rem" }}>
          Auto-merger panel unavailable: {automationError}
        </p>
      )}

      {id && <ProjectTokensPanel projectId={id} canEdit={canTrigger} />}

      <h2 style={{ fontSize: 18, marginTop: "2rem" }}>Scan history</h2>
      <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8 }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
          <thead>
            <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
              <th style={{ padding: "0.65rem" }}>Status</th>
              <th style={{ padding: "0.65rem" }}>Created</th>
              <th style={{ padding: "0.65rem" }}>Components</th>
              <th style={{ padding: "0.65rem" }}>Findings</th>
              <th style={{ padding: "0.65rem" }}>Actions</th>
            </tr>
          </thead>
          <tbody>
            {scans.length === 0 ? (
              <tr>
                <td colSpan={6} style={{ padding: "1rem", color: "var(--muted)" }}>
                  No scans yet.
                </td>
              </tr>
            ) : (
              scans.map((s) => (
                <tr key={s.id} style={{ borderBottom: "1px solid #1f1f26" }}>
                  <td style={{ padding: "0.65rem" }}>
                    <ScanStatusBadge status={s.status} />
                  </td>
                  <td className="mono" style={{ padding: "0.65rem", color: "var(--muted)" }}>
                    {new Date(s.created_at).toLocaleString()}
                  </td>
                  <td style={{ padding: "0.65rem" }}>{s.total_components}</td>
                  <td style={{ padding: "0.65rem" }}>
                    {s.total_findings}
                    {s.critical_count > 0 && (
                      <span style={{ color: "var(--critical)", marginLeft: 6 }}>C:{s.critical_count}</span>
                    )}
                  </td>
                  <td style={{ padding: "0.65rem" }}>
                    <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                      <Link to={`/scans/${s.id}`} style={{ color: "var(--accent)" }}>
                        Open
                      </Link>
                      {canTrigger && (s.status === "pending" || s.status === "running") && (
                        <>
                          <button
                            type="button"
                            onClick={() => void onCancelScanRow(s.id, false)}
                            disabled={cancelBusy?.id === s.id}
                            style={{
                              padding: "0.2rem 0.45rem",
                              fontSize: 11,
                              borderRadius: 4,
                              border: "1px solid #7f1d1d",
                              background:
                                cancelBusy?.id === s.id && !cancelBusy.force ? "#3f3f46" : "#451a1a",
                              color: "#fecaca",
                              cursor: cancelBusy?.id === s.id ? "not-allowed" : "pointer",
                            }}
                          >
                            {cancelBusy?.id === s.id && !cancelBusy.force ? "…" : "Cancel"}
                          </button>
                          <button
                            type="button"
                            onClick={() => void onCancelScanRow(s.id, true)}
                            disabled={cancelBusy?.id === s.id}
                            title="SIGKILL subprocess and flip status now"
                            style={{
                              padding: "0.2rem 0.45rem",
                              fontSize: 11,
                              borderRadius: 4,
                              border: "1px solid #b91c1c",
                              background:
                                cancelBusy?.id === s.id && cancelBusy.force ? "#3f3f46" : "#7f1d1d",
                              color: "#fecaca",
                              fontWeight: 600,
                              cursor: cancelBusy?.id === s.id ? "not-allowed" : "pointer",
                            }}
                          >
                            {cancelBusy?.id === s.id && cancelBusy.force ? "…" : "Force"}
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function tabBtn(active: boolean): CSSProperties {
  return {
    padding: "0.5rem 0.9rem",
    borderRadius: 6,
    border: `1px solid ${active ? "var(--accent)" : "#3f3f46"}`,
    background: active ? "rgba(120, 200, 255, 0.08)" : "transparent",
    color: active ? "var(--accent)" : "var(--fg)",
    fontSize: 13,
    fontWeight: 600,
    cursor: "pointer",
  };
}

const lab: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: 8,
  marginBottom: 8,
  cursor: "pointer",
};

const labSmall: CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: 4,
  fontSize: 11,
  color: "var(--muted)",
};

const numIn: CSSProperties = {
  width: 72,
  padding: "4px 6px",
  borderRadius: 6,
  border: "1px solid #3f3f46",
  background: "#0a0a0f",
  color: "var(--fg)",
};


/** In-panel VEX format button — same handler as VexExportButton's
 * dropdown but flat so it lives on the Export tab without a popover. */
function VexFormatButton({
  projectId,
  fmt,
  label,
}: {
  projectId: string;
  fmt: VexFormat;
  label: string;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function onClick() {
    setBusy(true);
    setError(null);
    try {
      const { filename, blob } = await downloadProjectVex(projectId, fmt);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Export failed");
    } finally {
      setBusy(false);
    }
  }
  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
      <button
        type="button"
        onClick={() => void onClick()}
        disabled={busy}
        style={{
          padding: "0.4rem 0.85rem",
          borderRadius: 6,
          border: "1px solid #3f3f46",
          background: busy ? "#3f3f46" : "#0a0a0f",
          color: "var(--fg)",
          fontSize: 13,
          cursor: busy ? "not-allowed" : "pointer",
        }}
      >
        {busy ? "Exporting…" : label}
      </button>
      {error && <span style={{ fontSize: 11, color: "var(--critical)" }}>{error}</span>}
    </span>
  );
}

/** In-panel SBOM upload input — same handler as SbomUploadButton's
 * but laid out for a settings panel rather than a toolbar slot. */
function SbomUploadInput({ projectId }: { projectId: string }) {
  const navigate = useNavigate();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function onPick(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      const res = await uploadProjectSbom(projectId, file);
      navigate(`/scans/${res.scan_id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setBusy(false);
    }
  }
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
      <label
        style={{
          display: "inline-block",
          padding: "0.5rem 0.85rem",
          borderRadius: 6,
          border: "1px dashed #3f3f46",
          background: busy ? "#3f3f46" : "#0a0a0f",
          color: busy ? "var(--muted)" : "var(--fg)",
          fontSize: 13,
          cursor: busy ? "not-allowed" : "pointer",
          width: "fit-content",
        }}
      >
        {busy ? "Uploading…" : "Choose CycloneDX or SPDX file (.json)"}
        <input
          type="file"
          accept=".json,application/json"
          disabled={busy}
          onChange={(e) => void onPick(e)}
          style={{ display: "none" }}
        />
      </label>
      {error && <span style={{ fontSize: 12, color: "var(--critical)" }}>{error}</span>}
    </div>
  );
}

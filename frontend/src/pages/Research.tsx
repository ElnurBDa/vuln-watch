import { type CSSProperties, useCallback, useEffect, useState } from "react";

import {
  bulkCreateProjects,
  bulkCreateProjectsFromCsv,
  fetchProjects,
  massScanProjects,
  type BulkProjectInput,
  type ProjectOut,
  type ScanPipeline,
} from "../api/projects";
import {
  createCorpusReport,
  deleteCorpusReport,
  downloadResearchCsv,
  downloadRiskExportCsv,
  fetchAgentBrokerVsInproc,
  fetchAgentOutputEval,
  fetchAgentPrSuccess,
  fetchChatBenchmark,
  fetchCorpusReport,
  fetchReachabilityBenchmark,
  fetchReachabilityFollowup,
  fetchResearchSummary,
  fetchRiskAblation,
  fetchRiskLogreg,
  fetchDedupeAudit,
  fetchSbomQualityValidation,
  fetchSbomReproducibility,
  fetchScannerAgreement,
  fetchSlaBreachPredictor,
  fetchTyposquatBenchmark,
  listCorpusReports,
  type AgentBrokerVsInprocOut,
  type AgentOutputEvalOut,
  type AgentPrSuccessOut,
  type ChatBenchOut,
  type CorpusReportFull,
  type CorpusReportSummary,
  type DedupeAuditOut,
  type ReachabilityBenchOut,
  type ReachabilityFollowupOut,
  type ResearchProjectRow,
  type RiskAblationOut,
  type RiskLogregOut,
  type SbomQualityValOut,
  type SbomReproOut,
  type ScannerAgreementOut,
  type SlaPredictorOut,
  type TyposquatBenchOut,
} from "../api/research";
import { Markdown } from "../components/ui/Markdown";
import { useAuthStore } from "../store/auth";

const defaultMassPipeline: ScanPipeline = {
  syft_enabled: true,
  trivy_fs_enabled: true,
  full_git_clone: false,
  transitive_enabled: true,
  transitive_min_depth: 2,
  transitive_max_depth: 4,
  max_transitive_nodes: 500,
  crew_enabled: true,
  crew_include_nested_findings: true,
  crew_pr_enabled: false,
};

const lab: CSSProperties = {
  display: "flex",
  alignItems: "center",
  gap: 8,
  marginBottom: 6,
  cursor: "pointer",
  fontSize: 12,
};

type ResearchTab =
  | "summary"
  | "reports"
  | "risk"
  | "reach"
  | "typo"
  | "sbom"
  | "chat"
  | "agents"
  | "triage"
  | "ops";

const TAB_LABELS: Record<ResearchTab, string> = {
  summary: "Summary",
  reports: "Corpus reports",
  risk: "Risk score (A)",
  reach: "Reachability (B)",
  typo: "Typo-squat (C)",
  agents: "CrewAI agents (D)",
  chat: "Chat retrieval (E)",
  sbom: "SBOM / scanner (F)",
  triage: "Triage workflow (G)",
  ops: "Batch operations",
};

const TAB_ORDER_BASE: ResearchTab[] = [
  "summary",
  "reports",
  "risk",
  "reach",
  "typo",
  "agents",
  "chat",
  "sbom",
  "triage",
];

export function Research() {
  const role = useAuthStore((s) => s.user?.role);
  const canWrite = role === "admin" || role === "analyst";
  const [activeTab, setActiveTab] = useState<ResearchTab>("summary");

  const [rows, setRows] = useState<ResearchProjectRow[]>([]);
  const [generatedAt, setGeneratedAt] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [bulkJson, setBulkJson] = useState(
    '[\n  { "name": "Example", "description": "", "repo_url": "https://github.com/org/repo" }\n]',
  );
  const [bulkCsv, setBulkCsv] = useState(
    "repo_url,description,name\nhttps://github.com/org/repo,My study project,Study repo\n",
  );
  const [bulkFormat, setBulkFormat] = useState<"json" | "csv">("json");
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkMsg, setBulkMsg] = useState<string | null>(null);

  const [projects, setProjects] = useState<ProjectOut[]>([]);

  // Track A: risk-score validity
  const [riskProjectId, setRiskProjectId] = useState<string>("");
  const [riskTopK, setRiskTopK] = useState<number>(50);
  const [ablation, setAblation] = useState<RiskAblationOut | null>(null);
  const [logreg, setLogreg] = useState<RiskLogregOut | null>(null);
  const [riskBusy, setRiskBusy] = useState(false);
  const [riskMsg, setRiskMsg] = useState<string | null>(null);

  // Track B: reachability heuristic quality
  const [reachProjectId, setReachProjectId] = useState<string>("");
  const [reachBench, setReachBench] = useState<ReachabilityBenchOut | null>(null);
  const [reachFollowup, setReachFollowup] = useState<ReachabilityFollowupOut | null>(null);
  const [reachBusy, setReachBusy] = useState(false);
  const [reachMsg, setReachMsg] = useState<string | null>(null);

  // Track C: typosquat detector quality
  const [typoBench, setTypoBench] = useState<TyposquatBenchOut | null>(null);
  const [typoBusy, setTypoBusy] = useState(false);
  const [typoMsg, setTypoMsg] = useState<string | null>(null);

  // Track D: CrewAI agent evaluation
  const [agentProjectId, setAgentProjectId] = useState<string>("");
  const [agentPr, setAgentPr] = useState<AgentPrSuccessOut | null>(null);
  const [agentEval, setAgentEval] = useState<AgentOutputEvalOut | null>(null);
  const [agentBroker, setAgentBroker] = useState<AgentBrokerVsInprocOut | null>(null);
  const [agentBusy, setAgentBusy] = useState(false);
  const [agentMsg, setAgentMsg] = useState<string | null>(null);

  // Track E: chat retrieval benchmark
  const [chatTopK, setChatTopK] = useState<number>(15);
  const [chatBench, setChatBench] = useState<ChatBenchOut | null>(null);
  const [chatBusy, setChatBusy] = useState(false);
  const [chatMsg, setChatMsg] = useState<string | null>(null);

  // Track F: scanner / SBOM quality
  const [sbomProjectId, setSbomProjectId] = useState<string>("");
  const [sbomRepro, setSbomRepro] = useState<SbomReproOut | null>(null);
  const [sbomAgreement, setSbomAgreement] = useState<ScannerAgreementOut | null>(null);
  const [sbomQual, setSbomQual] = useState<SbomQualityValOut | null>(null);
  const [sbomBusy, setSbomBusy] = useState(false);
  const [sbomMsg, setSbomMsg] = useState<string | null>(null);

  // Track G: triage workflow analytics
  const [triageProjectId, setTriageProjectId] = useState<string>("");
  const [slaPredictor, setSlaPredictor] = useState<SlaPredictorOut | null>(null);
  const [dedupeAudit, setDedupeAudit] = useState<DedupeAuditOut | null>(null);
  const [triageBusy, setTriageBusy] = useState(false);
  const [triageMsg, setTriageMsg] = useState<string | null>(null);

  // Corpus reports — named, persisted infographic snapshots
  const [reportsList, setReportsList] = useState<CorpusReportSummary[]>([]);
  const [reportsListLoaded, setReportsListLoaded] = useState(false);
  const [activeReport, setActiveReport] = useState<CorpusReportFull | null>(null);
  const [activeReportId, setActiveReportId] = useState<string | null>(null);
  const [reportsBusy, setReportsBusy] = useState(false);
  const [reportsMsg, setReportsMsg] = useState<string | null>(null);
  const [newReportName, setNewReportName] = useState<string>("");
  const [newReportDesc, setNewReportDesc] = useState<string>("");

  const [massIds, setMassIds] = useState("");
  const [massPipeline, setMassPipeline] = useState<ScanPipeline>(defaultMassPipeline);
  const [massSequential, setMassSequential] = useState(true);
  const [massBusy, setMassBusy] = useState(false);
  const [massMsg, setMassMsg] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const s = await fetchResearchSummary();
      setRows(s.rows);
      setGeneratedAt(s.generated_at);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (!canWrite) return;
    void (async () => {
      try {
        setProjects(await fetchProjects());
      } catch {
        /* ignore */
      }
    })();
  }, [canWrite]);

  // Lazy-load the reports list the first time the user clicks the tab; after
  // that, refreshes happen via explicit user action (generate / delete).
  useEffect(() => {
    if (activeTab !== "reports" || reportsListLoaded) return;
    void (async () => {
      try {
        setReportsBusy(true);
        const items = await listCorpusReports();
        setReportsList(items);
        setReportsListLoaded(true);
      } catch (e) {
        setReportsMsg(e instanceof Error ? e.message : "Failed to load reports");
      } finally {
        setReportsBusy(false);
      }
    })();
  }, [activeTab, reportsListLoaded]);

  async function onGenerateReport() {
    const name = newReportName.trim();
    if (!name) {
      setReportsMsg("Name is required");
      return;
    }
    setReportsBusy(true);
    setReportsMsg("Generating report — figures render in the backend, ~5–10s…");
    try {
      const created = await createCorpusReport(name, newReportDesc.trim() || undefined);
      setNewReportName("");
      setNewReportDesc("");
      const items = await listCorpusReports();
      setReportsList(items);
      // auto-open the just-created report
      const full = await fetchCorpusReport(created.id);
      setActiveReport(full);
      setActiveReportId(created.id);
      setReportsMsg(`Created "${created.name}".`);
    } catch (e) {
      setReportsMsg(e instanceof Error ? e.message : "Generate failed");
    } finally {
      setReportsBusy(false);
    }
  }

  async function onOpenReport(id: string) {
    setActiveReportId(id);
    setActiveReport(null);
    setReportsBusy(true);
    setReportsMsg(null);
    try {
      const full = await fetchCorpusReport(id);
      setActiveReport(full);
    } catch (e) {
      setReportsMsg(e instanceof Error ? e.message : "Open failed");
    } finally {
      setReportsBusy(false);
    }
  }

  async function onDeleteReport(id: string) {
    if (!confirm("Delete this report? This cannot be undone.")) return;
    setReportsBusy(true);
    setReportsMsg(null);
    try {
      await deleteCorpusReport(id);
      const items = await listCorpusReports();
      setReportsList(items);
      if (activeReportId === id) {
        setActiveReport(null);
        setActiveReportId(null);
      }
      setReportsMsg("Report deleted.");
    } catch (e) {
      setReportsMsg(e instanceof Error ? e.message : "Delete failed");
    } finally {
      setReportsBusy(false);
    }
  }

  async function onCsv() {
    try {
      const blob = await downloadResearchCsv();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "vulnwatch-research.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : "CSV download failed");
    }
  }

  async function onBulk() {
    setBulkBusy(true);
    setBulkMsg(null);
    setError(null);
    try {
      let created: ProjectOut[];
      if (bulkFormat === "csv") {
        created = await bulkCreateProjectsFromCsv(bulkCsv);
      } else {
        const parsed = JSON.parse(bulkJson) as unknown;
        if (!Array.isArray(parsed)) throw new Error("JSON must be an array of projects");
        created = await bulkCreateProjects(parsed as BulkProjectInput[]);
      }
      setBulkMsg(`Created ${created.length} project(s).`);
      setProjects(await fetchProjects());
      await load();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Bulk create failed");
    } finally {
      setBulkBusy(false);
    }
  }

  async function onRunRiskAnalysis() {
    setRiskBusy(true);
    setRiskMsg(null);
    setError(null);
    try {
      const pid = riskProjectId.trim() || undefined;
      const [a, l] = await Promise.all([
        fetchRiskAblation(pid, riskTopK),
        fetchRiskLogreg(pid),
      ]);
      setAblation(a);
      setLogreg(l);
      setRiskMsg(`Analysis ran on ${a.n} scored finding(s).`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Risk analysis failed");
    } finally {
      setRiskBusy(false);
    }
  }

  async function onRunSbom() {
    setSbomBusy(true);
    setSbomMsg(null);
    setError(null);
    try {
      const pid = sbomProjectId.trim();
      const reproPromise = pid
        ? fetchSbomReproducibility(pid).catch((e) => ({ error: String(e), n_scans: 0 } as SbomReproOut))
        : Promise.resolve<SbomReproOut>({ n_scans: 0, note: "project_id required for F1" });
      const [repro, agree, qual] = await Promise.all([
        reproPromise,
        fetchScannerAgreement(pid || undefined),
        fetchSbomQualityValidation(pid || undefined),
      ]);
      setSbomRepro(repro);
      setSbomAgreement(agree);
      setSbomQual(qual);
      setSbomMsg(
        `Reproducibility: ${repro.n_scans} scans · agreement: ${agree.n_groups} CVE×pkg groups · quality: ${
          Object.values(qual.n_scans_by_bucket).reduce((s, v) => s + v, 0)
        } scans.`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "SBOM analysis failed");
    } finally {
      setSbomBusy(false);
    }
  }

  async function onRunTriage() {
    setTriageBusy(true);
    setTriageMsg(null);
    setError(null);
    try {
      const pid = triageProjectId.trim();
      const [predictor, audit] = await Promise.all([
        fetchSlaBreachPredictor(pid || undefined),
        fetchDedupeAudit(pid || undefined),
      ]);
      setSlaPredictor(predictor);
      setDedupeAudit(audit);
      const aucTxt =
        predictor.auc != null ? predictor.auc.toFixed(3) : "—";
      setTriageMsg(
        `SLA predictor: ${predictor.n_labelled} labelled findings, AUC=${aucTxt}. ` +
          `Dedupe: ${audit.summary.n_scans} scans, ${audit.candidate_false_merges.n} candidate false-merges.`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Triage analytics failed");
    } finally {
      setTriageBusy(false);
    }
  }

  async function onRunChatBench() {
    setChatBusy(true);
    setChatMsg(null);
    setError(null);
    try {
      const out = await fetchChatBenchmark(chatTopK);
      setChatBench(out);
      setChatMsg(
        `Ran ${out.n_queries} queries × ${Object.keys(out.summary).length} strategies on ${out.n_findings} findings.`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Chat benchmark failed");
    } finally {
      setChatBusy(false);
    }
  }

  async function onRunAgentEval() {
    setAgentBusy(true);
    setAgentMsg(null);
    setError(null);
    try {
      const pid = agentProjectId.trim() || undefined;
      const [pr, ev, br] = await Promise.all([
        fetchAgentPrSuccess(pid),
        fetchAgentOutputEval(pid),
        fetchAgentBrokerVsInproc(pid),
      ]);
      setAgentPr(pr);
      setAgentEval(ev);
      setAgentBroker(br);
      setAgentMsg(
        `Examined ${ev.n_findings_examined} findings · ${pr.overall.n_opened} PRs opened · ${
          br.modes.broker.n_scans + br.modes.inproc.n_scans
        } scans with crew stages.`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Agent evaluation failed");
    } finally {
      setAgentBusy(false);
    }
  }

  async function onRunTyposquat() {
    setTypoBusy(true);
    setTypoMsg(null);
    setError(null);
    try {
      const out = await fetchTyposquatBenchmark();
      setTypoBench(out);
      setTypoMsg(
        `Benchmark ran on ${out.n_cases} cases (${out.n_squat} squat / ${out.n_benign} benign).`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Typosquat benchmark failed");
    } finally {
      setTypoBusy(false);
    }
  }

  async function onRunReachability() {
    setReachBusy(true);
    setReachMsg(null);
    setError(null);
    try {
      const pid = reachProjectId.trim() || undefined;
      const [b, f] = await Promise.all([
        fetchReachabilityBenchmark(),
        fetchReachabilityFollowup(pid),
      ]);
      setReachBench(b);
      setReachFollowup(f);
      setReachMsg(
        `Benchmark: ${b.n_cases} cases · followup: ${f.n_findings_in_scope} findings in scope.`,
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Reachability analysis failed");
    } finally {
      setReachBusy(false);
    }
  }

  async function onRiskExportCsv() {
    setError(null);
    try {
      const blob = await downloadRiskExportCsv(riskProjectId.trim() || undefined);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "vulnwatch-risk-export.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : "CSV export failed");
    }
  }

  async function onMassScan() {
    setMassBusy(true);
    setMassMsg(null);
    setError(null);
    try {
      const ids = massIds
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (!ids.length) throw new Error("Enter at least one project id");
      const res = await massScanProjects({
        project_ids: ids,
        pipeline: massPipeline,
        sequential: massSequential,
      });
      setMassMsg(`${res.message} (${res.scan_ids.length} scans queued).`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Mass scan failed");
    } finally {
      setMassBusy(false);
    }
  }

  return (
    <div>
      <h1 style={{ marginTop: 0, fontFamily: "Syne, sans-serif" }}>Research</h1>
      <p style={{ color: "var(--muted)", maxWidth: 720 }}>
        Per-project stats from each project&apos;s latest <strong>completed</strong> scan: SBOM size, direct vs nested
        (transitive OSV) findings, and depth hints. Use CSV for offline analysis.
      </p>

      <div style={{ display: "flex", gap: 12, alignItems: "center", marginBottom: "1rem", flexWrap: "wrap" }}>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          style={{
            padding: "0.45rem 0.9rem",
            borderRadius: 8,
            border: "1px solid #3f3f46",
            background: "#111118",
            color: "var(--fg)",
            cursor: loading ? "not-allowed" : "pointer",
          }}
        >
          Refresh
        </button>
        <button
          type="button"
          onClick={() => void onCsv()}
          style={{
            padding: "0.45rem 0.9rem",
            borderRadius: 8,
            border: "none",
            background: "var(--accent)",
            color: "#0a0a0f",
            fontWeight: 600,
            cursor: "pointer",
          }}
        >
          Download CSV
        </button>
        {generatedAt && (
          <span className="mono" style={{ fontSize: 12, color: "var(--muted)" }}>
            Generated {new Date(generatedAt).toLocaleString()}
          </span>
        )}
      </div>

      {error && <p style={{ color: "var(--critical)" }}>{error}</p>}

      {/* Topic tab strip — keeps each research track in its own panel
          rather than scrolling through 1500 lines. State for each
          panel is preserved across tab switches because we render the
          inactive ones with display:none rather than unmounting. */}
      <div
        style={{
          display: "flex",
          gap: 4,
          flexWrap: "wrap",
          marginBottom: "1rem",
          borderBottom: "1px solid #27272f",
          paddingBottom: 6,
        }}
      >
        {[...TAB_ORDER_BASE, ...(canWrite ? ["ops" as const] : [])].map((tab) => (
          <button
            key={tab}
            type="button"
            onClick={() => setActiveTab(tab)}
            style={{
              padding: "0.4rem 0.85rem",
              borderRadius: 6,
              border: "1px solid",
              borderColor: activeTab === tab ? "var(--accent)" : "#3f3f46",
              background: activeTab === tab ? "var(--accent)" : "transparent",
              color: activeTab === tab ? "#0a0a0f" : "var(--muted)",
              fontWeight: activeTab === tab ? 600 : 400,
              fontSize: 12,
              cursor: "pointer",
            }}
          >
            {TAB_LABELS[tab]}
          </button>
        ))}
      </div>

      <TabPanel active={activeTab === "risk"}>
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 10,
          border: "1px solid #27272f",
          background: "#111118",
          maxWidth: 900,
        }}
      >
        <h2 style={{ fontSize: 16, marginTop: 0 }}>Risk-score validity</h2>
        <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
          Track A: per-component sensitivity (Spearman + Top-K shift) and a learned-weights logistic regression on
          labelled findings (<span className="mono">resolved/remediated/accepted</span> vs{" "}
          <span className="mono">false_positive</span>). Open findings are unlabelled and excluded from the fit.
        </p>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: "var(--muted)" }}>
            Project filter (id, blank = all):{" "}
            <input
              value={riskProjectId}
              onChange={(e) => setRiskProjectId(e.target.value)}
              placeholder="64f1a2b3c4d5e6f7a8b9c0d1"
              className="mono"
              style={{
                padding: "4px 6px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 12,
                width: 240,
              }}
            />
          </label>
          <label style={{ fontSize: 12, color: "var(--muted)" }}>
            Top K:{" "}
            <input
              type="number"
              value={riskTopK}
              min={1}
              max={1000}
              onChange={(e) => setRiskTopK(Math.max(1, Number(e.target.value) || 50))}
              className="mono"
              style={{
                padding: "4px 6px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 12,
                width: 80,
              }}
            />
          </label>
          <button
            type="button"
            disabled={riskBusy}
            onClick={() => void onRunRiskAnalysis()}
            style={{
              padding: "0.4rem 0.8rem",
              borderRadius: 6,
              border: "none",
              background: riskBusy ? "#3f3f46" : "var(--accent)",
              color: riskBusy ? "var(--muted)" : "#0a0a0f",
              fontWeight: 600,
              cursor: riskBusy ? "not-allowed" : "pointer",
            }}
          >
            {riskBusy ? "Running…" : "Run analysis"}
          </button>
          <button
            type="button"
            onClick={() => void onRiskExportCsv()}
            style={{
              padding: "0.4rem 0.8rem",
              borderRadius: 6,
              border: "1px solid #3f3f46",
              background: "#0a0a0f",
              color: "var(--fg)",
              cursor: "pointer",
            }}
          >
            Download per-finding CSV
          </button>
          {riskMsg && <span style={{ fontSize: 12, color: "var(--muted)" }}>{riskMsg}</span>}
        </div>

        {ablation && (
          <div style={{ marginTop: 12 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>
              Per-component ablation — n={ablation.n}, top K={ablation.top_k}
            </div>
            {ablation.note && (
              <p style={{ fontSize: 12, color: "var(--muted)", margin: "4px 0" }}>{ablation.note}</p>
            )}
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Component</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>n</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Spearman ρ (full vs ablated)</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Top-K kept</th>
                </tr>
              </thead>
              <tbody>
                {ablation.components.map((c) => (
                  <tr key={c.component} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{c.component}</td>
                    <td style={{ padding: "0.3rem 0.5rem" }}>{c.n}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {c.spearman.toFixed(4)}
                    </td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {c.topk_overlap}/{c.topk_k} ({(c.topk_fraction_kept * 100).toFixed(1)}%)
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {ablation.interpretation && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "6px 0 0" }}>{ablation.interpretation}</p>
            )}
          </div>
        )}

        {logreg && (
          <div style={{ marginTop: 16 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>
              Learned weights — labelled n={logreg.n_labelled} (real {logreg.n_real} / fp{" "}
              {logreg.n_false_positive})
            </div>
            {logreg.note && (
              <p style={{ fontSize: 12, color: "var(--muted)", margin: "4px 0" }}>{logreg.note}</p>
            )}
            {logreg.fit && logreg.auc && (
              <>
                <p style={{ fontSize: 12, color: "var(--muted)", margin: "4px 0" }}>
                  ROC-AUC learned <span className="mono">{logreg.auc.learned_model.toFixed(4)}</span> · current{" "}
                  <span className="mono">{logreg.auc.current_risk_score.toFixed(4)}</span> · Δ{" "}
                  <span
                    className="mono"
                    style={{
                      color: logreg.auc.delta > 0 ? "var(--accent)" : logreg.auc.delta < 0 ? "var(--critical)" : "var(--muted)",
                    }}
                  >
                    {logreg.auc.delta >= 0 ? "+" : ""}
                    {logreg.auc.delta.toFixed(4)}
                  </span>
                </p>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                  <thead>
                    <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Feature</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Weight (standardised)</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Weight (natural)</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Mean ± σ</th>
                    </tr>
                  </thead>
                  <tbody>
                    {logreg.fit.coefficients.map((c) => (
                      <tr key={c.feature} style={{ borderBottom: "1px solid #1f1f26" }}>
                        <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{c.feature}</td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                          {c.weight_standardised >= 0 ? "+" : ""}
                          {c.weight_standardised.toFixed(4)}
                        </td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                          {c.weight_natural >= 0 ? "+" : ""}
                          {c.weight_natural.toFixed(6)}
                        </td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem", color: "var(--muted)" }}>
                          {c.feature_mean.toFixed(2)} ± {c.feature_std.toFixed(2)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                <p style={{ fontSize: 11, color: "var(--muted)", margin: "6px 0 0" }}>
                  Intercept <span className="mono">{logreg.fit.intercept.toFixed(4)}</span>, epochs{" "}
                  {logreg.fit.epochs}, lr {logreg.fit.lr}, L2 {logreg.fit.l2}.
                </p>
              </>
            )}
            {logreg.interpretation && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "6px 0 0" }}>{logreg.interpretation}</p>
            )}
          </div>
        )}
      </div>

      </TabPanel>
      <TabPanel active={activeTab === "reach"}>
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 10,
          border: "1px solid #27272f",
          background: "#111118",
          maxWidth: 900,
        }}
      >
        <h2 style={{ fontSize: 16, marginTop: 0 }}>Reachability heuristic quality</h2>
        <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
          Track B: runs a labelled fixture corpus against the production grep classifier and the AST / invocation
          classifier, plus a real-evidence breakdown by reachability bucket on production data (does the
          demote-on-unreachable lever actually add signal?).
        </p>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: "var(--muted)" }}>
            Followup project filter:{" "}
            <input
              value={reachProjectId}
              onChange={(e) => setReachProjectId(e.target.value)}
              placeholder="64f1a2b3c4d5e6f7a8b9c0d1"
              className="mono"
              style={{
                padding: "4px 6px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 12,
                width: 240,
              }}
            />
          </label>
          <button
            type="button"
            disabled={reachBusy}
            onClick={() => void onRunReachability()}
            style={{
              padding: "0.4rem 0.8rem",
              borderRadius: 6,
              border: "none",
              background: reachBusy ? "#3f3f46" : "var(--accent)",
              color: reachBusy ? "var(--muted)" : "#0a0a0f",
              fontWeight: 600,
              cursor: reachBusy ? "not-allowed" : "pointer",
            }}
          >
            {reachBusy ? "Running…" : "Run benchmark + followup"}
          </button>
          {reachMsg && <span style={{ fontSize: 12, color: "var(--muted)" }}>{reachMsg}</span>}
        </div>

        {reachBench && (
          <div style={{ marginTop: 12 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>
              Benchmark — n={reachBench.n_cases} cases (strict ground truth: imported-but-not-invoked = unreachable)
            </div>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Classifier</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>TP/FP/FN/TN</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Precision</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Recall</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>F1</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Accuracy</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Runtime</th>
                </tr>
              </thead>
              <tbody>
                {[
                  { name: "grep (production)", s: reachBench.grep },
                  { name: "ast / invocation", s: reachBench.ast },
                ].map((r) => (
                  <tr key={r.name} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{r.name}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {r.s.tp}/{r.s.fp}/{r.s.fn}/{r.s.tn}
                    </td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{r.s.precision.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{r.s.recall.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{r.s.f1.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{r.s.accuracy.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem", color: "var(--muted)" }}>
                      {r.s.runtime_ms.toFixed(1)}ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            <details style={{ marginTop: 8 }}>
              <summary style={{ fontSize: 12, color: "var(--muted)", cursor: "pointer" }}>
                Per-case detail ({reachBench.cases.length} rows)
              </summary>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11, marginTop: 6 }}>
                <thead>
                  <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                    <th style={{ padding: "0.25rem 0.5rem" }}>case</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>truth</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>grep</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>ast (raw)</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>note</th>
                  </tr>
                </thead>
                <tbody>
                  {reachBench.cases.map((c) => (
                    <tr key={c.case_id} style={{ borderBottom: "1px solid #1f1f26" }}>
                      <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{c.case_id}</td>
                      <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{c.ground_truth}</td>
                      <td
                        className="mono"
                        style={{
                          padding: "0.25rem 0.5rem",
                          color: c.grep_correct ? "var(--accent)" : "var(--critical)",
                        }}
                      >
                        {c.grep_verdict}
                      </td>
                      <td
                        className="mono"
                        style={{
                          padding: "0.25rem 0.5rem",
                          color: c.ast_correct ? "var(--accent)" : "var(--critical)",
                        }}
                      >
                        {c.ast_verdict_raw}
                      </td>
                      <td style={{ padding: "0.25rem 0.5rem", color: "var(--muted)" }}>{c.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </details>
          </div>
        )}

        {reachFollowup && (
          <div style={{ marginTop: 16 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>
              Followup — n={reachFollowup.n_findings_in_scope} findings{" "}
              {reachFollowup.scope_project_id ? "(scoped)" : "(workspace-wide)"}
            </div>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Bucket</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>n</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>KEV rate</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>KEV-after-seen</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Real-status rate</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>FP rate</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>EPSS mean</th>
                </tr>
              </thead>
              <tbody>
                {(["reachable", "unreachable", "unknown"] as const).map((b) => {
                  const x = reachFollowup.buckets[b];
                  if (!x) return null;
                  return (
                    <tr key={b} style={{ borderBottom: "1px solid #1f1f26" }}>
                      <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{b}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{x.n}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                        {(x.kev_rate * 100).toFixed(2)}%
                      </td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                        {(x.kev_added_after_seen_rate * 100).toFixed(2)}%
                      </td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                        {(x.real_status_rate * 100).toFixed(2)}%
                      </td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                        {(x.false_positive_rate * 100).toFixed(2)}%
                      </td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem", color: "var(--muted)" }}>
                        {x.mean_epss_percentile === null ? "—" : x.mean_epss_percentile.toFixed(3)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {reachFollowup.headline_unreachable_vs_reachable && (
              <p style={{ fontSize: 12, color: "var(--muted)", margin: "6px 0 0" }}>
                Unreachable / reachable ratios — KEV{" "}
                <span className="mono">
                  {reachFollowup.headline_unreachable_vs_reachable.kev_rate_ratio_unreachable_over_reachable ?? "—"}
                </span>{" "}
                · KEV-after-seen{" "}
                <span className="mono">
                  {reachFollowup.headline_unreachable_vs_reachable.kev_added_after_seen_ratio_unreachable_over_reachable ?? "—"}
                </span>{" "}
                · real-status{" "}
                <span className="mono">
                  {reachFollowup.headline_unreachable_vs_reachable.real_status_ratio_unreachable_over_reachable ?? "—"}
                </span>
              </p>
            )}
            {reachFollowup.interpretation.map((line, i) => (
              <p key={i} style={{ fontSize: 11, color: "var(--muted)", margin: "4px 0 0" }}>
                {line}
              </p>
            ))}
          </div>
        )}
      </div>

      </TabPanel>
      <TabPanel active={activeTab === "typo"}>
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 10,
          border: "1px solid #27272f",
          background: "#111118",
          maxWidth: 900,
        }}
      >
        <h2 style={{ fontSize: 16, marginTop: 0 }}>Typo-squat detector quality</h2>
        <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
          Track C: runs the production Damerau-Levenshtein detector and a multi-signal ensemble against an in-tree
          labelled corpus of disclosed squats vs benign look-alikes (popular real packages whose names look squat-y
          but aren&apos;t).
        </p>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
          <button
            type="button"
            disabled={typoBusy}
            onClick={() => void onRunTyposquat()}
            style={{
              padding: "0.4rem 0.8rem",
              borderRadius: 6,
              border: "none",
              background: typoBusy ? "#3f3f46" : "var(--accent)",
              color: typoBusy ? "var(--muted)" : "#0a0a0f",
              fontWeight: 600,
              cursor: typoBusy ? "not-allowed" : "pointer",
            }}
          >
            {typoBusy ? "Running…" : "Run benchmark"}
          </button>
          {typoMsg && <span style={{ fontSize: 12, color: "var(--muted)" }}>{typoMsg}</span>}
        </div>

        {typoBench && (
          <div style={{ marginTop: 12 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>
              Production detector
            </div>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>TP/FP/FN/TN</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Precision</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Recall</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>F1</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Accuracy</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                    {typoBench.production_detector.tp}/{typoBench.production_detector.fp}/{typoBench.production_detector.fn}/{typoBench.production_detector.tn}
                  </td>
                  <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{typoBench.production_detector.precision.toFixed(3)}</td>
                  <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{typoBench.production_detector.recall.toFixed(3)}</td>
                  <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{typoBench.production_detector.f1.toFixed(3)}</td>
                  <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{typoBench.production_detector.accuracy.toFixed(3)}</td>
                </tr>
              </tbody>
            </table>

            <div style={{ fontSize: 13, color: "var(--fg)", marginTop: 12, marginBottom: 4 }}>
              Per-signal AUC + best-F1 cutoff (sorted by AUC)
            </div>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Signal</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Category</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>AUC</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Best F1</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Cutoff</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>P / R</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(typoBench.per_signal).map(([sig, info]) => (
                  <tr key={sig} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{sig}</td>
                    <td style={{ padding: "0.3rem 0.5rem", color: "var(--muted)" }}>{info.category}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{info.auc.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{info.best.f1.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{info.best.cutoff.toFixed(2)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {info.best.precision.toFixed(2)} / {info.best.recall.toFixed(2)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            <div style={{ marginTop: 12, fontSize: 13, color: "var(--fg)" }}>
              Ensembles
            </div>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Ensemble</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>AUC</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Best F1</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Cutoff</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>P / R</th>
                </tr>
              </thead>
              <tbody>
                {[
                  { name: "name-only (no metadata)", e: typoBench.name_only_ensemble },
                  { name: "full (with metadata)", e: typoBench.full_ensemble },
                ].map((row) => (
                  <tr key={row.name} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{row.name}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{row.e.auc.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{row.e.best.f1.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{row.e.best.cutoff.toFixed(2)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {row.e.best.precision.toFixed(2)} / {row.e.best.recall.toFixed(2)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            <details style={{ marginTop: 8 }}>
              <summary style={{ fontSize: 12, color: "var(--muted)", cursor: "pointer" }}>
                Per-case detail ({typoBench.cases.length} rows)
              </summary>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11, marginTop: 6 }}>
                <thead>
                  <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                    <th style={{ padding: "0.25rem 0.5rem" }}>case</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>label</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>candidate → target</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>prod fired</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>ensemble</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>note</th>
                  </tr>
                </thead>
                <tbody>
                  {typoBench.cases.map((c) => (
                    <tr key={c.case_id} style={{ borderBottom: "1px solid #1f1f26" }}>
                      <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{c.case_id}</td>
                      <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{c.label}</td>
                      <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>
                        {c.candidate} → {c.target}
                      </td>
                      <td
                        className="mono"
                        style={{
                          padding: "0.25rem 0.5rem",
                          color: c.production_correct ? "var(--accent)" : "var(--critical)",
                        }}
                      >
                        {c.production_fired ? "yes" : "no"}
                      </td>
                      <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{c.ensemble.toFixed(3)}</td>
                      <td style={{ padding: "0.25rem 0.5rem", color: "var(--muted)" }}>{c.note}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </details>

            {typoBench.interpretation && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "8px 0 0" }}>{typoBench.interpretation}</p>
            )}
          </div>
        )}
      </div>

      </TabPanel>
      <TabPanel active={activeTab === "sbom"}>
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 10,
          border: "1px solid #27272f",
          background: "#111118",
          maxWidth: 900,
        }}
      >
        <h2 style={{ fontSize: 16, marginTop: 0 }}>Scanner / SBOM quality</h2>
        <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
          Track F: SBOM reproducibility (F1, requires a project id), cross-source agreement on (CVE, package)
          groups (F2), and what the <span className="mono">sbom_quality</span> bucket actually correlates with (F3).
          All driven from existing scan + finding rows.
        </p>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: "var(--muted)" }}>
            Project filter (id; required for F1, optional for F2/F3):{" "}
            <input
              value={sbomProjectId}
              onChange={(e) => setSbomProjectId(e.target.value)}
              placeholder="64f1a2b3c4d5e6f7a8b9c0d1"
              className="mono"
              style={{
                padding: "4px 6px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 12,
                width: 280,
              }}
            />
          </label>
          <button
            type="button"
            disabled={sbomBusy}
            onClick={() => void onRunSbom()}
            style={{
              padding: "0.4rem 0.8rem",
              borderRadius: 6,
              border: "none",
              background: sbomBusy ? "#3f3f46" : "var(--accent)",
              color: sbomBusy ? "var(--muted)" : "#0a0a0f",
              fontWeight: 600,
              cursor: sbomBusy ? "not-allowed" : "pointer",
            }}
          >
            {sbomBusy ? "Running…" : "Run SBOM/scanner analysis"}
          </button>
          {sbomMsg && <span style={{ fontSize: 12, color: "var(--muted)" }}>{sbomMsg}</span>}
        </div>

        {sbomRepro && (
          <div style={{ marginTop: 12 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>F1 — Reproducibility</div>
            {sbomRepro.error && <p style={{ fontSize: 12, color: "var(--critical)" }}>Error: {sbomRepro.error}</p>}
            {sbomRepro.note && <p style={{ fontSize: 12, color: "var(--muted)" }}>{sbomRepro.note}</p>}
            {sbomRepro.summary && (
              <p style={{ fontSize: 12, color: "var(--muted)", margin: "0 0 6px" }}>
                {sbomRepro.n_scans} scans · pairwise Jaccard mean{" "}
                <span className="mono">{sbomRepro.summary.jaccard_mean ?? "—"}</span> · median{" "}
                <span className="mono">{sbomRepro.summary.jaccard_median ?? "—"}</span> · min{" "}
                <span className="mono">{sbomRepro.summary.jaccard_min ?? "—"}</span>
                {sbomRepro.flicker && (
                  <>
                    {" "}· flicker rate{" "}
                    <span className="mono">{(sbomRepro.flicker.flicker_rate * 100).toFixed(2)}%</span>{" "}
                    ({sbomRepro.flicker.n_components_flickering}/{sbomRepro.flicker.n_components_total})
                  </>
                )}
              </p>
            )}
            {sbomRepro.pairwise && sbomRepro.pairwise.length > 0 && (
              <details>
                <summary style={{ fontSize: 12, color: "var(--muted)", cursor: "pointer" }}>
                  Per-pair detail ({sbomRepro.pairwise.length} pairs)
                </summary>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11, marginTop: 6 }}>
                  <thead>
                    <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                      <th style={{ padding: "0.25rem 0.5rem" }}>From → To</th>
                      <th style={{ padding: "0.25rem 0.5rem" }}>Jaccard</th>
                      <th style={{ padding: "0.25rem 0.5rem" }}>Added</th>
                      <th style={{ padding: "0.25rem 0.5rem" }}>Removed</th>
                      <th style={{ padding: "0.25rem 0.5rem" }}>Upgrades</th>
                    </tr>
                  </thead>
                  <tbody>
                    {sbomRepro.pairwise.map((p, i) => (
                      <tr key={i} style={{ borderBottom: "1px solid #1f1f26" }}>
                        <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>
                          {p.from_scan.slice(-6)} → {p.to_scan.slice(-6)}
                        </td>
                        <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{p.jaccard.toFixed(3)}</td>
                        <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{p.n_added}</td>
                        <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{p.n_removed}</td>
                        <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{p.n_upgrades}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </details>
            )}
          </div>
        )}

        {sbomAgreement && (
          <div style={{ marginTop: 16 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>F2 — Cross-source agreement</div>
            {sbomAgreement.note && <p style={{ fontSize: 12, color: "var(--muted)" }}>{sbomAgreement.note}</p>}
            {sbomAgreement.source_coverage && (
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                <thead>
                  <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                    <th style={{ padding: "0.3rem 0.5rem" }}>Source</th>
                    <th style={{ padding: "0.3rem 0.5rem" }}>Groups flagged</th>
                    <th style={{ padding: "0.3rem 0.5rem" }}>Share</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(sbomAgreement.source_coverage).map(([s, v]) => (
                    <tr key={s} style={{ borderBottom: "1px solid #1f1f26" }}>
                      <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{s}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{v.n_groups}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{(v.share * 100).toFixed(1)}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {sbomAgreement.real_rate_by_agreement_count && (
              <>
                <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 8, marginBottom: 4 }}>
                  Real-rate vs source-count (multi-source consensus signal)
                </div>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                  <thead>
                    <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Sources agreeing</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>n labelled</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>real / fp</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>real-rate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(sbomAgreement.real_rate_by_agreement_count).map(([k, v]) => (
                      <tr key={k} style={{ borderBottom: "1px solid #1f1f26" }}>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{k}</td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{v.n_labelled}</td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{v.real} / {v.fp}</td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{(v.real_rate * 100).toFixed(1)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
          </div>
        )}

        {sbomQual && (
          <div style={{ marginTop: 16 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>F3 — sbom_quality validation</div>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Bucket</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Scans</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Mean components</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Mean findings</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Mean criticals</th>
                </tr>
              </thead>
              <tbody>
                {(["bad", "warn", "ok"] as const).map((b) => (
                  <tr key={b} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{b}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{sbomQual.n_scans_by_bucket[b] ?? 0}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {sbomQual.components[b]?.mean ?? "—"}
                    </td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {sbomQual.findings[b]?.mean ?? "—"}
                    </td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {sbomQual.criticals[b]?.mean ?? "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {sbomQual.interpretation && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "6px 0 0" }}>{sbomQual.interpretation}</p>
            )}
          </div>
        )}
      </div>

      </TabPanel>
      <TabPanel active={activeTab === "chat"}>
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 10,
          border: "1px solid #27272f",
          background: "#111118",
          maxWidth: 900,
        }}
      >
        <h2 style={{ fontSize: 16, marginTop: 0 }}>Chat-with-findings retrieval</h2>
        <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
          Track E: runs every retrieval strategy (production top-K-by-risk, BM25, exact-CVE, exact-package,
          token-Jaccard, hybrid) against an in-tree labelled Q&amp;A corpus. Reports recall@K + MRR overall and
          per query-category (identifier / symptom / aggregation).
        </p>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: "var(--muted)" }}>
            Top-K:{" "}
            <input
              type="number"
              value={chatTopK}
              min={1}
              max={50}
              onChange={(e) => setChatTopK(Math.max(1, Number(e.target.value) || 15))}
              className="mono"
              style={{
                padding: "4px 6px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 12,
                width: 80,
              }}
            />
          </label>
          <button
            type="button"
            disabled={chatBusy}
            onClick={() => void onRunChatBench()}
            style={{
              padding: "0.4rem 0.8rem",
              borderRadius: 6,
              border: "none",
              background: chatBusy ? "#3f3f46" : "var(--accent)",
              color: chatBusy ? "var(--muted)" : "#0a0a0f",
              fontWeight: 600,
              cursor: chatBusy ? "not-allowed" : "pointer",
            }}
          >
            {chatBusy ? "Running…" : "Run chat benchmark"}
          </button>
          {chatMsg && <span style={{ fontSize: 12, color: "var(--muted)" }}>{chatMsg}</span>}
        </div>

        {chatBench && (
          <div style={{ marginTop: 12 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>
              Per-strategy summary (sorted by MRR)
            </div>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Strategy</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>R@1</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>R@5</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>R@15</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>MRR</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(chatBench.summary).map(([s, m]) => (
                  <tr key={s} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{s}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{m.recall_at_1.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{m.recall_at_5.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{m.recall_at_15.toFixed(3)}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{m.mrr.toFixed(3)}</td>
                  </tr>
                ))}
              </tbody>
            </table>

            <div style={{ fontSize: 13, color: "var(--fg)", marginTop: 12, marginBottom: 4 }}>
              By query category
            </div>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Category</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Strategy</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>R@5</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>MRR</th>
                </tr>
              </thead>
              <tbody>
                {(["identifier", "symptom", "aggregation"] as const).flatMap((cat) =>
                  Object.entries(chatBench.by_category[cat]).map(([s, m]) => (
                    <tr key={`${cat}-${s}`} style={{ borderBottom: "1px solid #1f1f26" }}>
                      <td style={{ padding: "0.3rem 0.5rem", color: "var(--muted)" }}>
                        {cat} ({chatBench.categories[cat]})
                      </td>
                      <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{s}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{m.recall_at_5.toFixed(3)}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{m.mrr.toFixed(3)}</td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>

            <details style={{ marginTop: 8 }}>
              <summary style={{ fontSize: 12, color: "var(--muted)", cursor: "pointer" }}>
                Per-query detail ({chatBench.cases.length} questions)
              </summary>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11, marginTop: 6 }}>
                <thead>
                  <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                    <th style={{ padding: "0.25rem 0.5rem" }}>qid</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>question</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>cat</th>
                    <th style={{ padding: "0.25rem 0.5rem" }}>gold</th>
                    {Object.keys(chatBench.summary).map((s) => (
                      <th key={s} style={{ padding: "0.25rem 0.5rem" }}>
                        {s} R@5 / rank
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {chatBench.cases.map((c) => (
                    <tr key={c.qid} style={{ borderBottom: "1px solid #1f1f26" }}>
                      <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{c.qid}</td>
                      <td style={{ padding: "0.25rem 0.5rem" }}>{c.question}</td>
                      <td className="mono" style={{ padding: "0.25rem 0.5rem", color: "var(--muted)" }}>{c.category}</td>
                      <td className="mono" style={{ padding: "0.25rem 0.5rem" }}>{c.gold_ids.join(",")}</td>
                      {Object.keys(chatBench.summary).map((s) => {
                        const ps = c.per_strategy[s];
                        return (
                          <td
                            key={`${c.qid}-${s}`}
                            className="mono"
                            style={{
                              padding: "0.25rem 0.5rem",
                              color: ps?.recall_at_5 === 1.0 ? "var(--accent)" : ps?.recall_at_5 === 0 ? "var(--critical)" : "var(--fg)",
                            }}
                          >
                            {ps ? `${ps.recall_at_5.toFixed(2)} / ${ps.first_rank ?? "—"}` : "—"}
                          </td>
                        );
                      })}
                    </tr>
                  ))}
                </tbody>
              </table>
            </details>

            {chatBench.interpretation && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "8px 0 0" }}>{chatBench.interpretation}</p>
            )}
          </div>
        )}
      </div>

      </TabPanel>
      <TabPanel active={activeTab === "agents"}>
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 10,
          border: "1px solid #27272f",
          background: "#111118",
          maxWidth: 900,
        }}
      >
        <h2 style={{ fontSize: 16, marginTop: 0 }}>CrewAI agent evaluation</h2>
        <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
          Track D: end-to-end remediation PR merge rate (D2), coverage + hallucination + consistency on persisted
          agent output (D1), and broker vs in-process Crew per-stage latency comparison (D3) — all on production
          data already in the database.
        </p>
        <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginBottom: 8 }}>
          <label style={{ fontSize: 12, color: "var(--muted)" }}>
            Project filter (id, blank = all):{" "}
            <input
              value={agentProjectId}
              onChange={(e) => setAgentProjectId(e.target.value)}
              placeholder="64f1a2b3c4d5e6f7a8b9c0d1"
              className="mono"
              style={{
                padding: "4px 6px",
                borderRadius: 6,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 12,
                width: 240,
              }}
            />
          </label>
          <button
            type="button"
            disabled={agentBusy}
            onClick={() => void onRunAgentEval()}
            style={{
              padding: "0.4rem 0.8rem",
              borderRadius: 6,
              border: "none",
              background: agentBusy ? "#3f3f46" : "var(--accent)",
              color: agentBusy ? "var(--muted)" : "#0a0a0f",
              fontWeight: 600,
              cursor: agentBusy ? "not-allowed" : "pointer",
            }}
          >
            {agentBusy ? "Running…" : "Run agent evaluation"}
          </button>
          {agentMsg && <span style={{ fontSize: 12, color: "var(--muted)" }}>{agentMsg}</span>}
        </div>

        {agentPr && (
          <div style={{ marginTop: 12 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>D2 — Remediation PR success</div>
            <p style={{ fontSize: 12, color: "var(--muted)", margin: "0 0 6px" }}>
              Overall: {agentPr.overall.n_opened} PRs opened · merge rate{" "}
              <span className="mono">{(agentPr.overall.merge_rate * 100).toFixed(1)}%</span> ·
              auto-merge share <span className="mono">{(agentPr.overall.auto_merge_share * 100).toFixed(1)}%</span> ·
              closed-without-merge <span className="mono">{(agentPr.overall.closed_without_merge_rate * 100).toFixed(1)}%</span>
              {agentPr.overall.ttm_hours_median !== null && (
                <> · TTM median <span className="mono">{agentPr.overall.ttm_hours_median}h</span></>
              )}
            </p>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Group</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Bucket</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Opened</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Merge rate</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Auto-merge share</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Closed-no-merge</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>TTM median (h)</th>
                </tr>
              </thead>
              <tbody>
                {(["by_ecosystem", "by_severity", "by_kind"] as const).flatMap((groupKey) =>
                  Object.entries(agentPr[groupKey]).map(([k, b]) => (
                    <tr key={`${groupKey}-${k}`} style={{ borderBottom: "1px solid #1f1f26" }}>
                      <td style={{ padding: "0.3rem 0.5rem", color: "var(--muted)" }}>{groupKey.replace("by_", "")}</td>
                      <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{k}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{b.n_opened}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{(b.merge_rate * 100).toFixed(1)}%</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{(b.auto_merge_share * 100).toFixed(1)}%</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{(b.closed_without_merge_rate * 100).toFixed(1)}%</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                        {b.ttm_hours_median === null ? "—" : b.ttm_hours_median}
                      </td>
                    </tr>
                  )),
                )}
              </tbody>
            </table>
          </div>
        )}

        {agentEval && (
          <div style={{ marginTop: 16 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>D1 — Output evaluator</div>
            <p style={{ fontSize: 12, color: "var(--muted)", margin: "0 0 6px" }}>
              Examined {agentEval.n_findings_examined} findings · summary coverage{" "}
              <span className="mono">{(agentEval.coverage.with_agent_summary_rate * 100).toFixed(1)}%</span>{" "}
              · remediation coverage{" "}
              <span className="mono">{(agentEval.coverage.with_remediation_rate * 100).toFixed(1)}%</span>
            </p>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Channel</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>n</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Mean len</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Mean CVEs claimed</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Unsupported CVEs (mean)</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Unsupported pkgs (mean)</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Any-unsupported rate</th>
                </tr>
              </thead>
              <tbody>
                {[
                  { name: "agent_summary", e: agentEval.agent_summary },
                  { name: "remediation_suggestion", e: agentEval.remediation_suggestion },
                ].map((row) => (
                  <tr key={row.name} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{row.name}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{row.e.n}</td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {row.e.len_mean === null ? "—" : row.e.len_mean.toFixed(0)}
                    </td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {row.e.cves_claimed_mean === null ? "—" : row.e.cves_claimed_mean.toFixed(2)}
                    </td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {row.e.cves_unsupported_mean === null ? "—" : row.e.cves_unsupported_mean.toFixed(2)}
                    </td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {row.e.pkgs_unsupported_mean === null ? "—" : row.e.pkgs_unsupported_mean.toFixed(2)}
                    </td>
                    <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                      {(row.e.any_unsupported_rate * 100).toFixed(1)}%
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p style={{ fontSize: 11, color: "var(--muted)", margin: "6px 0 0" }}>
              Consistency proxy: {agentEval.consistency.n_dedupe_groups_with_multiple_outputs} dedupe groups with ≥2
              outputs · worst-pair edit distance median{" "}
              <span className="mono">
                {agentEval.consistency.worst_pair_edit_distance_median === null
                  ? "—"
                  : agentEval.consistency.worst_pair_edit_distance_median}
              </span>
            </p>
          </div>
        )}

        {agentBroker && (
          <div style={{ marginTop: 16 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>D3 — Broker vs in-process Crew</div>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Mode</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Scans</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Total crew sec (mean / median)</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Findings</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Summary cov</th>
                  <th style={{ padding: "0.3rem 0.5rem" }}>Remediation cov</th>
                </tr>
              </thead>
              <tbody>
                {(["broker", "inproc"] as const).map((mode) => {
                  const m = agentBroker.modes[mode];
                  return (
                    <tr key={mode} style={{ borderBottom: "1px solid #1f1f26" }}>
                      <td style={{ padding: "0.3rem 0.5rem", fontWeight: 600 }}>{mode}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{m.n_scans}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                        {m.total_crew_seconds.mean ?? "—"} / {m.total_crew_seconds.median ?? "—"}
                      </td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{m.n_findings_examined}</td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                        {(m.agent_summary_coverage * 100).toFixed(1)}%
                      </td>
                      <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                        {(m.remediation_coverage * 100).toFixed(1)}%
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            <p style={{ fontSize: 12, color: "var(--muted)", margin: "6px 0 0" }}>
              Broker / in-process speed ratio:{" "}
              <span className="mono">
                {agentBroker.headline.broker_over_inproc_speed_ratio ?? "—"}
              </span>{" "}
              · Δ summary coverage{" "}
              <span className="mono">
                {agentBroker.headline.agent_summary_coverage_delta_broker_minus_inproc ?? "—"}
              </span>{" "}
              · Δ remediation coverage{" "}
              <span className="mono">
                {agentBroker.headline.remediation_coverage_delta_broker_minus_inproc ?? "—"}
              </span>
            </p>
            {agentBroker.interpretation && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "4px 0 0" }}>{agentBroker.interpretation}</p>
            )}
          </div>
        )}
      </div>

      </TabPanel>
      <TabPanel active={activeTab === "triage"}>
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 10,
          border: "1px solid #27272f",
          background: "#111118",
        }}
      >
        <h2 style={{ fontSize: 16, margin: 0 }}>Triage workflow analytics</h2>
        <p style={{ color: "var(--muted)", fontSize: 12, marginTop: 4 }}>
          <strong>G1</strong>: train an L2 logistic regression on per-finding signals
          (severity / kind / age / exposure / criticality / reachability / KEV / EPSS)
          to predict the parent scan's <code>triage_sla_breached</code> flag.
          AUC ≥ 0.7 means the UI can mark "likely-to-breach" findings up front.
          {" "}
          <strong>G2</strong>: workspace-wide compression ratio (raw rows in vs distinct
          master findings out) plus a ranked list of candidate false-merges (master findings
          whose per-scan rows disagree on severity / fixed_version).
        </p>

        <div style={{ display: "flex", gap: "0.5rem", alignItems: "center", marginTop: "0.75rem" }}>
          <select
            value={triageProjectId}
            onChange={(e) => setTriageProjectId(e.target.value)}
            style={{
              padding: "0.4rem 0.5rem",
              background: "#0a0a0f",
              color: "var(--fg)",
              border: "1px solid #27272f",
              borderRadius: 6,
              fontSize: 12,
            }}
          >
            <option value="">(workspace — all projects)</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => void onRunTriage()}
            disabled={triageBusy}
            style={{
              padding: "0.4rem 0.85rem",
              borderRadius: 6,
              background: triageBusy ? "#27272f" : "#5856d6",
              color: "#fafafa",
              border: "none",
              cursor: triageBusy ? "wait" : "pointer",
              fontSize: 12,
            }}
          >
            {triageBusy ? "Running…" : "Run analytics"}
          </button>
          {triageMsg && (
            <span style={{ color: "var(--muted)", fontSize: 11 }}>{triageMsg}</span>
          )}
        </div>

        {slaPredictor && (
          <div style={{ marginTop: 16 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>
              G1 — SLA-breach predictor
            </div>
            {slaPredictor.fit ? (
              <>
                <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginBottom: 6 }}>
                  n_labelled={slaPredictor.n_labelled} · breach={slaPredictor.n_breach}
                  {" · "}clean={slaPredictor.n_clean}
                  {" · class balance="}
                  {(slaPredictor.class_balance_breach ?? 0).toFixed(3)}
                  {" · AUC="}
                  {slaPredictor.auc != null ? slaPredictor.auc.toFixed(3) : "—"}
                </div>
                <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
                  <thead>
                    <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Feature</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Std. weight</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Natural weight</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Mean</th>
                      <th style={{ padding: "0.3rem 0.5rem" }}>Std</th>
                    </tr>
                  </thead>
                  <tbody>
                    {slaPredictor.fit.coefficients.map((c) => (
                      <tr key={c.feature} style={{ borderBottom: "1px solid #1f1f26" }}>
                        <td style={{ padding: "0.3rem 0.5rem" }}>{c.feature}</td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{c.weight_standardised.toFixed(3)}</td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{c.weight_natural.toFixed(5)}</td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{c.feature_mean.toFixed(3)}</td>
                        <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{c.feature_std.toFixed(3)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            ) : (
              <p style={{ fontSize: 11, color: "var(--muted)" }}>
                {slaPredictor.note ?? "no labelled data yet"}
              </p>
            )}
            {slaPredictor.interpretation && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "6px 0 0" }}>{slaPredictor.interpretation}</p>
            )}
          </div>
        )}

        {dedupeAudit && (
          <div style={{ marginTop: 20 }}>
            <div style={{ fontSize: 13, color: "var(--fg)", marginBottom: 4 }}>
              G2 — Dedupe efficacy audit
            </div>
            {dedupeAudit.summary.n_scans > 0 ? (
              <div className="mono" style={{ fontSize: 11, color: "var(--muted)", marginBottom: 8 }}>
                scans={dedupeAudit.summary.n_scans} · raw rows={dedupeAudit.summary.raw_rows_total ?? "—"}
                {" · distinct="}{dedupeAudit.summary.distinct_rows_total ?? "—"}
                {" · compression="}{dedupeAudit.summary.compression_ratio ?? "—"}
                {" · per-scan ratio mean="}{dedupeAudit.summary.per_scan_ratio_mean ?? "—"}
                {" / median="}{dedupeAudit.summary.per_scan_ratio_median ?? "—"}
              </div>
            ) : (
              <p style={{ fontSize: 11, color: "var(--muted)" }}>
                {dedupeAudit.summary.note ?? "no scan data"}
              </p>
            )}

            {dedupeAudit.candidate_false_merges.n > 0 && (
              <>
                <div style={{ fontSize: 12, color: "var(--fg)", margin: "6px 0 4px" }}>
                  Candidate false-merges ({dedupeAudit.candidate_false_merges.n})
                </div>
                <div style={{ overflowX: "auto" }}>
                  <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11 }}>
                    <thead>
                      <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                        <th style={{ padding: "0.3rem 0.5rem" }}>CVE / kind</th>
                        <th style={{ padding: "0.3rem 0.5rem" }}>Package</th>
                        <th style={{ padding: "0.3rem 0.5rem" }}>Severities</th>
                        <th style={{ padding: "0.3rem 0.5rem" }}>Fixed versions</th>
                        <th style={{ padding: "0.3rem 0.5rem" }}>Scans</th>
                      </tr>
                    </thead>
                    <tbody>
                      {dedupeAudit.candidate_false_merges.items.slice(0, 20).map((c) => (
                        <tr key={c.finding_id} style={{ borderBottom: "1px solid #1f1f26" }}>
                          <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                            {c.cve_id ?? c.kind}
                          </td>
                          <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{c.package_name ?? "—"}</td>
                          <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>
                            {c.distinct_severities_observed.join(", ") || "—"}
                          </td>
                          <td className="mono" style={{ padding: "0.3rem 0.5rem", maxWidth: 240, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {c.distinct_fixed_versions_observed.join(", ") || "—"}
                          </td>
                          <td className="mono" style={{ padding: "0.3rem 0.5rem" }}>{c.n_scans_grouped}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            )}
            {dedupeAudit.interpretation && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "8px 0 0" }}>{dedupeAudit.interpretation}</p>
            )}
          </div>
        )}
      </div>
      </TabPanel>
      <TabPanel active={activeTab === "ops"}>
      {canWrite && (
        <div
          style={{
            marginBottom: "1.5rem",
            padding: "1rem",
            borderRadius: 10,
            border: "1px solid #27272f",
            background: "#111118",
            maxWidth: 900,
          }}
        >
          <h2 style={{ fontSize: 16, marginTop: 0 }}>Batch operations</h2>
          <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
            Mass scan can run sequentially (ordered) or parallel (faster with multiple workers). Tune pipeline and mode
            below before queueing.
          </p>
          <div style={{ marginBottom: "1rem" }}>
            <div style={{ display: "flex", gap: 16, marginBottom: 8, flexWrap: "wrap", alignItems: "center" }}>
              <span style={{ fontSize: 12, color: "var(--muted)" }}>Bulk import format:</span>
              <label style={{ fontSize: 12, color: "var(--fg)", cursor: "pointer" }}>
                <input
                  type="radio"
                  name="bulkfmt"
                  checked={bulkFormat === "json"}
                  onChange={() => setBulkFormat("json")}
                />{" "}
                JSON
              </label>
              <label style={{ fontSize: 12, color: "var(--fg)", cursor: "pointer" }}>
                <input
                  type="radio"
                  name="bulkfmt"
                  checked={bulkFormat === "csv"}
                  onChange={() => setBulkFormat("csv")}
                />{" "}
                CSV
              </label>
            </div>
            {bulkFormat === "json" ? (
              <>
                <label style={{ fontSize: 12, color: "var(--muted)", display: "block", marginBottom: 6 }}>
                  JSON array of projects: name, description?, repo_url, github_token?
                </label>
                <textarea
                  value={bulkJson}
                  onChange={(e) => setBulkJson(e.target.value)}
                  rows={6}
                  className="mono"
                  style={{
                    width: "100%",
                    maxWidth: "100%",
                    padding: 8,
                    borderRadius: 8,
                    border: "1px solid #3f3f46",
                    background: "#0a0a0f",
                    color: "var(--fg)",
                    fontSize: 12,
                  }}
                />
              </>
            ) : (
              <>
                <label style={{ fontSize: 12, color: "var(--muted)", display: "block", marginBottom: 6 }}>
                  CSV with header row. Required column: <span className="mono">repo_url</span> (aliases: url, repo_path,
                  repository, git_url). Optional: name, description, github_token.
                </label>
                <textarea
                  value={bulkCsv}
                  onChange={(e) => setBulkCsv(e.target.value)}
                  rows={8}
                  className="mono"
                  style={{
                    width: "100%",
                    maxWidth: "100%",
                    padding: 8,
                    borderRadius: 8,
                    border: "1px solid #3f3f46",
                    background: "#0a0a0f",
                    color: "var(--fg)",
                    fontSize: 12,
                  }}
                />
              </>
            )}
            <button
              type="button"
              disabled={bulkBusy}
              onClick={() => void onBulk()}
              style={{
                marginTop: 8,
                padding: "0.4rem 0.8rem",
                borderRadius: 6,
                border: "none",
                background: bulkBusy ? "#3f3f46" : "var(--accent)",
                color: bulkBusy ? "var(--muted)" : "#0a0a0f",
                fontWeight: 600,
                cursor: bulkBusy ? "not-allowed" : "pointer",
              }}
            >
              {bulkBusy ? "Creating…" : "Create projects"}
            </button>
            {bulkMsg && <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 8 }}>{bulkMsg}</p>}
          </div>
          <div
            style={{
              marginBottom: "1rem",
              padding: "0.75rem",
              borderRadius: 8,
              border: "1px solid #27272f",
              background: "#0a0a0f",
            }}
          >
            <div style={{ fontSize: 12, color: "var(--muted)", marginBottom: 8 }}>Mass-scan pipeline</div>
            <label style={lab}>
              <input
                type="checkbox"
                checked={massPipeline.transitive_enabled === true}
                onChange={(e) => setMassPipeline((p) => ({ ...p, transitive_enabled: e.target.checked }))}
              />{" "}
              Nested OSV (transitive)
            </label>
            <label style={lab}>
              <input
                type="checkbox"
                checked={massPipeline.crew_enabled !== false}
                onChange={(e) => setMassPipeline((p) => ({ ...p, crew_enabled: e.target.checked }))}
              />{" "}
              CrewAI
            </label>
            <label style={lab}>
              <input
                type="checkbox"
                checked={massPipeline.crew_include_nested_findings === true}
                onChange={(e) =>
                  setMassPipeline((p) => ({ ...p, crew_include_nested_findings: e.target.checked }))
                }
              />{" "}
              Crew: include nested findings
            </label>
            <label style={lab}>
              <input
                type="checkbox"
                checked={massPipeline.crew_pr_enabled === true}
                onChange={(e) => setMassPipeline((p) => ({ ...p, crew_pr_enabled: e.target.checked }))}
              />{" "}
              Crew: open GitHub PRs
            </label>
            <label style={lab}>
              <input
                type="checkbox"
                checked={massPipeline.full_git_clone === true}
                onChange={(e) => setMassPipeline((p) => ({ ...p, full_git_clone: e.target.checked }))}
              />{" "}
              Full git clone
            </label>
            <label style={lab}>
              <input
                type="checkbox"
                checked={massSequential}
                onChange={(e) => setMassSequential(e.target.checked)}
              />{" "}
              Sequential mode (off = parallel jobs across workers)
            </label>
          </div>
          <div>
            <label style={{ fontSize: 12, color: "var(--muted)", display: "block", marginBottom: 6 }}>
              Mass scan — project ids (comma or newline separated)
            </label>
            {projects.length > 0 && (
              <p style={{ fontSize: 11, color: "var(--muted)", margin: "0 0 6px" }}>
                Known ids: {projects.map((p) => p.id).join(", ")}
              </p>
            )}
            <textarea
              value={massIds}
              onChange={(e) => setMassIds(e.target.value)}
              rows={3}
              placeholder="64f1a2b3c4d5e6f7a8b9c0d1"
              className="mono"
              style={{
                width: "100%",
                maxWidth: "100%",
                padding: 8,
                borderRadius: 8,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
                fontSize: 12,
              }}
            />
            <button
              type="button"
              disabled={massBusy}
              onClick={() => void onMassScan()}
              style={{
                marginTop: 8,
                padding: "0.4rem 0.8rem",
                borderRadius: 6,
                border: "none",
                background: massBusy ? "#3f3f46" : "var(--accent)",
                color: massBusy ? "var(--muted)" : "#0a0a0f",
                fontWeight: 600,
                cursor: massBusy ? "not-allowed" : "pointer",
              }}
            >
              {massBusy ? "Queueing…" : "Queue mass scan"}
            </button>
            {massMsg && <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 8 }}>{massMsg}</p>}
          </div>
        </div>
      )}
      </TabPanel>
      <TabPanel active={activeTab === "summary"}>
      {loading ? (
        <p style={{ color: "var(--muted)" }}>Loading…</p>
      ) : (
        <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8 }}>
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
            <thead>
              <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                <th style={{ padding: "0.5rem" }}>Project</th>
                <th style={{ padding: "0.5rem" }}>SBOM pkgs</th>
                <th style={{ padding: "0.5rem" }}>Findings</th>
                <th style={{ padding: "0.5rem" }}>Direct</th>
                <th style={{ padding: "0.5rem" }}>Nested OSV</th>
                <th style={{ padding: "0.5rem" }}>Nested rows</th>
                <th style={{ padding: "0.5rem" }}>Transitive on</th>
                <th style={{ padding: "0.5rem" }}>C/H/M/L</th>
                <th style={{ padding: "0.5rem" }}>depth≥2</th>
                <th style={{ padding: "0.5rem" }}>depth≥3</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.project_id} style={{ borderBottom: "1px solid #1f1f26" }}>
                  <td style={{ padding: "0.5rem", maxWidth: 200 }}>
                    <div style={{ fontWeight: 600 }}>{r.project_name}</div>
                    <div className="mono" style={{ color: "var(--muted)", wordBreak: "break-all" }}>
                      {r.repo_url}
                    </div>
                  </td>
                  <td style={{ padding: "0.5rem" }}>{r.sbom_third_party_components}</td>
                  <td style={{ padding: "0.5rem" }}>{r.findings_total_last_scan}</td>
                  <td style={{ padding: "0.5rem" }}>{r.findings_trivy_direct}</td>
                  <td style={{ padding: "0.5rem" }}>{r.findings_nested_osv}</td>
                  <td style={{ padding: "0.5rem" }}>{r.nested_rows_emitted}</td>
                  <td style={{ padding: "0.5rem" }}>{r.transitive_pipeline_enabled ? "yes" : "no"}</td>
                  <td style={{ padding: "0.5rem" }} className="mono">
                    {r.critical_count}/{r.high_count}/{r.medium_count}/{r.low_count}
                  </td>
                  <td style={{ padding: "0.5rem" }}>{r.findings_depth_gte_2}</td>
                  <td style={{ padding: "0.5rem" }}>{r.findings_depth_gte_3}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      </TabPanel>
      <TabPanel active={activeTab === "reports"}>
        <CorpusReportsPanel
          canWrite={canWrite}
          list={reportsList}
          listLoaded={reportsListLoaded}
          active={activeReport}
          activeId={activeReportId}
          busy={reportsBusy}
          msg={reportsMsg}
          newName={newReportName}
          newDesc={newReportDesc}
          onChangeName={setNewReportName}
          onChangeDesc={setNewReportDesc}
          onGenerate={onGenerateReport}
          onOpen={onOpenReport}
          onDelete={onDeleteReport}
        />
      </TabPanel>
    </div>
  );
}

/** Tab-panel wrapper. We use display:none rather than conditional
 * mount so each panel keeps its local state across tab switches —
 * users come back to whatever they had loaded without re-fetching. */
function TabPanel({ active, children }: { active: boolean; children: React.ReactNode }) {
  return <div style={{ display: active ? "block" : "none" }}>{children}</div>;
}

type CorpusReportsPanelProps = {
  canWrite: boolean;
  list: CorpusReportSummary[];
  listLoaded: boolean;
  active: CorpusReportFull | null;
  activeId: string | null;
  busy: boolean;
  msg: string | null;
  newName: string;
  newDesc: string;
  onChangeName: (v: string) => void;
  onChangeDesc: (v: string) => void;
  onGenerate: () => void | Promise<void>;
  onOpen: (id: string) => void | Promise<void>;
  onDelete: (id: string) => void | Promise<void>;
};

function CorpusReportsPanel(p: CorpusReportsPanelProps) {
  const cardStyle: CSSProperties = {
    border: "1px solid #27272f",
    borderRadius: 8,
    padding: "1rem",
    background: "#0d0d12",
  };
  return (
    <div style={{ display: "grid", gap: "1rem" }}>
      <div style={cardStyle}>
        <h2 style={{ margin: 0, fontSize: 14 }}>Corpus reports</h2>
        <p style={{ marginTop: 6, marginBottom: 0, fontSize: 12, color: "var(--muted)" }}>
          Generate a named, persistent infographic snapshot of the workspace's
          current scan state — eight pre-computed figures (severity mix, source
          breakdown, SBOM-vs-findings scatter, KEV/EPSS quadrants, etc.) plus a
          synthesised markdown narrative. Each report is a frozen point-in-time
          view; older reports stay accessible from the list below.
        </p>
      </div>

      {p.canWrite && (
        <div style={cardStyle}>
          <h3 style={{ margin: 0, fontSize: 13 }}>Generate new report</h3>
          <div
            style={{
              display: "grid",
              gap: 8,
              marginTop: 10,
              gridTemplateColumns: "minmax(180px,1fr) minmax(280px,2fr) auto",
              alignItems: "end",
            }}
          >
            <label style={{ display: "block", fontSize: 12, color: "var(--muted)" }}>
              Name (required)
              <input
                type="text"
                value={p.newName}
                onChange={(e) => p.onChangeName(e.target.value)}
                placeholder="e.g. May 2026 baseline"
                style={{ width: "100%", marginTop: 4, padding: "0.4rem 0.6rem" }}
                disabled={p.busy}
              />
            </label>
            <label style={{ display: "block", fontSize: 12, color: "var(--muted)" }}>
              Description (optional)
              <input
                type="text"
                value={p.newDesc}
                onChange={(e) => p.onChangeDesc(e.target.value)}
                placeholder="What does this snapshot represent?"
                style={{ width: "100%", marginTop: 4, padding: "0.4rem 0.6rem" }}
                disabled={p.busy}
              />
            </label>
            <button
              type="button"
              onClick={() => void p.onGenerate()}
              disabled={p.busy || !p.newName.trim()}
              style={{
                padding: "0.55rem 1rem",
                background: "var(--accent)",
                color: "#0a0a0f",
                border: "none",
                borderRadius: 6,
                fontWeight: 600,
                cursor: p.busy ? "wait" : "pointer",
              }}
            >
              {p.busy ? "Working…" : "Generate"}
            </button>
          </div>
          {p.msg && (
            <p style={{ marginTop: 10, fontSize: 12, color: "var(--muted)" }}>{p.msg}</p>
          )}
        </div>
      )}

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "minmax(220px,280px) 1fr",
          gap: "1rem",
          alignItems: "start",
        }}
      >
        <div style={cardStyle}>
          <h3 style={{ margin: 0, fontSize: 13 }}>Reports</h3>
          {!p.listLoaded ? (
            <p style={{ fontSize: 12, color: "var(--muted)" }}>Loading…</p>
          ) : p.list.length === 0 ? (
            <p style={{ fontSize: 12, color: "var(--muted)" }}>
              No reports yet — generate one above.
            </p>
          ) : (
            <ul style={{ listStyle: "none", margin: 0, padding: 0 }}>
              {p.list.map((r) => {
                const sel = r.id === p.activeId;
                return (
                  <li
                    key={r.id}
                    style={{
                      borderTop: "1px solid #1f1f26",
                      padding: "0.5rem 0",
                      cursor: "pointer",
                      background: sel ? "#1a1a22" : "transparent",
                    }}
                    onClick={() => void p.onOpen(r.id)}
                  >
                    <div style={{ fontSize: 13, fontWeight: 600 }}>{r.name}</div>
                    <div style={{ fontSize: 11, color: "var(--muted)" }}>
                      {r.created_at
                        ? new Date(r.created_at).toLocaleString()
                        : "—"}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--muted)" }}>
                      {(r.stats?.findings_total ?? 0)} findings ·{" "}
                      {(r.stats?.projects ?? 0)} projects
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        <div>
          {!p.active ? (
            <div style={{ ...cardStyle, color: "var(--muted)", fontSize: 13 }}>
              {p.activeId ? "Loading report…" : "Select a report from the list."}
            </div>
          ) : (
            <CorpusReportView
              report={p.active}
              canDelete={p.canWrite}
              onDelete={() => void p.onDelete(p.active!.id)}
            />
          )}
        </div>
      </div>
    </div>
  );
}

function CorpusReportView({
  report,
  canDelete,
  onDelete,
}: {
  report: CorpusReportFull;
  canDelete: boolean;
  onDelete: () => void;
}) {
  const cardStyle: CSSProperties = {
    border: "1px solid #27272f",
    borderRadius: 8,
    padding: "1rem",
    background: "#0d0d12",
  };
  return (
    <div style={{ display: "grid", gap: "1rem" }}>
      <div style={cardStyle}>
        <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 16 }}>{report.name}</h2>
            <div style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
              {report.created_at
                ? `Generated ${new Date(report.created_at).toLocaleString()}`
                : ""}
              {report.description ? ` · ${report.description}` : ""}
            </div>
          </div>
          {canDelete && (
            <button
              type="button"
              onClick={onDelete}
              style={{
                padding: "0.4rem 0.8rem",
                background: "transparent",
                color: "var(--critical)",
                border: "1px solid var(--critical)",
                borderRadius: 6,
                fontSize: 12,
                cursor: "pointer",
              }}
            >
              Delete
            </button>
          )}
        </div>
      </div>

      {report.figures.map((f) => (
        <div key={f.key} style={cardStyle}>
          <h3 style={{ margin: 0, fontSize: 13 }}>{f.title}</h3>
          {f.caption && (
            <p style={{ fontSize: 12, color: "var(--muted)", margin: "4px 0 8px" }}>
              {f.caption}
            </p>
          )}
          <img
            src={`data:image/png;base64,${f.png_base64}`}
            alt={f.title}
            style={{ width: "100%", height: "auto", borderRadius: 4 }}
          />
        </div>
      ))}

      {report.narrative_md && (
        <div style={cardStyle}>
          <h3 style={{ margin: "0 0 8px", fontSize: 13 }}>Narrative</h3>
          <div style={{ fontSize: 13, color: "var(--fg)" }}>
            <Markdown>{report.narrative_md}</Markdown>
          </div>
        </div>
      )}
    </div>
  );
}

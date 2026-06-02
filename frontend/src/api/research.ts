import { apiFetch, parseJsonError } from "./http";

export type ResearchProjectRow = {
  project_id: string;
  project_name: string;
  repo_url: string;
  latest_scan_id: string | null;
  scan_completed_at: string | null;
  sbom_third_party_components: number;
  findings_total_last_scan: number;
  findings_trivy_direct: number;
  findings_nested_osv: number;
  nested_rows_emitted: number;
  transitive_pipeline_enabled: boolean;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  findings_depth_gte_2: number;
  findings_depth_gte_3: number;
};

export type ResearchSummary = {
  rows: ResearchProjectRow[];
  generated_at: string;
};

export async function fetchResearchSummary(): Promise<ResearchSummary> {
  const res = await apiFetch("/api/research/summary");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ResearchSummary;
}

/** Download CSV with current session (Bearer). */
export async function downloadResearchCsv(): Promise<Blob> {
  const res = await apiFetch("/api/research/summary?format=csv");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return res.blob();
}

// ─── Track A: risk-score validity ─────────────────────────────────────

export type RiskAblationComponent = {
  component: string;
  n: number;
  spearman: number;
  topk_overlap: number;
  topk_k: number;
  topk_fraction_kept: number;
  note?: string;
};

export type RiskAblationOut = {
  n: number;
  top_k: number;
  components: RiskAblationComponent[];
  interpretation?: string;
  note?: string;
};

export type RiskLogregCoeff = {
  feature: string;
  weight_standardised: number;
  weight_natural: number;
  feature_mean: number;
  feature_std: number;
};

export type RiskLogregOut = {
  n_labelled: number;
  n_real: number;
  n_false_positive: number;
  class_balance_real?: number;
  fit: {
    intercept: number;
    coefficients: RiskLogregCoeff[];
    epochs: number;
    lr: number;
    l2: number;
  } | null;
  auc?: {
    learned_model: number;
    current_risk_score: number;
    delta: number;
  };
  features: string[];
  note?: string;
  interpretation?: string;
};

function buildQuery(params: Record<string, string | number | undefined>): string {
  const qs = Object.entries(params)
    .filter(([, v]) => v !== undefined && v !== "")
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
    .join("&");
  return qs ? `?${qs}` : "";
}

export async function fetchRiskAblation(
  projectId?: string,
  topK = 50,
): Promise<RiskAblationOut> {
  const res = await apiFetch(
    `/api/research/risk-ablation${buildQuery({ project_id: projectId, top_k: topK })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as RiskAblationOut;
}

export async function fetchRiskLogreg(
  projectId?: string,
): Promise<RiskLogregOut> {
  const res = await apiFetch(
    `/api/research/risk-logreg${buildQuery({ project_id: projectId })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as RiskLogregOut;
}

export async function downloadRiskExportCsv(projectId?: string): Promise<Blob> {
  const res = await apiFetch(
    `/api/research/risk-export${buildQuery({ project_id: projectId, format: "csv" })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return res.blob();
}

// ─── Track B: reachability heuristic quality ───────────────────────────

export type ReachabilityBenchSummary = {
  n: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number;
  recall: number;
  f1: number;
  accuracy: number;
  runtime_ms: number;
  by_ecosystem: Record<string, {
    n: number;
    tp: number; fp: number; fn: number; tn: number;
    precision: number; recall: number; f1: number; accuracy: number;
  }>;
};

export type ReachabilityBenchCase = {
  case_id: string;
  ecosystem: string;
  package: string;
  ground_truth: string;
  grep_verdict: string;
  ast_verdict_raw: string;
  ast_verdict: string;
  grep_correct: boolean;
  ast_correct: boolean;
  note: string;
};

export type ReachabilityBenchOut = {
  n_cases: number;
  grep: ReachabilityBenchSummary;
  ast: ReachabilityBenchSummary;
  cases: ReachabilityBenchCase[];
  interpretation?: string;
};

export type ReachabilityFollowupBucket = {
  n: number;
  kev_count?: number;
  kev_rate: number;
  kev_added_after_seen_count?: number;
  kev_added_after_seen_rate: number;
  real_status_count?: number;
  real_status_rate: number;
  false_positive_count?: number;
  false_positive_rate: number;
  mean_epss_percentile: number | null;
  median_epss_percentile: number | null;
};

export type ReachabilityFollowupOut = {
  generated_at: string;
  scope_project_id: string | null;
  n_findings_in_scope: number;
  buckets: Record<string, ReachabilityFollowupBucket>;
  headline_unreachable_vs_reachable: {
    kev_rate_ratio_unreachable_over_reachable: number | null;
    kev_added_after_seen_ratio_unreachable_over_reachable: number | null;
    real_status_ratio_unreachable_over_reachable: number | null;
  };
  interpretation: string[];
};

export async function fetchReachabilityBenchmark(): Promise<ReachabilityBenchOut> {
  const res = await apiFetch("/api/research/reachability-benchmark");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ReachabilityBenchOut;
}

export async function fetchReachabilityFollowup(
  projectId?: string,
): Promise<ReachabilityFollowupOut> {
  const res = await apiFetch(
    `/api/research/reachability-followup${buildQuery({ project_id: projectId })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ReachabilityFollowupOut;
}

// ─── Track C: typosquat detector quality ───────────────────────────────

export type TyposquatProductionSummary = {
  n: number;
  tp: number;
  fp: number;
  fn: number;
  tn: number;
  precision: number;
  recall: number;
  f1: number;
  accuracy: number;
};

export type TyposquatPerSignal = Record<
  string,
  {
    auc: number;
    best: { cutoff: number; f1: number; precision: number; recall: number };
    category: "name" | "meta";
  }
>;

export type TyposquatEnsembleEval = {
  auc: number;
  best: { cutoff: number; f1: number; precision: number; recall: number };
  roc: Array<{ cutoff: number; tpr: number; fpr: number; f1: number }>;
  weights?: Record<string, number>;
};

export type TyposquatBenchCase = {
  case_id: string;
  ecosystem: string;
  candidate: string;
  target: string;
  label: "squat" | "benign";
  production_fired: boolean;
  production_correct: boolean;
  ensemble: number;
  ensemble_name_only: number;
  signals: Record<string, number>;
  note: string;
  has_meta: boolean;
};

export type TyposquatBenchOut = {
  n_cases: number;
  n_squat: number;
  n_benign: number;
  production_detector: TyposquatProductionSummary;
  per_signal: TyposquatPerSignal;
  name_only_ensemble: TyposquatEnsembleEval;
  full_ensemble: TyposquatEnsembleEval;
  cases: TyposquatBenchCase[];
  signal_categories: { name: string[]; meta: string[] };
  interpretation?: string;
};

export async function fetchTyposquatBenchmark(): Promise<TyposquatBenchOut> {
  const res = await apiFetch("/api/research/typosquat-benchmark");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as TyposquatBenchOut;
}

// ─── Track D: CrewAI agent evaluation ──────────────────────────────────

export type AgentPrBucket = {
  n_opened: number;
  n_merged?: number;
  n_auto_merged?: number;
  n_external_merged?: number;
  n_closed_without_merge?: number;
  n_open?: number;
  merge_rate: number;
  auto_merge_share: number;
  external_merge_share: number;
  closed_without_merge_rate: number;
  open_rate: number;
  ttm_hours_mean: number | null;
  ttm_hours_median: number | null;
};

export type AgentPrSuccessOut = {
  scope_project_id: string | null;
  overall: AgentPrBucket;
  by_ecosystem: Record<string, AgentPrBucket>;
  by_severity: Record<string, AgentPrBucket>;
  by_kind: Record<string, AgentPrBucket>;
  interpretation?: string;
};

export type AgentOutputEvalOut = {
  scope_project_id: string | null;
  n_findings_examined: number;
  coverage: {
    with_agent_summary_rate: number;
    with_remediation_rate: number;
    n_with_agent_summary: number;
    n_with_remediation: number;
  };
  agent_summary: {
    n: number;
    len_mean: number | null;
    len_median: number | null;
    cves_claimed_mean: number | null;
    pkgs_claimed_mean: number | null;
    cves_unsupported_mean: number | null;
    pkgs_unsupported_mean: number | null;
    any_unsupported_rate: number;
  };
  remediation_suggestion: {
    n: number;
    len_mean: number | null;
    len_median: number | null;
    cves_claimed_mean: number | null;
    pkgs_claimed_mean: number | null;
    cves_unsupported_mean: number | null;
    pkgs_unsupported_mean: number | null;
    any_unsupported_rate: number;
  };
  consistency: {
    n_dedupe_groups_with_multiple_outputs: number;
    worst_pair_edit_distance_mean: number | null;
    worst_pair_edit_distance_median: number | null;
    note?: string;
  };
  interpretation?: string;
};

export type AgentBrokerVsInprocMode = {
  n_scans: number;
  total_crew_seconds: { n: number; mean: number | null; median: number | null; min: number | null; max: number | null };
  per_stage_seconds: Record<
    string,
    { n: number; mean: number | null; median: number | null; min: number | null; max: number | null }
  >;
  n_findings_examined: number;
  agent_summary_coverage: number;
  remediation_coverage: number;
};

export type AgentBrokerVsInprocOut = {
  scope_project_id: string | null;
  modes: { broker: AgentBrokerVsInprocMode; inproc: AgentBrokerVsInprocMode };
  headline: {
    broker_over_inproc_speed_ratio: number | null;
    agent_summary_coverage_delta_broker_minus_inproc: number | null;
    remediation_coverage_delta_broker_minus_inproc: number | null;
  };
  interpretation?: string;
};

export async function fetchAgentPrSuccess(projectId?: string): Promise<AgentPrSuccessOut> {
  const res = await apiFetch(
    `/api/research/agent-pr-success${buildQuery({ project_id: projectId })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as AgentPrSuccessOut;
}

export async function fetchAgentOutputEval(projectId?: string): Promise<AgentOutputEvalOut> {
  const res = await apiFetch(
    `/api/research/agent-output-eval${buildQuery({ project_id: projectId })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as AgentOutputEvalOut;
}

export async function fetchAgentBrokerVsInproc(projectId?: string): Promise<AgentBrokerVsInprocOut> {
  const res = await apiFetch(
    `/api/research/agent-broker-vs-inproc${buildQuery({ project_id: projectId })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as AgentBrokerVsInprocOut;
}

// ─── Track E: chat retrieval benchmark ─────────────────────────────────

export type ChatBenchStrategySummary = {
  recall_at_1: number;
  recall_at_5: number;
  recall_at_15: number;
  mrr: number;
};

export type ChatBenchPerStrategyCase = {
  retrieved: string[];
  recall_at_5: number;
  first_rank: number | null;
};

export type ChatBenchCase = {
  qid: string;
  question: string;
  category: "identifier" | "symptom" | "aggregation";
  gold_ids: string[];
  note: string;
  per_strategy: Record<string, ChatBenchPerStrategyCase>;
};

export type ChatBenchOut = {
  n_queries: number;
  n_findings: number;
  top_k: number;
  categories: { identifier: number; symptom: number; aggregation: number };
  summary: Record<string, ChatBenchStrategySummary>;
  by_category: Record<
    "identifier" | "symptom" | "aggregation",
    Record<string, { recall_at_5: number; mrr: number }>
  >;
  cases: ChatBenchCase[];
  interpretation?: string;
};

export async function fetchChatBenchmark(topK = 15): Promise<ChatBenchOut> {
  const res = await apiFetch(`/api/research/chat-benchmark${buildQuery({ top_k: topK })}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ChatBenchOut;
}

// ─── Track F: scanner / SBOM quality ───────────────────────────────────

export type SbomReproPair = {
  from_scan: string;
  to_scan: string;
  jaccard: number;
  n_added: number;
  n_removed: number;
  n_upgrades: number;
  n_a: number;
  n_b: number;
};

export type SbomReproOut = {
  project_id?: string;
  project_name?: string;
  repo_url?: string;
  n_scans: number;
  scans?: Array<{
    scan_id: string;
    completed_at: string | null;
    n_components: number;
    sbom_quality: string | null;
  }>;
  pairwise?: SbomReproPair[];
  summary?: {
    jaccard_mean: number | null;
    jaccard_median: number | null;
    jaccard_min: number | null;
    added_mean: number | null;
    removed_mean: number | null;
    upgraded_mean: number | null;
  };
  flicker?: {
    n_components_total: number;
    n_components_flickering: number;
    flicker_rate: number;
    top_flickers: Array<{ ident: string; appears_in: number; missing_in: number; pattern: string }>;
  };
  note?: string;
  error?: string;
  interpretation?: string;
};

export type ScannerAgreementOut = {
  scope_project_id: string | null;
  n_groups: number;
  source_coverage?: Record<string, { n_groups: number; share: number }>;
  agreement_distribution?: Record<string, number>;
  pairwise_overlap?: Record<string, Record<string, number>>;
  real_rate_by_agreement_count?: Record<
    string,
    { n_labelled: number; real: number; fp: number; real_rate: number }
  >;
  note?: string;
  interpretation?: string;
};

export type SbomQualityValOut = {
  scope_project_id: string | null;
  n_scans_by_bucket: Record<string, number>;
  components: Record<
    string,
    { n: number; mean: number | null; median: number | null; stdev: number | null; min: number | null; max: number | null }
  >;
  findings: Record<
    string,
    { n: number; mean: number | null; median: number | null; stdev: number | null; min: number | null; max: number | null }
  >;
  criticals: Record<
    string,
    { n: number; mean: number | null; median: number | null; stdev: number | null; min: number | null; max: number | null }
  >;
  highs: Record<
    string,
    { n: number; mean: number | null; median: number | null; stdev: number | null; min: number | null; max: number | null }
  >;
  pipeline_flag_distribution: Record<string, Record<string, Record<string, number>>>;
  ecosystem_skew: Record<string, Record<string, number>>;
  interpretation?: string;
};

export async function fetchSbomReproducibility(projectId: string, maxScans = 30): Promise<SbomReproOut> {
  const res = await apiFetch(
    `/api/research/sbom-reproducibility${buildQuery({ project_id: projectId, max_scans: maxScans })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as SbomReproOut;
}

export async function fetchScannerAgreement(projectId?: string): Promise<ScannerAgreementOut> {
  const res = await apiFetch(
    `/api/research/scanner-agreement${buildQuery({ project_id: projectId })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ScannerAgreementOut;
}

export async function fetchSbomQualityValidation(projectId?: string): Promise<SbomQualityValOut> {
  const res = await apiFetch(
    `/api/research/sbom-quality-validation${buildQuery({ project_id: projectId })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as SbomQualityValOut;
}

// ── Corpus reports ────────────────────────────────────────────────────────────

export type CorpusReportStats = {
  projects?: number;
  scans?: number;
  findings_total?: number;
  findings_open?: number;
  findings_fp?: number;
  sev_counts?: Record<string, number>;
  src_counts?: Record<string, number>;
  kev?: number;
  zero_finding_scans?: number;
  zero_component_scans?: number;
  max_findings_in_scan?: number;
  max_findings_project?: string;
  secrets_total?: number;
  typosquats_total?: number;
  nested_osv_total?: number;
  unique_cves?: number;
  median_risk?: number;
  median_epss?: number;
  depth_ge_2?: number;
};

export type CorpusReportSummary = {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  created_at: string | null;
  created_by: string | null;
  stats: CorpusReportStats;
};

export type CorpusReportFigure = {
  key: string;
  title: string;
  caption: string;
  png_base64: string;
};

export type CorpusReportFull = CorpusReportSummary & {
  figures: CorpusReportFigure[];
  narrative_md: string;
};

export async function listCorpusReports(): Promise<CorpusReportSummary[]> {
  const res = await apiFetch("/api/research/corpus-reports");
  if (!res.ok) throw new Error(await parseJsonError(res));
  const json = (await res.json()) as { items: CorpusReportSummary[]; count: number };
  return json.items ?? [];
}

export async function fetchCorpusReport(id: string): Promise<CorpusReportFull> {
  const res = await apiFetch(`/api/research/corpus-reports/${encodeURIComponent(id)}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as CorpusReportFull;
}

export async function createCorpusReport(
  name: string,
  description?: string,
): Promise<CorpusReportSummary> {
  const res = await apiFetch("/api/research/corpus-reports", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ name, description }),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as CorpusReportSummary;
}

export async function deleteCorpusReport(id: string): Promise<void> {
  const res = await apiFetch(`/api/research/corpus-reports/${encodeURIComponent(id)}`, {
    method: "DELETE",
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
}

// ─── Track G1: SLA-breach predictor ────────────────────────────────────

export type SlaPredictorCoeff = {
  feature: string;
  weight_standardised: number;
  weight_natural: number;
  feature_mean: number;
  feature_std: number;
};

export type SlaPredictorOut = {
  n_total_findings: number;
  n_unlabelled: number;
  n_labelled: number;
  n_breach: number;
  n_clean: number;
  class_balance_breach?: number;
  fit: {
    intercept: number;
    coefficients: SlaPredictorCoeff[];
    epochs: number;
    lr: number;
    l2: number;
  } | null;
  auc?: number | null;
  features: string[];
  note?: string;
  interpretation?: string;
};

export async function fetchSlaBreachPredictor(
  projectId?: string,
): Promise<SlaPredictorOut> {
  const res = await apiFetch(
    `/api/research/sla-breach-predictor${buildQuery({ project_id: projectId })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as SlaPredictorOut;
}

// ─── Track G2: dedupe efficacy audit ───────────────────────────────────

export type DedupeAuditSummary = {
  n_scans: number;
  raw_rows_total?: number;
  distinct_rows_total?: number;
  compression_ratio?: number | null;
  rows_collapsed?: number;
  per_scan_ratio_mean?: number | null;
  per_scan_ratio_median?: number | null;
  per_scan_ratio_max?: number | null;
  note?: string;
};

export type DedupeAuditCandidate = {
  finding_id: string;
  project_id: string;
  dedupe_key: string;
  cve_id: string | null;
  package_name: string | null;
  kind: string;
  master_severity: string | null;
  master_fixed_version: string | null;
  distinct_severities_observed: string[];
  distinct_fixed_versions_observed: string[];
  n_scans_grouped: number;
  disagreement_rank: number;
};

export type DedupeAuditOut = {
  scope_project_id: string | null;
  summary: DedupeAuditSummary;
  candidate_false_merges: {
    n: number;
    items: DedupeAuditCandidate[];
  };
  interpretation?: string;
};

export async function fetchDedupeAudit(
  projectId?: string,
  candidateLimit = 50,
): Promise<DedupeAuditOut> {
  const res = await apiFetch(
    `/api/research/dedupe-audit${buildQuery({
      project_id: projectId,
      candidate_limit: candidateLimit,
    })}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as DedupeAuditOut;
}

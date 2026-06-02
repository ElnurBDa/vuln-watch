import { apiFetch, parseJsonError } from "./http";

export type FindingStatus = "open" | "accepted" | "resolved" | "false_positive" | "remediated";

export type FindingKind = "vulnerability" | "misconfig" | "secret";

export type FindingListItem = {
  id: string;
  scan_id: string;
  cve_id: string | null;
  severity: string | null;
  status: string;
  cvss_score: number | null;
  created_at: string | null;
  analysis_scope?: string | null;
  dependency_depth?: number | null;
  finding_source?: string | null;
  // Tier 1 #1 (PR2): composite risk + the inputs surfaced as UI badges.
  risk_score?: number | null;
  epss_percentile?: number | null;
  kev?: boolean | null;
  // Tier 1 #2: kind taxonomy (vulnerability / misconfig / secret).
  kind?: string | null;
  rule_id?: string | null;
  title?: string | null;
};

export type GlobalFindingsPage = {
  items: FindingListItem[];
  total: number;
  skip: number;
  limit: number;
};

export type SBOMComponentBrief = {
  id: string;
  name: string;
  version: string | null;
  purl: string | null;
};

export type FindingNote = {
  text: string;
  author_id: string;
  author_email: string;
  created_at: string;
};

export type FindingDetail = {
  id: string;
  scan_id: string;
  project_id: string;
  package_name: string | null;
  dedupe_key: string | null;
  component: SBOMComponentBrief | null;
  cve_id: string | null;
  severity: string | null;
  cvss_score: number | null;
  description: string | null;
  affected_versions: string | null;
  fixed_version: string | null;
  status: string;
  reachability: string | null;
  exploit_maturity: string | null;
  pr_url: string | null;
  pr_number: number | null;
  pr_triggered_at: string | null;
  pr_triggered_by: string | null;
  pr_head_sha?: string | null;
  pr_ci_status?: "pending" | "success" | "failure" | "neutral" | "timeout" | "unknown" | null;
  pr_ci_status_at?: string | null;
  pr_ci_checks?: Array<Record<string, unknown>>;
  pr_merge_commit_sha?: string | null;
  pr_auto_merged_at?: string | null;
  pr_state?: string | null;
  pr_merged?: boolean | null;
  pr_merged_at?: string | null;
  pr_closed_at?: string | null;
  pr_merged_by?: string | null;
  pr_merged_externally?: boolean | null;
  pr_closed_without_merge?: boolean | null;
  pr_state_checked_at?: string | null;
  agent_summary: string | null;
  remediation_suggestion: string | null;
  assigned_to: string | null;
  notes: FindingNote[];
  created_at: string | null;
  updated_at: string | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  remediated_at: string | null;
  analysis_scope?: string | null;
  dependency_depth?: number | null;
  dependency_chain?: string[] | null;
  finding_source?: string | null;
  // Tier 1 #1 (PR2): composite risk inputs + breakdown for the
  // "why this score" panel.
  epss_score?: number | null;
  epss_percentile?: number | null;
  kev?: boolean | null;
  kev_date_added?: string | null;
  risk_score?: number | null;
  risk_score_breakdown?: Record<string, unknown> | null;
  risk_scored_at?: string | null;
  // Tier 1 #2: kind / rule fields for misconfigs and secrets.
  kind?: string | null;
  rule_id?: string | null;
  title?: string | null;
  resolution?: string | null;
  file_path?: string | null;
  start_line?: number | null;
  end_line?: number | null;
};

export type IdentifierOp = "contains" | "equal" | "in" | "exists" | "missing";

export type ListFindingsParams = {
  skip?: number;
  limit?: number;
  severity?: string;
  status?: string;
  scan_id?: string;
  project_id?: string;
  scope?: "direct" | "nested" | "all";
  kind?: FindingKind;
  sort?: "risk_score" | "last_seen" | "updated_at";
  /** Keyword search across cve_id, package_name, rule_id, title, description. */
  q?: string;
  /** Per-column operator on the Identifier column (cve_id ∪ rule_id ∪ title). */
  identifier_op?: IdentifierOp;
  /** Value for identifier_op (ignored for exists / missing). For `in`,
   *  comma-separate the tokens. */
  identifier?: string;
};

function findingsQuery(params: ListFindingsParams): string {
  const q = new URLSearchParams();
  if (params.skip !== undefined) q.set("skip", String(params.skip));
  if (params.limit !== undefined) q.set("limit", String(params.limit));
  if (params.severity) q.set("severity", params.severity);
  if (params.status) q.set("status", params.status);
  if (params.scan_id) q.set("scan_id", params.scan_id);
  if (params.project_id) q.set("project_id", params.project_id);
  if (params.scope && params.scope !== "all") q.set("scope", params.scope);
  if (params.kind) q.set("kind", params.kind);
  if (params.sort) q.set("sort", params.sort);
  if (params.q && params.q.trim()) q.set("q", params.q.trim());
  if (params.identifier_op) {
    q.set("identifier_op", params.identifier_op);
    if (params.identifier && (params.identifier_op === "contains" || params.identifier_op === "equal" || params.identifier_op === "in")) {
      q.set("identifier", params.identifier);
    }
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

export async function fetchFindingsList(params: ListFindingsParams = {}): Promise<GlobalFindingsPage> {
  const q = findingsQuery(params);
  const res = await apiFetch(q ? `/api/findings/${q}` : "/api/findings/");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as GlobalFindingsPage;
}

export async function fetchFinding(id: string): Promise<FindingDetail> {
  const res = await apiFetch(`/api/findings/${encodeURIComponent(id)}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as FindingDetail;
}

export async function updateFindingStatus(id: string, status: FindingStatus): Promise<FindingDetail> {
  const res = await apiFetch(`/api/findings/${encodeURIComponent(id)}/status`, {
    method: "PUT",
    body: JSON.stringify({ status }),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as FindingDetail;
}

export async function addFindingNote(id: string, text: string): Promise<FindingDetail> {
  const res = await apiFetch(`/api/findings/${encodeURIComponent(id)}/notes`, {
    method: "POST",
    body: JSON.stringify({ text }),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as FindingDetail;
}

export async function assignFinding(id: string, assigned_to: string | null): Promise<FindingDetail> {
  const res = await apiFetch(`/api/findings/${encodeURIComponent(id)}/assign`, {
    method: "PUT",
    body: JSON.stringify({ assigned_to }),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as FindingDetail;
}

export type FindingPrTriggerResponse = {
  message: string;
  pr_url: string | null;
  pr_number: number | null;
};

export async function triggerFindingRemediationPr(id: string): Promise<FindingPrTriggerResponse> {
  const res = await apiFetch(`/api/findings/${encodeURIComponent(id)}/pr`, { method: "POST" });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as FindingPrTriggerResponse;
}

export type RefreshPrStateResult = {
  outcome: string;
  state?: string;
  merged?: boolean;
};

export async function refreshFindingPrState(id: string): Promise<RefreshPrStateResult> {
  const res = await apiFetch(
    `/api/findings/${encodeURIComponent(id)}/refresh-pr-state`,
    { method: "POST" },
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as RefreshPrStateResult;
}

import { apiFetch, getAccessToken, parseJsonError } from "./http";
import type { ScanPipeline } from "./projects";

export type SlsaPerImage = {
  image: string;
  checked: boolean;
  signed?: boolean;
  attested_any?: boolean;
  attested_provenance?: boolean;
  error?: string;
};

export type SlsaAttestations = {
  checked: boolean;
  total?: number;
  signed?: number;
  attested_provenance?: number;
  unsigned?: number;
  reason?: string;
  per_image?: SlsaPerImage[];
};

export type SbomQuality = {
  level: "ok" | "warn" | "bad";
  warnings: string[];
};

export type ScanDetail = {
  id: string;
  project_id: string;
  status: "pending" | "running" | "completed" | "failed" | "cancelled";
  triggered_by: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  sbom_path: string | null;
  total_components: number;
  total_findings: number;
  nested_finding_count?: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  error_message: string | null;
  crew_summary_text: string | null;
  crew_finished_at: string | null;
  crew_started_at: string | null;
  crew_error: string | null;
  sbom_quality: SbomQuality | null;
  slsa_attestations?: SlsaAttestations | null;
  pipeline?: ScanPipeline | null;
  cancel_requested?: boolean;
};

export type ScanPrLink = {
  finding_id: string;
  cve_id: string | null;
  package_name: string | null;
  pr_url: string;
  pr_number: number | null;
};

export type ScanIntelRow = {
  finding_id: string;
  cve_id: string | null;
  severity: string | null;
  status: string;
  package_name: string | null;
  pr_url: string | null;
  pr_number: number | null;
  agent_summary_excerpt: string | null;
  remediation_excerpt: string | null;
};

export type ScanAgentSummary = {
  crew_narrative: string | null;
  crew_finished_at: string | null;
  pull_requests: ScanPrLink[];
  finding_intel: ScanIntelRow[];
};

export type AgentPipelineStep = {
  role: string;
  status: string;
  ts: string | null;
  output_excerpt: string | null;
  error: string | null;
  duration_sec: number | null;
};

export type AgentLogEntry = {
  ts: string | null;
  message: string;
  role: string | null;
};

export type AgentActivity = {
  steps: AgentPipelineStep[];
  log: AgentLogEntry[];
  crew_started_at: string | null;
  crew_finished_at: string | null;
  crew_error: string | null;
  scan_status: string;
  findings_enriched: number;
  findings_with_reachability: number;
  policy_decisions: number;
  prs_opened: number;
  prs_merged: number;
};

export type SBOMComponentOut = {
  id: string;
  scan_id: string;
  name: string;
  version: string | null;
  purl: string | null;
  type: string | null;
  supplier: string | null;
  licenses: string[];
  language: string | null;
};

export type ComponentsPage = {
  items: SBOMComponentOut[];
  total: number;
  skip: number;
  limit: number;
};

export type FindingRow = {
  id: string;
  scan_id: string;
  cve_id: string | null;
  severity: string | null;
  status: string;
  cvss_score: number | null;
  analysis_scope?: string | null;
  dependency_depth?: number | null;
  finding_source?: string | null;
};

export type FindingsPage = {
  items: FindingRow[];
  total: number;
  skip: number;
  limit: number;
};

export async function fetchScan(scanId: string): Promise<ScanDetail> {
  const res = await apiFetch(`/api/scans/${scanId}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ScanDetail;
}

export async function cancelScan(
  scanId: string,
  opts?: { force?: boolean },
): Promise<void> {
  const q = opts?.force ? "?force=true" : "";
  const res = await apiFetch(`/api/scans/${scanId}/cancel${q}`, { method: "POST" });
  if (!res.ok) throw new Error(await parseJsonError(res));
}

export type ScanDeleteSummary = {
  scan_id: string;
  sbom_components_deleted: number;
  scan_findings_deleted: number;
  master_findings_repointed: number;
  master_findings_deleted: number;
};

export async function deleteScan(scanId: string): Promise<ScanDeleteSummary> {
  const res = await apiFetch(`/api/scans/${scanId}`, { method: "DELETE" });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ScanDeleteSummary;
}

export async function fetchScanComponents(scanId: string): Promise<ComponentsPage> {
  const res = await apiFetch(`/api/scans/${scanId}/components?skip=0&limit=100`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ComponentsPage;
}

export async function fetchScanFindings(
  scanId: string,
  opts?: { skip?: number; limit?: number; scope?: "direct" | "nested" | "all" },
): Promise<FindingsPage> {
  const q = new URLSearchParams();
  q.set("skip", String(opts?.skip ?? 0));
  q.set("limit", String(opts?.limit ?? 100));
  if (opts?.scope && opts.scope !== "all") q.set("scope", opts.scope);
  const res = await apiFetch(`/api/scans/${scanId}/findings?${q.toString()}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as FindingsPage;
}

export async function fetchScanSummary(scanId: string): Promise<ScanAgentSummary> {
  const res = await apiFetch(`/api/scans/${scanId}/summary`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ScanAgentSummary;
}

export async function fetchScanAgents(scanId: string): Promise<AgentActivity> {
  const res = await apiFetch(`/api/scans/${scanId}/agents`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as AgentActivity;
}

export type ComponentRef = {
  name: string;
  version: string | null;
  purl: string | null;
  language?: string | null;
};

export type UpgradedComponent = {
  name: string;
  purl: string | null;
  from_version: string | null;
  to_version: string | null;
  language?: string | null;
};

export type SbomDiff = {
  base_scan_id: string;
  head_scan_id: string;
  project_id: string;
  base_total: number;
  head_total: number;
  added: ComponentRef[];
  removed: ComponentRef[];
  upgraded: UpgradedComponent[];
  unchanged: number;
};

export async function fetchSbomDiff(
  headScanId: string,
  baseScanId: string,
): Promise<SbomDiff> {
  const res = await apiFetch(
    `/api/scans/${encodeURIComponent(headScanId)}/diff/${encodeURIComponent(baseScanId)}`,
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as SbomDiff;
}

export async function downloadScanSarif(
  scanId: string,
): Promise<{ filename: string; blob: Blob }> {
  const res = await apiFetch(`/api/scans/${scanId}/sarif`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  const blob = await res.blob();
  const cd = res.headers.get("content-disposition") || "";
  const m = /filename="([^"]+)"/.exec(cd);
  const filename = m ? m[1] : `vulnwatch-${scanId}.sarif.json`;
  return { filename, blob };
}

/** EventSource URL (token query required; see backend `get_current_user_sse`). */
export function scanLogEventSourceUrl(scanId: string): string {
  const token = getAccessToken();
  if (!token) throw new Error("Not authenticated");
  const q = new URLSearchParams({ access_token: token });
  return `/api/scans/${scanId}/log?${q.toString()}`;
}

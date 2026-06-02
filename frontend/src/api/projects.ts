import { apiFetch, parseJsonError } from "./http";

export type ProjectExposure = "internet_facing" | "internal" | "dev";

export type ProjectOut = {
  id: string;
  name: string;
  description: string;
  repo_url: string;
  has_github_token: boolean;
  github_token_last4: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
  last_scan_id: string | null;
  last_scan_status: "pending" | "running" | "completed" | "failed" | null;
  last_scan_completed_at: string | null;
  scan_interval_hours?: number | null;
  auto_merge_enabled?: boolean;
  auto_merge_agent_enabled?: boolean;
  min_pr_severity?: string | null;
  triage_sla_seconds?: number | null;
  sbom_sla_seconds?: number | null;
  exposure?: ProjectExposure | null;
  business_criticality?: number | null;
};

export type ProjectUpdate = {
  name?: string;
  description?: string;
  repo_url?: string;
  github_token?: string;
  scan_interval_hours?: number | null;
  auto_merge_enabled?: boolean;
  auto_merge_agent_enabled?: boolean;
  min_pr_severity?: string | null;
  triage_sla_seconds?: number | null;
  sbom_sla_seconds?: number | null;
  exposure?: ProjectExposure | "" | null;
  business_criticality?: number | null;
};

export type ScanSummary = {
  id: string;
  status: "pending" | "running" | "completed" | "failed" | "cancelled";
  triggered_by: string;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  total_components: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
};

export type ScanTriggerResponse = {
  scan_id: string;
  status: "pending" | "running" | "completed" | "failed";
};

/** Mirrors backend `ScanPipeline` — omit fields for server defaults. */
export type ScanPipeline = {
  version?: number;
  syft_enabled?: boolean;
  trivy_fs_enabled?: boolean;
  /** Tier 1 #2: Trivy `--scanners misconfig` in the same fs pass (Terraform / k8s / Dockerfile / etc.). */
  trivy_iac_enabled?: boolean;
  /** Tier 1 #2: Trivy `--scanners secret` in the same fs pass (committed credentials). */
  trivy_secret_enabled?: boolean;
  /** Tier 5 #24: scan container images discovered in the repo. Off by default. */
  trivy_image_enabled?: boolean;
  /** Tier 5 #24: cap on distinct image refs scanned per repo. Default 8. */
  trivy_image_max_refs?: number;
  /** Full `git clone` without --depth (slower; helps if shallow checkout misses files). */
  full_git_clone?: boolean;
  transitive_enabled?: boolean;
  transitive_min_depth?: number;
  transitive_max_depth?: number;
  max_transitive_nodes?: number;
  crew_enabled?: boolean;
  crew_include_nested_findings?: boolean;
  crew_pr_enabled?: boolean;
  crew_pr_min_severity?: "critical" | "high" | "medium" | "low" | "info";
  crew_pr_wait_for_ci?: boolean;
  crew_pr_auto_merge_when_green?: boolean;
};

export async function updateProject(id: string, body: ProjectUpdate): Promise<ProjectOut> {
  const res = await apiFetch(`/api/projects/${id}`, {
    method: "PUT",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ProjectOut;
}

export type BulkProjectInput = {
  name: string;
  description?: string;
  repo_url: string;
  github_token?: string;
};

export type MassScanResponse = {
  scan_ids: string[];
  message: string;
};

export async function fetchProjects(): Promise<ProjectOut[]> {
  const res = await apiFetch("/api/projects/");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ProjectOut[];
}

export async function createProject(body: {
  name: string;
  description: string;
  repo_url: string;
  github_token?: string;
}): Promise<ProjectOut> {
  const res = await apiFetch("/api/projects/", {
    method: "POST",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ProjectOut;
}

export async function fetchProject(id: string): Promise<ProjectOut> {
  const res = await apiFetch(`/api/projects/${id}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ProjectOut;
}

export async function fetchProjectScans(projectId: string): Promise<ScanSummary[]> {
  const res = await apiFetch(`/api/projects/${projectId}/scans`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ScanSummary[];
}

export async function uploadProjectSbom(
  projectId: string,
  file: File,
): Promise<ScanTriggerResponse> {
  const fd = new FormData();
  fd.append("file", file);
  const res = await apiFetch(`/api/projects/${projectId}/sbom`, {
    method: "POST",
    body: fd,
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ScanTriggerResponse;
}

export async function triggerProjectScan(
  projectId: string,
  options?: { pipeline?: ScanPipeline },
): Promise<ScanTriggerResponse> {
  const res = await apiFetch(`/api/projects/${projectId}/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(options?.pipeline != null ? { pipeline: options.pipeline } : {}),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ScanTriggerResponse;
}

export async function bulkCreateProjects(projects: BulkProjectInput[]): Promise<ProjectOut[]> {
  const res = await apiFetch("/api/projects/bulk", {
    method: "POST",
    body: JSON.stringify({ projects }),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ProjectOut[];
}

export async function massScanProjects(body: {
  project_ids: string[];
  pipeline?: ScanPipeline;
  sequential?: boolean;
}): Promise<MassScanResponse> {
  const res = await apiFetch("/api/projects/mass-scan", {
    method: "POST",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as MassScanResponse;
}

export async function bulkCreateProjectsFromCsv(csvText: string): Promise<ProjectOut[]> {
  const res = await apiFetch("/api/projects/bulk-csv", {
    method: "POST",
    body: JSON.stringify({ csv_text: csvText }),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ProjectOut[];
}

export async function deleteProject(projectId: string): Promise<void> {
  const res = await apiFetch(`/api/projects/${projectId}`, { method: "DELETE" });
  if (!res.ok) throw new Error(await parseJsonError(res));
}

export type AutoMergerPr = {
  finding_id: string;
  cve_id: string | null;
  package_name: string | null;
  severity: string | null;
  pr_number: number | null;
  pr_url: string | null;
  pr_state: string | null;
  pr_merged: boolean;
  pr_merged_at: string | null;
  pr_auto_merged_at: string | null;
  pr_merged_by: string | null;
  pr_merged_externally: boolean | null;
  pr_closed_without_merge: boolean | null;
  pr_merge_commit_sha: string | null;
  pr_ci_status: string | null;
  is_package_lead: boolean;
  package_target_version: string | null;
  package_covered_cves: string[];
};

export type AutoMergerAuditEvent = {
  ts: string;
  action: string;
  decision: string | null;
  finding_id: string | null;
  pr_url: string | null;
  reason?: string | null;
  merge_sha?: string | null;
  siblings_remediated?: number | null;
};

export type AutoMergerHistory = {
  project_id: string;
  auto_merge_enabled: boolean;
  auto_merge_agent_enabled: boolean;
  merge_method: string;
  merged_prs: AutoMergerPr[];
  open_prs: AutoMergerPr[];
  recent_events: AutoMergerAuditEvent[];
  totals: Record<string, number>;
};

export async function fetchProjectAutoMerger(projectId: string): Promise<AutoMergerHistory> {
  const res = await apiFetch(`/api/projects/${projectId}/auto-merger`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as AutoMergerHistory;
}

export type VexFormat = "openvex" | "cyclonedx" | "csaf";

export async function downloadProjectVex(
  projectId: string,
  format: VexFormat,
  includeUnderInvestigation = false,
): Promise<{ filename: string; blob: Blob }> {
  const q = new URLSearchParams({ format });
  if (includeUnderInvestigation) q.set("include_under_investigation", "true");
  const res = await apiFetch(`/api/projects/${projectId}/vex?${q.toString()}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  const blob = await res.blob();
  const cd = res.headers.get("content-disposition") || "";
  const m = /filename="([^"]+)"/.exec(cd);
  const filename = m ? m[1] : `vex-${projectId}-${format}.json`;
  return { filename, blob };
}

import { apiFetch, parseJsonError } from "./http";

export type TriageSlaSummary = {
  sla_seconds: number;
  window_scans: number;
  breached_scans: number;
  p50_seconds: number | null;
  p95_seconds: number | null;
  last_breach_at: string | null;
};

export type DashboardStats = {
  total_findings: number;
  open_findings: number;
  projects_count: number;
  scans_count: number;
  severity: Record<string, number>;
  status: Record<string, number>;
  triage_sla?: TriageSlaSummary | null;
};

export type DashboardRecentItem = {
  id: string;
  scan_id: string;
  cve_id: string | null;
  severity: string | null;
  status: string;
  created_at: string | null;
};

export type DashboardRecent = {
  items: DashboardRecentItem[];
};

export async function fetchDashboardStats(): Promise<DashboardStats> {
  const res = await apiFetch("/api/dashboard/stats");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as DashboardStats;
}

export async function fetchDashboardRecent(limit = 10): Promise<DashboardRecent> {
  const q = new URLSearchParams({ limit: String(limit) });
  const res = await apiFetch(`/api/dashboard/recent?${q}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as DashboardRecent;
}

export type MttrBucket = {
  severity: string;
  sample_size: number;
  mean_seconds: number | null;
  median_seconds: number | null;
  p95_seconds: number | null;
};

export type DashboardMttr = {
  days: number;
  project_id: string | null;
  overall_mean_seconds: number | null;
  overall_median_seconds: number | null;
  overall_sample_size: number;
  by_severity: MttrBucket[];
};

export type BurndownPoint = {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
};

export type DashboardBurndown = {
  days: number;
  project_id: string | null;
  points: BurndownPoint[];
};

export async function fetchDashboardMttr(
  days = 90,
  projectId?: string,
): Promise<DashboardMttr> {
  const q = new URLSearchParams({ days: String(days) });
  if (projectId) q.set("project_id", projectId);
  const res = await apiFetch(`/api/dashboard/mttr?${q}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as DashboardMttr;
}

export async function fetchDashboardBurndown(
  days = 30,
  projectId?: string,
): Promise<DashboardBurndown> {
  const q = new URLSearchParams({ days: String(days) });
  if (projectId) q.set("project_id", projectId);
  const res = await apiFetch(`/api/dashboard/burndown?${q}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as DashboardBurndown;
}

import { apiFetch, getAccessToken, parseJsonError } from "./http";

export type ReportPeriod = "weekly" | "monthly";

export type ExecutiveReportSummary = {
  id: string;
  period: ReportPeriod;
  project_id: string | null;
  generated_at: string;
  headline: string;
};

export type ExecutiveReport = {
  id: string | null;
  period: ReportPeriod;
  project_id: string | null;
  generated_at: string;
  window_start: string;
  window_end: string;
  headline: string;
  metrics: Record<string, number | string | null>;
  severity_breakdown: Record<string, number>;
  top_findings: Array<Record<string, unknown>>;
  burndown_points: Array<Record<string, number | string>>;
  html: string;
};

export async function fetchLiveReport(
  period: ReportPeriod = "weekly",
  projectId?: string,
): Promise<ExecutiveReport> {
  const q = new URLSearchParams({ period });
  if (projectId) q.set("project_id", projectId);
  const res = await apiFetch(`/api/reports/executive?${q}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ExecutiveReport;
}

export function liveReportHtmlUrl(period: ReportPeriod, projectId?: string): string {
  const q = new URLSearchParams({ period });
  if (projectId) q.set("project_id", projectId);
  return `/api/reports/executive/html?${q}`;
}

export function persistedReportHtmlUrl(reportId: string): string {
  return `/api/reports/${encodeURIComponent(reportId)}/html`;
}

/** Open a generated report in a new tab so the operator can use
    Save-as-PDF. Bearer token is appended in the Authorization header
    via fetch + URL.createObjectURL because direct anchor links can't
    inject headers. */
export async function openReportInNewTab(url: string): Promise<void> {
  const token = getAccessToken();
  if (!token) throw new Error("Not authenticated");
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${token}` },
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  const blob = await res.blob();
  const objUrl = URL.createObjectURL(blob);
  window.open(objUrl, "_blank", "noopener,noreferrer");
  // Don't revoke immediately — the new tab needs to fetch from the URL.
  window.setTimeout(() => URL.revokeObjectURL(objUrl), 60_000);
}

export async function listPersistedReports(limit = 50): Promise<ExecutiveReportSummary[]> {
  const q = new URLSearchParams({ limit: String(limit) });
  const res = await apiFetch(`/api/reports/list?${q}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ExecutiveReportSummary[];
}

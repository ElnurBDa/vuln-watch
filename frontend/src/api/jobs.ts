import { apiFetch, parseJsonError } from "./http";

export type PendingScanJob = {
  scan_id: string;
  project_id: string;
  project_name: string;
  status: string;
  created_at: string;
  started_at: string | null;
};

export type JobQueueSummary = {
  pending: number;
  running: number;
  items: PendingScanJob[];
};

export async function fetchJobQueue(limit = 15): Promise<JobQueueSummary> {
  const q = new URLSearchParams({ limit: String(limit) });
  const res = await apiFetch(`/api/jobs/queue?${q}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as JobQueueSummary;
}

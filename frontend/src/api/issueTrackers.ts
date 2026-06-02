import { apiFetch, parseJsonError } from "./http";

export type IssueTrackerProvider = "github" | "jira" | "linear";

export type IssueTracker = {
  id: string;
  name: string;
  provider: IssueTrackerProvider;
  base_url: string;
  target: string;
  on_actions: string[];
  project_id: string | null;
  label_prefix: string;
  active: boolean;
  auth_email: string | null;
  created_at: string;
  last_used_at: string | null;
  last_status: string | null;
  consecutive_failures: number;
};

export type IssueTrackerCreate = {
  name: string;
  provider: IssueTrackerProvider;
  base_url: string;
  target: string;
  auth_token: string;
  auth_email?: string | null;
  on_actions: string[];
  project_id?: string | null;
  label_prefix?: string;
  active?: boolean;
};

export type IssueTrackerUpdate = Partial<Omit<IssueTrackerCreate, "provider" | "base_url">>;

export async function listIssueTrackers(): Promise<IssueTracker[]> {
  const res = await apiFetch("/api/issue-trackers/");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as IssueTracker[];
}

export async function createIssueTracker(body: IssueTrackerCreate): Promise<IssueTracker> {
  const res = await apiFetch("/api/issue-trackers/", {
    method: "POST",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as IssueTracker;
}

export async function patchIssueTracker(id: string, body: IssueTrackerUpdate): Promise<IssueTracker> {
  const res = await apiFetch(`/api/issue-trackers/${id}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as IssueTracker;
}

export async function deleteIssueTracker(id: string): Promise<void> {
  const res = await apiFetch(`/api/issue-trackers/${id}`, { method: "DELETE" });
  if (!res.ok) throw new Error(await parseJsonError(res));
}

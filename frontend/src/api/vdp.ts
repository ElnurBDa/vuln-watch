import { apiFetch, parseJsonError } from "./http";

export type VdpStatus =
  | "submitted"
  | "triaging"
  | "accepted"
  | "fixed"
  | "disclosed"
  | "duplicate"
  | "declined";

export type VdpSeverity = "critical" | "high" | "medium" | "low" | "informational";

export type VdpComment = {
  text: string;
  author_email: string;
  author_role: "researcher" | "triage";
  created_at: string;
};

export type VdpReport = {
  id: string;
  title: string;
  description: string;
  severity_estimate: VdpSeverity;
  contact_email: string | null;
  affected_url: string | null;
  affected_project: string | null;
  handle: string | null;
  status: VdpStatus;
  duplicate_of: string | null;
  internal_notes: string | null;
  created_at: string;
  updated_at: string;
  comments: VdpComment[];
  fingerprint: string;
};

export type VdpSubmitResponse = {
  id: string;
  status: VdpStatus;
  deduped: boolean;
};

export async function submitVdpReport(payload: {
  title: string;
  description: string;
  severity_estimate?: VdpSeverity;
  contact_email?: string | null;
  affected_url?: string | null;
  affected_project?: string | null;
  handle?: string | null;
}): Promise<VdpSubmitResponse> {
  // Public endpoint — call fetch directly so we don't attach the
  // authenticated user's bearer token (this stays anonymous).
  const res = await fetch("/api/vdp/submit", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as VdpSubmitResponse;
}

export async function listVdpReports(status?: string): Promise<VdpReport[]> {
  const q = new URLSearchParams();
  if (status) q.set("status", status);
  const path = q.toString() ? `/api/vdp/?${q}` : "/api/vdp/";
  const res = await apiFetch(path);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as VdpReport[];
}

export async function getVdpReport(id: string): Promise<VdpReport> {
  const res = await apiFetch(`/api/vdp/${id}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as VdpReport;
}

export async function patchVdpStatus(
  id: string,
  status: VdpStatus,
  duplicateOf?: string,
  internalNotes?: string,
): Promise<VdpReport> {
  const body: Record<string, unknown> = { status };
  if (duplicateOf) body.duplicate_of = duplicateOf;
  if (internalNotes !== undefined) body.internal_notes = internalNotes;
  const res = await apiFetch(`/api/vdp/${id}/status`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as VdpReport;
}

export async function postVdpComment(
  id: string,
  text: string,
  role: "researcher" | "triage" = "triage",
): Promise<VdpReport> {
  const res = await apiFetch(`/api/vdp/${id}/comments`, {
    method: "POST",
    body: JSON.stringify({ text, role }),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as VdpReport;
}

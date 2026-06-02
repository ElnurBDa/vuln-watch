import { apiFetch, parseJsonError } from "./http";

export type ProjectToken = {
  id: string;
  project_id: string;
  name: string;
  created_by: string;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  revoked: boolean;
};

export type ProjectTokenMintResponse = {
  token: ProjectToken;
  /** Plain-text secret — shown ONCE, never readable again. */
  secret: string;
};

export async function listProjectTokens(projectId: string): Promise<ProjectToken[]> {
  const res = await apiFetch(`/api/projects/${encodeURIComponent(projectId)}/tokens`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ProjectToken[];
}

export async function mintProjectToken(
  projectId: string,
  name: string,
  expiresInDays: number | null,
): Promise<ProjectTokenMintResponse> {
  const body: Record<string, unknown> = { name };
  if (expiresInDays != null) body.expires_in_days = expiresInDays;
  const res = await apiFetch(`/api/projects/${encodeURIComponent(projectId)}/tokens`, {
    method: "POST",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ProjectTokenMintResponse;
}

export async function revokeProjectToken(projectId: string, tokenId: string): Promise<void> {
  const res = await apiFetch(
    `/api/projects/${encodeURIComponent(projectId)}/tokens/${encodeURIComponent(tokenId)}`,
    { method: "DELETE" },
  );
  if (!res.ok) throw new Error(await parseJsonError(res));
}

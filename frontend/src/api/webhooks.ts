import { apiFetch, parseJsonError } from "./http";

export type WebhookFormat = "generic" | "slack" | "teams";

export type Webhook = {
  id: string;
  project_id: string | null;
  name: string;
  url: string;
  actions: string[];
  format: WebhookFormat;
  active: boolean;
  created_at: string;
  last_delivery_at: string | null;
  last_delivery_status: number | null;
  consecutive_failures: number;
};

export type WebhookCreate = {
  name: string;
  url: string;
  actions: string[];
  format?: WebhookFormat;
  active?: boolean;
};

export type WebhookUpdate = Partial<WebhookCreate>;

export type WebhookMintResponse = {
  webhook: Webhook;
  /** Plain-text secret — shown ONCE. Subscribers verify
      `X-VulnWatch-Signature: sha256=<hex>` headers using SHA-256(secret). */
  secret: string;
};

export async function listWebhooks(projectId: string | null = null): Promise<Webhook[]> {
  const path = projectId ? `/api/webhooks/by-project/${projectId}` : "/api/webhooks/";
  const res = await apiFetch(path);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as Webhook[];
}

export async function createWebhook(
  body: WebhookCreate,
  projectId: string | null = null,
): Promise<WebhookMintResponse> {
  const path = projectId ? `/api/webhooks/by-project/${projectId}` : "/api/webhooks/";
  const res = await apiFetch(path, { method: "POST", body: JSON.stringify(body) });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as WebhookMintResponse;
}

export async function patchWebhook(id: string, body: WebhookUpdate): Promise<Webhook> {
  const res = await apiFetch(`/api/webhooks/${id}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as Webhook;
}

export async function deleteWebhook(id: string): Promise<void> {
  const res = await apiFetch(`/api/webhooks/${id}`, { method: "DELETE" });
  if (!res.ok) throw new Error(await parseJsonError(res));
}

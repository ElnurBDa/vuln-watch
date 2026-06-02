import { apiFetch, parseJsonError } from "./http";

export type ChatRole = "user" | "assistant";

export type ChatMessage = {
  role: ChatRole;
  content: string;
};

export type ChatScope = {
  project_id?: string;
  scan_id?: string;
  finding_id?: string;
};

export type ChatContextSummary = {
  label: string;
  counts: Record<string, number>;
};

export type ChatResponse = {
  reply: string;
  provider: string;
  context: ChatContextSummary;
  truncated: boolean;
};

export async function postChat(
  messages: ChatMessage[],
  scope: ChatScope = {},
): Promise<ChatResponse> {
  const res = await apiFetch("/api/chat/", {
    method: "POST",
    body: JSON.stringify({ messages, scope }),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ChatResponse;
}

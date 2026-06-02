import { apiFetch, parseJsonError } from "./http";

export type LLMProvider = "gemini" | "claude" | "azure_openai" | "ollama";

export type EffectiveLLMConfig = {
  scanner_agent_llm: string;
  classifier_agent_llm: string;
  policy_agent_llm: string;
  remediation_agent_llm: string;
  gemini_model: string;
  ollama_base_url: string;
  ollama_model: string;
  crew_agent_max_iter: number;
};

export type LLMSettingsOverrides = {
  scanner_agent_llm: LLMProvider | null;
  classifier_agent_llm: LLMProvider | null;
  policy_agent_llm: LLMProvider | null;
  remediation_agent_llm: LLMProvider | null;
  gemini_model: string | null;
  ollama_base_url: string | null;
  ollama_model: string | null;
  crew_agent_max_iter: number | null;
};

export type LLMSettingsGetResponse = {
  effective: EffectiveLLMConfig;
  overrides: LLMSettingsOverrides;
  has_database_overrides: boolean;
  updated_at: string | null;
};

export type LLMSettingsPutBody = {
  scanner_agent_llm: LLMProvider;
  classifier_agent_llm: LLMProvider;
  policy_agent_llm: LLMProvider;
  remediation_agent_llm: LLMProvider;
  gemini_model: string;
  ollama_base_url: string;
  ollama_model: string;
  crew_agent_max_iter: number;
};

export async function fetchLlmSettings(): Promise<LLMSettingsGetResponse> {
  const res = await apiFetch("/api/settings/llm");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as LLMSettingsGetResponse;
}

export async function putLlmSettings(body: LLMSettingsPutBody): Promise<LLMSettingsGetResponse> {
  const res = await apiFetch("/api/settings/llm", {
    method: "PUT",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as LLMSettingsGetResponse;
}

export async function resetLlmSettings(): Promise<LLMSettingsGetResponse> {
  const res = await apiFetch("/api/settings/llm/reset", { method: "POST" });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as LLMSettingsGetResponse;
}

export type GithubConnectionTestResponse = {
  ok: boolean;
  message: string;
  github_login: string | null;
};

export async function testGithubConnection(): Promise<GithubConnectionTestResponse> {
  const res = await apiFetch("/api/settings/github/test", { method: "POST" });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as GithubConnectionTestResponse;
}

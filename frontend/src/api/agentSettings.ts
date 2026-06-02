import { apiFetch, parseJsonError } from "./http";

export type SingleAgentConfig = {
  title: string;
  goal: string;
  backstory: string;
  task_description: string;
  task_expected_output: string;
  max_iter: number;
  temperature: number;
  verbose: boolean;
  allow_delegation: boolean;
};

export type CrewAgentConfigBundle = {
  scanner: SingleAgentConfig;
  classifier: SingleAgentConfig;
  policy: SingleAgentConfig;
  remediation: SingleAgentConfig;
};

export type CrewAgentSettingsGetResponse = {
  effective: CrewAgentConfigBundle;
  has_database_overrides: boolean;
  updated_at: string | null;
};

export async function fetchAgentSettings(): Promise<CrewAgentSettingsGetResponse> {
  const res = await apiFetch("/api/settings/agents");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as CrewAgentSettingsGetResponse;
}

export async function putAgentSettings(body: CrewAgentConfigBundle): Promise<CrewAgentSettingsGetResponse> {
  const res = await apiFetch("/api/settings/agents", {
    method: "PUT",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as CrewAgentSettingsGetResponse;
}

export async function resetAgentSettings(): Promise<CrewAgentSettingsGetResponse> {
  const res = await apiFetch("/api/settings/agents/reset", { method: "POST" });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as CrewAgentSettingsGetResponse;
}

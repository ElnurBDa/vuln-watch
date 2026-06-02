import { apiFetch, parseJsonError } from "./http";

export type AutomationConfig = {
  merge_method: "squash" | "merge" | "rebase";
  require_ci_success: boolean;
  require_branch_protection: boolean;
  max_prs_per_sweep: number;
  enable_update_branch_fallback: boolean;
  pr_ci_wait_deadline_sec: number;
  pr_ci_poll_min_sec: number;
  pr_ci_poll_max_sec: number;
};

export type AutomationInfra = {
  pr_auto_merge_globally_enabled: boolean;
  auto_merge_agent_tick_minutes: number;
  pr_state_sweep_tick_minutes: number;
};

export type AutomationSettingsResponse = {
  effective: AutomationConfig;
  infra: AutomationInfra;
  has_database_overrides: boolean;
  updated_at: string | null;
};

export async function fetchAutomationSettings(): Promise<AutomationSettingsResponse> {
  const res = await apiFetch("/api/settings/automation");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as AutomationSettingsResponse;
}

export async function putAutomationSettings(
  body: AutomationConfig,
): Promise<AutomationSettingsResponse> {
  const res = await apiFetch("/api/settings/automation", {
    method: "PUT",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as AutomationSettingsResponse;
}

export async function resetAutomationSettings(): Promise<AutomationSettingsResponse> {
  const res = await apiFetch("/api/settings/automation/reset", { method: "POST" });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as AutomationSettingsResponse;
}

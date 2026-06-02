import { apiFetch, parseJsonError } from "./http";

export type SystemTuningConfig = {
  triage_sla_seconds: number;
  sbom_sla_seconds: number;
  transitive_deadline_sec: number;
  reachability_max_files_per_ecosystem: number;
  mass_scan_default_sequential: boolean;
  crew_enabled: boolean;
  nvd_http_timeout: number;
  nvd_max_rpm: number;
  osv_http_timeout: number;
  osv_max_rpm: number;
  ghsa_http_timeout: number;
  ghsa_max_rpm: number;
  // Tier 1 #1 (PR2/PR3): risk-score weights
  risk_severity_weights: Record<string, number>;
  risk_reachability_weights: Record<string, number>;
  risk_exposure_weights: Record<string, number>;
  risk_kev_floor: number;
  risk_kev_multiplier: number;
  risk_epss_min_mult: number;
  risk_epss_max_mult: number;
};

export type SystemTuningResponse = {
  effective: SystemTuningConfig;
  has_database_overrides: boolean;
  updated_at: string | null;
};

export async function fetchSystemTuning(): Promise<SystemTuningResponse> {
  const res = await apiFetch("/api/settings/system-tuning");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as SystemTuningResponse;
}

export async function putSystemTuning(
  body: SystemTuningConfig,
): Promise<SystemTuningResponse> {
  const res = await apiFetch("/api/settings/system-tuning", {
    method: "PUT",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as SystemTuningResponse;
}

export async function resetSystemTuning(): Promise<SystemTuningResponse> {
  const res = await apiFetch("/api/settings/system-tuning/reset", { method: "POST" });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as SystemTuningResponse;
}

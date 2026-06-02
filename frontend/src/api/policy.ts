import { apiFetch, parseJsonError } from "./http";

export type PolicyRuleType =
  | "severity_threshold"
  | "component_blocklist"
  | "license_blocklist"
  | "age_threshold";

export type PolicyAction = "flag" | "auto-close" | "block-pr";

export type PolicyRuleOut = {
  id: string;
  name: string;
  description: string;
  rule_type: PolicyRuleType;
  config: Record<string, unknown>;
  is_active: boolean;
  created_by: string;
  created_at: string;
  updated_at: string;
};

export type PolicyPreviewMatch = {
  rule_id: string;
  rule_name: string;
  rule_type: string;
  finding_id: string;
  cve_id: string | null;
  severity: string | null;
  package_name: string | null;
  current_status: string;
  proposed_status: string;
  note: string;
};

export type PolicyPreviewResult = {
  scan_id: string;
  findings_examined: number;
  matches: PolicyPreviewMatch[];
};

export async function fetchPolicyPreview(scanId: string): Promise<PolicyPreviewResult> {
  const q = new URLSearchParams({ scan_id: scanId });
  const res = await apiFetch(`/api/policy/preview?${q}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as PolicyPreviewResult;
}

export async function fetchPolicyRules(): Promise<PolicyRuleOut[]> {
  const res = await apiFetch("/api/policy/rules");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as PolicyRuleOut[];
}

export async function createPolicyRule(body: {
  name: string;
  description?: string;
  rule_type: PolicyRuleType;
  config: Record<string, unknown>;
  is_active?: boolean;
}): Promise<PolicyRuleOut> {
  const res = await apiFetch("/api/policy/rules", {
    method: "POST",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as PolicyRuleOut;
}

export async function updatePolicyRule(
  id: string,
  body: {
    name?: string;
    description?: string;
    rule_type?: PolicyRuleType;
    config?: Record<string, unknown>;
    is_active?: boolean;
  },
): Promise<PolicyRuleOut> {
  const res = await apiFetch(`/api/policy/rules/${id}`, {
    method: "PUT",
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as PolicyRuleOut;
}

export async function deletePolicyRule(id: string): Promise<void> {
  const res = await apiFetch(`/api/policy/rules/${id}`, { method: "DELETE" });
  if (!res.ok) throw new Error(await parseJsonError(res));
}

export async function togglePolicyRule(id: string, is_active?: boolean): Promise<PolicyRuleOut> {
  const res = await apiFetch(`/api/policy/rules/${id}/toggle`, {
    method: "POST",
    body: JSON.stringify(is_active === undefined ? {} : { is_active }),
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as PolicyRuleOut;
}

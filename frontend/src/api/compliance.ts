import { apiFetch, getAccessToken, parseJsonError } from "./http";

export type Framework = "nist_800_53" | "iso_27001" | "soc2" | "pci_dss";

export type FrameworkSummary = {
  id: Framework;
  label: string;
  controls_total: number;
};

export type ComplianceFindingRef = {
  id: string;
  cve_id: string | null;
  rule_id: string | null;
  kind: string | null;
  severity: string | null;
  package_name: string | null;
  project_name: string | null;
};

export type ControlCoverage = {
  control_id: string;
  title: string;
  family: string;
  finding_count: number;
  sample_findings: ComplianceFindingRef[];
};

export type ComplianceReport = {
  framework: Framework;
  framework_label: string;
  project_id: string | null;
  generated_at: string;
  total_open_findings: number;
  controls_covered: number;
  controls_total: number;
  coverage: ControlCoverage[];
};

export async function listFrameworks(): Promise<FrameworkSummary[]> {
  const res = await apiFetch("/api/compliance/frameworks");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as FrameworkSummary[];
}

export async function fetchComplianceReport(
  framework: Framework,
  projectId?: string,
): Promise<ComplianceReport> {
  const q = new URLSearchParams();
  if (projectId) q.set("project_id", projectId);
  const path = q.toString()
    ? `/api/compliance/${framework}?${q}`
    : `/api/compliance/${framework}`;
  const res = await apiFetch(path);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as ComplianceReport;
}

/** Open the printable HTML report in a new tab. The backend route
    is JWT-gated, so we fetch the body, blob it, and open the blob URL
    rather than letting the browser hit the URL directly without
    auth headers. */
export async function openComplianceHtml(
  framework: Framework,
  projectId?: string,
): Promise<void> {
  const q = new URLSearchParams();
  if (projectId) q.set("project_id", projectId);
  const path = q.toString()
    ? `/api/compliance/${framework}/html?${q}`
    : `/api/compliance/${framework}/html`;
  const token = getAccessToken();
  const res = await fetch(path, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  const html = await res.text();
  const blob = new Blob([html], { type: "text/html" });
  const url = URL.createObjectURL(blob);
  window.open(url, "_blank");
  // The blob URL stays valid for the page lifetime; revoke after a
  // generous delay so the new tab has time to render before we
  // invalidate it.
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

// ─── Track H1: mapping defensibility (gap audit) ───────────────────────

export type GapAuditControl = {
  control_id: string;
  title: string;
  family: string;
  status: "base" | "boost-only" | "unmapped";
  base_kinds: string[];
  boost_severities: string[];
};

export type GapAuditFramework = {
  framework: Framework;
  framework_label: string;
  controls_total: number;
  controls_base: number;
  controls_boost_only: number;
  controls_unmapped: number;
  controls: GapAuditControl[];
};

export type GapAuditOut = {
  frameworks: Record<Framework, GapAuditFramework>;
  totals: {
    controls_total: number;
    controls_base: number;
    controls_boost_only: number;
    controls_unmapped: number;
  };
  interpretation?: string;
};

export async function fetchGapAudit(): Promise<GapAuditOut> {
  const res = await apiFetch("/api/compliance/gap-audit");
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as GapAuditOut;
}

export async function openGapAuditHtml(): Promise<void> {
  const token = getAccessToken();
  const res = await fetch("/api/compliance/gap-audit/html", {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  const html = await res.text();
  const blob = new Blob([html], { type: "text/html" });
  const url = URL.createObjectURL(blob);
  window.open(url, "_blank");
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

// ─── Track H2: longitudinal coverage trajectory ────────────────────────

export type TrajectoryHeadlinePoint = {
  snapshot_date: string;
  controls_covered: number;
  controls_total: number;
  total_open_findings: number;
  coverage_pct: number;
};

export type TrajectoryControlPoint = {
  snapshot_date: string;
  finding_count: number;
};

export type TrajectoryOut = {
  framework: Framework;
  framework_label: string;
  project_id: string | null;
  n_snapshots: number;
  headline: TrajectoryHeadlinePoint[];
  per_control: Record<string, TrajectoryControlPoint[]>;
  note?: string;
};

export async function fetchTrajectory(
  framework: Framework,
  projectId?: string,
  days = 90,
): Promise<TrajectoryOut> {
  const q = new URLSearchParams();
  if (projectId) q.set("project_id", projectId);
  q.set("days", String(days));
  const res = await apiFetch(`/api/compliance/trajectory/${framework}?${q}`);
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as TrajectoryOut;
}

export async function snapshotTrajectoryNow(): Promise<{
  ok: boolean;
  counters: Record<string, number>;
}> {
  const res = await apiFetch("/api/compliance/trajectory/snapshot-now", {
    method: "POST",
  });
  if (!res.ok) throw new Error(await parseJsonError(res));
  return (await res.json()) as { ok: boolean; counters: Record<string, number> };
}

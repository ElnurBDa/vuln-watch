/**
 * Single source of truth for severity, finding status, and scan status colors.
 * Update charts and badges together when tuning the palette.
 */

export type PillSpec = { bg: string; fg: string; border: string };

export const SEVERITY_PILL: Record<string, PillSpec> = {
  critical: { bg: "#7f1d1d", fg: "#fecaca", border: "#f87171" },
  high: { bg: "#9a3412", fg: "#ffedd5", border: "#fb923c" },
  medium: { bg: "#713f12", fg: "#fef9c3", border: "#eab308" },
  low: { bg: "#1e3a8a", fg: "#dbeafe", border: "#60a5fa" },
  info: { bg: "#14532d", fg: "#dcfce7", border: "#4ade80" },
  default: { bg: "#27272a", fg: "#a1a1aa", border: "#3f3f46" },
};

/** Recharts / pie — traffic-light style: critical=red → info=green (readable on dark bg) */
export const CHART_SEVERITY: Record<string, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#3b82f6",
  info: "#22c55e",
};

export const FINDING_STATUS_PILL: Record<string, PillSpec> = {
  open: { bg: "#0c4a6e", fg: "#e0f2fe", border: "#38bdf8" },
  accepted: { bg: "#3730a3", fg: "#e0e7ff", border: "#818cf8" },
  resolved: { bg: "#14532d", fg: "#dcfce7", border: "#4ade80" },
  false_positive: { bg: "#3f3f46", fg: "#f4f4f5", border: "#a1a1aa" },
  remediated: { bg: "#164e63", fg: "#cffafe", border: "#22d3ee" },
  default: { bg: "#27272a", fg: "#a1a1aa", border: "#3f3f46" },
};

/** Slightly brighter than muted text so bars read clearly on #0a0a0f */
export const CHART_FINDING_STATUS: Record<string, string> = {
  open: "#38bdf8",
  accepted: "#a5b4fc",
  resolved: "#4ade80",
  false_positive: "#d4d4d8",
  remediated: "#2dd4bf",
};

export const SCAN_STATUS_PILL: Record<string, PillSpec> = {
  pending: { bg: "#422006", fg: "#fde68a", border: "#fbbf24" },
  running: { bg: "#0e7490", fg: "#ecfeff", border: "#22d3ee" },
  completed: { bg: "#14532d", fg: "#dcfce7", border: "#22c55e" },
  failed: { bg: "#7f1d1d", fg: "#fecaca", border: "#f87171" },
  cancelled: { bg: "#4c1d95", fg: "#ede9fe", border: "#a78bfa" },
  default: { bg: "#27272a", fg: "#a1a1aa", border: "#3f3f46" },
};

export function severityKey(raw: string | null | undefined): keyof typeof SEVERITY_PILL {
  const k = (raw ?? "").toLowerCase().trim();
  if (k in SEVERITY_PILL && k !== "default") return k as keyof typeof SEVERITY_PILL;
  return "default";
}

export function findingStatusKey(raw: string | null | undefined): keyof typeof FINDING_STATUS_PILL {
  const k = (raw ?? "").toLowerCase().trim();
  if (k in FINDING_STATUS_PILL && k !== "default") return k as keyof typeof FINDING_STATUS_PILL;
  return "default";
}

export function scanStatusKey(raw: string | null | undefined): keyof typeof SCAN_STATUS_PILL {
  const k = (raw ?? "").toLowerCase().trim();
  if (k in SCAN_STATUS_PILL && k !== "default") return k as keyof typeof SCAN_STATUS_PILL;
  return "default";
}

export function formatFindingStatusLabel(s: string): string {
  return s.replace(/_/g, " ");
}

export function formatSeverityLabel(s: string): string {
  if (!s) return s;
  return s.charAt(0).toUpperCase() + s.slice(1).toLowerCase();
}

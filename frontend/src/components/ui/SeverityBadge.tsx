import { SEVERITY_PILL, severityKey } from "../../theme/severityStatus";

const pillBase = {
  display: "inline-block" as const,
  fontSize: 12,
  fontWeight: 600,
  padding: "3px 10px",
  borderRadius: 999,
  letterSpacing: "0.02em",
};

type Props = { severity: string | null | undefined };

export function SeverityBadge({ severity }: Props) {
  if (!severity) {
    return (
      <span className="mono" style={{ ...pillBase, color: "var(--muted)", fontWeight: 400 }}>
        —
      </span>
    );
  }
  const k = severityKey(severity);
  const p = SEVERITY_PILL[k];
  return (
    <span
      className="mono"
      title={severity}
      style={{
        ...pillBase,
        background: p.bg,
        color: p.fg,
        border: `1px solid ${p.border}`,
        textTransform: "lowercase",
      }}
    >
      {severity}
    </span>
  );
}

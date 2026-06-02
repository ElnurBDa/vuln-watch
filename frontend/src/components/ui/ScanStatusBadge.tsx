import { SCAN_STATUS_PILL, scanStatusKey } from "../../theme/severityStatus";

const pillBase = {
  display: "inline-block" as const,
  fontSize: 12,
  fontWeight: 600,
  padding: "3px 10px",
  borderRadius: 999,
  letterSpacing: "0.02em",
};

type Props = { status: string | null | undefined };

export function ScanStatusBadge({ status }: Props) {
  if (!status) {
    return (
      <span className="mono" style={{ ...pillBase, color: "var(--muted)", fontWeight: 400 }}>
        —
      </span>
    );
  }
  const k = scanStatusKey(status);
  const p = SCAN_STATUS_PILL[k];
  return (
    <span
      className="mono"
      title={status}
      style={{
        ...pillBase,
        background: p.bg,
        color: p.fg,
        border: `1px solid ${p.border}`,
        textTransform: "lowercase",
      }}
    >
      {status}
    </span>
  );
}

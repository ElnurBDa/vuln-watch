import type { ReactNode } from "react";

type BadgeProps = {
  children: ReactNode;
  variant?: "default" | "accent" | "warning" | "critical" | "ok";
};

const styles: Record<NonNullable<BadgeProps["variant"]>, { bg: string; fg: string; border: string }> = {
  default: { bg: "#27272a", fg: "#e4e4e7", border: "#3f3f46" },
  accent: { bg: "#0e7490", fg: "#ecfeff", border: "#22d3ee" },
  warning: { bg: "#422006", fg: "#fde68a", border: "#fbbf24" },
  critical: { bg: "#7f1d1d", fg: "#fecaca", border: "#f87171" },
  ok: { bg: "#14532d", fg: "#dcfce7", border: "#4ade80" },
};

export function Badge({ children, variant = "default" }: BadgeProps) {
  const s = styles[variant];
  const fg = variant === "accent" ? "#ecfeff" : s.fg;
  return (
    <span
      className="mono"
      style={{
        display: "inline-block",
        fontSize: 12,
        fontWeight: 600,
        padding: "2px 8px",
        borderRadius: 999,
        background: s.bg,
        color: fg,
        border: `1px solid ${s.border}`,
      }}
    >
      {children}
    </span>
  );
}

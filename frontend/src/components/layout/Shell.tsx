import { NavLink, Outlet } from "react-router-dom";

import { Topbar } from "./Topbar";
import { ChatDrawer } from "../chat/ChatDrawer";
import { useAuthStore } from "../../store/auth";

const baseNav = [
  { to: "/dashboard", label: "Dashboard" },
  { to: "/research", label: "Research" },
  { to: "/projects", label: "Projects" },
  { to: "/findings", label: "Findings" },
  { to: "/reports", label: "Reports" },
  { to: "/compliance", label: "Compliance" },
  { to: "/knowledge", label: "Knowledge" },
] as const;

const adminNav = [
  { to: "/policy", label: "Policy" },
  { to: "/vdp", label: "VDP" },
  { to: "/settings", label: "Settings" },
] as const;

export function Shell() {
  const role = useAuthStore((s) => s.user?.role);
  const nav = [...baseNav, ...(role === "admin" ? adminNav : [])];

  return (
    <div style={{ display: "flex", minHeight: "100vh" }}>
      <aside
        style={{
          width: 220,
          borderRight: "1px solid #27272f",
          padding: "1rem 0.75rem",
          display: "flex",
          flexDirection: "column",
          gap: "0.25rem",
        }}
      >
        <div className="mono" style={{ padding: "0.5rem", color: "var(--accent)", fontWeight: 600 }}>
          VulnWatch
        </div>
        {nav.map((item) => (
          <NavLink
            key={item.to}
            to={item.to}
            style={({ isActive }) => ({
              padding: "0.5rem 0.75rem",
              borderRadius: 6,
              textDecoration: "none",
              color: isActive ? "var(--bg)" : "var(--muted)",
              background: isActive ? "var(--accent)" : "transparent",
              fontWeight: isActive ? 600 : 400,
            })}
          >
            {item.label}
          </NavLink>
        ))}
      </aside>
      <div style={{ flex: 1, display: "flex", flexDirection: "column" }}>
        <Topbar />
        <main style={{ flex: 1, padding: "1.5rem", minWidth: 0 }}>
          <Outlet />
        </main>
      </div>
      <ChatDrawer />
    </div>
  );
}

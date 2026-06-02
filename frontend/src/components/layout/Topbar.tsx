import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { fetchJobQueue } from "../../api/jobs";
import { useAuthStore } from "../../store/auth";

export function Topbar() {
  const navigate = useNavigate();
  const user = useAuthStore((s) => s.user);
  const logout = useAuthStore((s) => s.logout);
  const [jobs, setJobs] = useState<{ pending: number; running: number } | null>(null);

  useEffect(() => {
    if (!user) {
      setJobs(null);
      return;
    }
    let cancelled = false;
    const tick = () => {
      void (async () => {
        try {
          const q = await fetchJobQueue(5);
          if (!cancelled) setJobs({ pending: q.pending, running: q.running });
        } catch {
          if (!cancelled) setJobs(null);
        }
      })();
    };
    tick();
    const id = window.setInterval(tick, 12000);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [user]);

  return (
    <header
      style={{
        borderBottom: "1px solid #27272f",
        padding: "0.75rem 1.5rem",
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
      }}
    >
      <span style={{ color: "var(--muted)", fontSize: 14 }}>SBOM & vulnerability visibility</span>
      <div style={{ display: "flex", alignItems: "center", gap: "0.75rem" }}>
        {jobs !== null && (jobs.pending > 0 || jobs.running > 0) && (
          <Link
            to="/projects"
            title="Scans pending or running — open a project to view history"
            style={{
              fontSize: 12,
              color: "var(--accent)",
              textDecoration: "none",
              padding: "0.25rem 0.5rem",
              border: "1px solid #27272f",
              borderRadius: 6,
            }}
          >
            Jobs: {jobs.pending} queued · {jobs.running} running
          </Link>
        )}
        {user && (
          <span className="mono" style={{ fontSize: 13, color: "var(--fg)" }}>
            {user.email}{" "}
            <span style={{ color: "var(--muted)" }}>({user.role})</span>
          </span>
        )}
        <button
          type="button"
          onClick={() => {
            void (async () => {
              await logout();
              navigate("/login", { replace: true });
            })();
          }}
          style={{
            padding: "0.35rem 0.75rem",
            borderRadius: 6,
            border: "1px solid #3f3f46",
            background: "transparent",
            color: "var(--muted)",
            fontSize: 13,
            cursor: "pointer",
          }}
        >
          Log out
        </button>
      </div>
    </header>
  );
}

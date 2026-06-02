import { type CSSProperties, type FormEvent, type MouseEvent, useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { fetchJobQueue, type PendingScanJob } from "../api/jobs";
import {
  createProject,
  deleteProject,
  fetchProjects,
  type ProjectOut,
} from "../api/projects";
import { cancelScan } from "../api/scans";
import { ScanStatusBadge } from "../components/ui/ScanStatusBadge";
import { useAuthStore } from "../store/auth";

const ACTIVE_REFRESH_MS = 5000;

export function Projects() {
  const user = useAuthStore((s) => s.user);
  const canWrite = user?.role === "admin" || user?.role === "analyst";
  const canDelete = user?.role === "admin";

  const [projects, setProjects] = useState<ProjectOut[]>([]);
  const [active, setActive] = useState<PendingScanJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modalOpen, setModalOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [form, setForm] = useState({ name: "", description: "", repo_url: "", github_token: "" });
  const [formErr, setFormErr] = useState<string | null>(null);
  const [cancelBusy, setCancelBusy] = useState<string | null>(null);
  const [deleteBusy, setDeleteBusy] = useState<string | null>(null);

  async function refreshProjects() {
    try {
      const data = await fetchProjects();
      setProjects(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load projects");
    }
  }

  async function refreshActive() {
    try {
      const q = await fetchJobQueue(50);
      setActive(q.items);
    } catch {
      /* keep last successful snapshot */
    }
  }

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        await Promise.all([refreshProjects(), refreshActive()]);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    const id = window.setInterval(() => {
      void refreshActive();
    }, ACTIVE_REFRESH_MS);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function onCreate(e: FormEvent) {
    e.preventDefault();
    setFormErr(null);
    setBusy(true);
    try {
      const p = await createProject({
        name: form.name,
        description: form.description,
        repo_url: form.repo_url,
        github_token: form.github_token || undefined,
      });
      setProjects((prev) => [p, ...prev]);
      setModalOpen(false);
      setForm({ name: "", description: "", repo_url: "", github_token: "" });
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : "Create failed");
    } finally {
      setBusy(false);
    }
  }

  async function onCancelActive(scanId: string, force: boolean) {
    const ok = window.confirm(
      force
        ? "Force cancel? This flips the scan to cancelled immediately and SIGKILLs the running subprocess."
        : "Cancel this scan? The worker stops at the next safe checkpoint.",
    );
    if (!ok) return;
    setCancelBusy(scanId);
    setError(null);
    try {
      await cancelScan(scanId, { force });
      await refreshActive();
      void refreshProjects();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Cancel failed");
    } finally {
      setCancelBusy(null);
    }
  }

  async function onDeleteProject(e: MouseEvent, p: ProjectOut) {
    e.preventDefault();
    e.stopPropagation();
    if (!window.confirm(`Delete project "${p.name}"? This wipes its scans, SBOM components, and findings.`)) {
      return;
    }
    setDeleteBusy(p.id);
    setError(null);
    try {
      await deleteProject(p.id);
      setProjects((prev) => prev.filter((x) => x.id !== p.id));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    } finally {
      setDeleteBusy(null);
    }
  }

  if (loading) {
    return <p style={{ color: "var(--muted)" }}>Loading projects…</p>;
  }

  const activeProjectIds = new Set(active.map((a) => a.project_id));

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "1rem" }}>
        <h1 style={{ marginTop: 0 }}>Projects</h1>
        {canWrite && (
          <button
            type="button"
            onClick={() => setModalOpen(true)}
            style={{
              padding: "0.5rem 1rem",
              borderRadius: 8,
              border: "none",
              background: "var(--accent)",
              color: "#0a0a0f",
              fontWeight: 600,
              cursor: "pointer",
            }}
          >
            New project
          </button>
        )}
      </div>
      {error && <p style={{ color: "var(--critical)" }}>{error}</p>}

      <section style={{ marginTop: "1rem", marginBottom: "1.5rem" }}>
        <div style={{ display: "flex", alignItems: "baseline", gap: "0.5rem" }}>
          <h2 style={{ fontSize: 16, margin: "0 0 0.5rem" }}>Currently under work</h2>
          <span style={{ fontSize: 12, color: "var(--muted)" }}>
            {active.length} scan{active.length === 1 ? "" : "s"} · auto-refresh {ACTIVE_REFRESH_MS / 1000}s
          </span>
        </div>
        {active.length === 0 ? (
          <p style={{ color: "var(--muted)", fontSize: 13, margin: 0 }}>
            No pending or running scans right now.
          </p>
        ) : (
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fill, minmax(320px, 1fr))",
              gap: "0.75rem",
            }}
          >
            {active.map((job) => (
              <ActiveScanCard
                key={job.scan_id}
                job={job}
                canCancel={canWrite}
                cancelBusy={cancelBusy === job.scan_id}
                onCancel={(force) => void onCancelActive(job.scan_id, force)}
              />
            ))}
          </div>
        )}
      </section>

      <div
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(auto-fill, minmax(280px, 1fr))",
          gap: "1rem",
          marginTop: "1rem",
        }}
      >
        {projects.map((p) => {
          const isScanning = activeProjectIds.has(p.id);
          return (
            <div
              key={p.id}
              style={{
                position: "relative",
                border: `1px solid ${isScanning ? "#22d3ee" : "#27272f"}`,
                borderRadius: 12,
                background: "#111118",
              }}
            >
              <Link
                to={`/projects/${p.id}`}
                style={{
                  display: "block",
                  textDecoration: "none",
                  color: "inherit",
                  padding: "1rem",
                }}
              >
                <h3 style={{ margin: "0 0 0.5rem", fontFamily: "Syne, sans-serif", paddingRight: canDelete ? 28 : 0 }}>
                  {p.name}
                </h3>
                <p
                  className="mono"
                  style={{ fontSize: 12, color: "var(--muted)", margin: "0 0 0.75rem", wordBreak: "break-all" }}
                >
                  {p.repo_url}
                </p>
                <div style={{ display: "flex", gap: "0.35rem", flexWrap: "wrap", alignItems: "center" }}>
                  {p.last_scan_status ? (
                    <ScanStatusBadge status={p.last_scan_status} />
                  ) : (
                    <span className="mono" style={{ fontSize: 12, color: "var(--muted)" }}>
                      no scan
                    </span>
                  )}
                  {isScanning && (
                    <span
                      className="mono"
                      style={{
                        fontSize: 11,
                        fontWeight: 600,
                        padding: "2px 8px",
                        borderRadius: 999,
                        background: "#0e7490",
                        color: "#ecfeff",
                        border: "1px solid #22d3ee",
                      }}
                    >
                      scanning…
                    </span>
                  )}
                  {p.has_github_token && (
                    <span
                      className="mono"
                      style={{
                        fontSize: 12,
                        fontWeight: 600,
                        padding: "2px 8px",
                        borderRadius: 999,
                        background: "#1f2937",
                        color: "#e5e7eb",
                        border: "1px solid #4b5563",
                      }}
                    >
                      token
                    </span>
                  )}
                </div>
              </Link>
              {canDelete && (
                <button
                  type="button"
                  onClick={(e) => void onDeleteProject(e, p)}
                  disabled={deleteBusy === p.id}
                  title="Delete project (and its scans / findings)"
                  style={{
                    position: "absolute",
                    top: 8,
                    right: 8,
                    width: 24,
                    height: 24,
                    borderRadius: 6,
                    border: "1px solid #7f1d1d",
                    background: deleteBusy === p.id ? "#3f3f46" : "transparent",
                    color: "#fecaca",
                    fontSize: 14,
                    lineHeight: 1,
                    cursor: deleteBusy === p.id ? "not-allowed" : "pointer",
                  }}
                >
                  {deleteBusy === p.id ? "…" : "×"}
                </button>
              )}
            </div>
          );
        })}
      </div>

      {modalOpen && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.65)",
            display: "grid",
            placeItems: "center",
            zIndex: 50,
            padding: "1rem",
          }}
        >
          <div
            style={{
              width: "100%",
              maxWidth: 420,
              background: "#111118",
              border: "1px solid #27272f",
              borderRadius: 12,
              padding: "1.5rem",
            }}
          >
            <h2 style={{ marginTop: 0 }}>New project</h2>
            <form onSubmit={(e) => void onCreate(e)} style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
              <label style={{ fontSize: 14 }}>
                Name
                <input
                  required
                  value={form.name}
                  onChange={(ev) => setForm((f) => ({ ...f, name: ev.target.value }))}
                  placeholder="e.g. Payment API"
                  style={inputStyle}
                />
              </label>
              <label style={{ fontSize: 14 }}>
                Description
                <textarea
                  value={form.description}
                  onChange={(ev) => setForm((f) => ({ ...f, description: ev.target.value }))}
                  placeholder="What this repo is for (optional)"
                  style={{ ...inputStyle, minHeight: 72 }}
                />
              </label>
              <label style={{ fontSize: 14 }}>
                Repository URL
                <input
                  required
                  value={form.repo_url}
                  onChange={(ev) => setForm((f) => ({ ...f, repo_url: ev.target.value }))}
                  style={inputStyle}
                  placeholder="https://github.com/org/repository"
                />
              </label>
              <label style={{ fontSize: 14 }}>
                GitHub token (optional; requires FERNET_KEY on server)
                <input
                  type="password"
                  value={form.github_token}
                  onChange={(ev) => setForm((f) => ({ ...f, github_token: ev.target.value }))}
                  style={inputStyle}
                  autoComplete="off"
                  placeholder="Fine-grained PAT: contents + pull requests (optional)"
                />
              </label>
              {formErr && (
                <p style={{ color: "var(--critical)", fontSize: 14, margin: 0 }} role="alert">
                  {formErr}
                </p>
              )}
              <div style={{ display: "flex", gap: "0.5rem", justifyContent: "flex-end" }}>
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  style={{
                    padding: "0.5rem 1rem",
                    borderRadius: 8,
                    border: "1px solid #3f3f46",
                    background: "transparent",
                    color: "var(--muted)",
                    cursor: "pointer",
                  }}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  style={{
                    padding: "0.5rem 1rem",
                    borderRadius: 8,
                    border: "none",
                    background: busy ? "#3f3f46" : "var(--accent)",
                    color: busy ? "var(--muted)" : "#0a0a0f",
                    fontWeight: 600,
                    cursor: busy ? "not-allowed" : "pointer",
                  }}
                >
                  {busy ? "Creating…" : "Create"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

function ActiveScanCard(props: {
  job: PendingScanJob;
  canCancel: boolean;
  cancelBusy: boolean;
  onCancel: (force: boolean) => void;
}) {
  const { job, canCancel, cancelBusy, onCancel } = props;
  const elapsedSec = Math.max(
    0,
    Math.round((Date.now() - new Date(job.started_at ?? job.created_at).getTime()) / 1000),
  );
  return (
    <div
      style={{
        padding: "0.75rem 0.85rem",
        borderRadius: 10,
        border: "1px solid #27272f",
        background: "#0e0e14",
        display: "flex",
        flexDirection: "column",
        gap: 8,
      }}
    >
      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
        <ScanStatusBadge status={job.status as "pending" | "running"} />
        <Link
          to={`/projects/${job.project_id}`}
          style={{ fontWeight: 600, color: "var(--fg)", textDecoration: "none" }}
        >
          {job.project_name || "(unnamed)"}
        </Link>
      </div>
      <div className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
        {job.status === "running" ? "running" : "queued"} · {formatElapsed(elapsedSec)}
      </div>
      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
        <Link
          to={`/scans/${job.scan_id}`}
          style={{
            fontSize: 12,
            padding: "0.2rem 0.5rem",
            borderRadius: 6,
            border: "1px solid #27272f",
            color: "var(--accent)",
            textDecoration: "none",
          }}
        >
          Open scan
        </Link>
        {canCancel && (
          <>
            <button
              type="button"
              onClick={() => onCancel(false)}
              disabled={cancelBusy}
              style={cancelBtn(false, cancelBusy)}
            >
              {cancelBusy ? "…" : "Cancel"}
            </button>
            <button
              type="button"
              onClick={() => onCancel(true)}
              disabled={cancelBusy}
              title="Force cancel: SIGKILL subprocess and flip status now"
              style={cancelBtn(true, cancelBusy)}
            >
              {cancelBusy ? "…" : "Force cancel"}
            </button>
          </>
        )}
      </div>
    </div>
  );
}

function formatElapsed(sec: number): string {
  if (sec < 60) return `${sec}s`;
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  if (m < 60) return `${m}m ${s}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

function cancelBtn(force: boolean, busy: boolean): CSSProperties {
  return {
    padding: "0.2rem 0.5rem",
    fontSize: 11,
    borderRadius: 6,
    border: `1px solid ${force ? "#b91c1c" : "#7f1d1d"}`,
    background: busy ? "#3f3f46" : force ? "#7f1d1d" : "#451a1a",
    color: "#fecaca",
    cursor: busy ? "not-allowed" : "pointer",
    fontWeight: force ? 600 : 400,
  };
}

const inputStyle: CSSProperties = {
  display: "block",
  width: "100%",
  marginTop: "0.35rem",
  padding: "0.5rem 0.65rem",
  borderRadius: 8,
  border: "1px solid #3f3f46",
  background: "#0a0a0f",
  color: "var(--fg)",
  boxSizing: "border-box",
};

import { useEffect, useState, type CSSProperties } from "react";

import {
  getVdpReport,
  listVdpReports,
  patchVdpStatus,
  postVdpComment,
  type VdpReport,
  type VdpStatus,
} from "../api/vdp";

const STATUS_OPTIONS: VdpStatus[] = [
  "submitted",
  "triaging",
  "accepted",
  "fixed",
  "disclosed",
  "duplicate",
  "declined",
];

const STATUS_COLOUR: Record<VdpStatus, string> = {
  submitted: "#ffd166",
  triaging: "#00e5ff",
  accepted: "#5ae8b5",
  fixed: "#5ae8b5",
  disclosed: "#7c7c87",
  duplicate: "#7c7c87",
  declined: "#ff5577",
};

export function Vdp() {
  const [items, setItems] = useState<VdpReport[]>([]);
  const [filter, setFilter] = useState<string>("");
  const [selected, setSelected] = useState<VdpReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [comment, setComment] = useState("");
  const [busy, setBusy] = useState(false);

  async function reload() {
    setLoading(true);
    setError(null);
    try {
      setItems(await listVdpReports(filter || undefined));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void reload(); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [filter]);

  async function openReport(id: string) {
    try {
      setSelected(await getVdpReport(id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load report");
    }
  }

  async function changeStatus(s: VdpStatus) {
    if (!selected) return;
    setBusy(true);
    try {
      const updated = await patchVdpStatus(selected.id, s);
      setSelected(updated);
      await reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Status change failed");
    } finally {
      setBusy(false);
    }
  }

  async function onComment(e: React.FormEvent) {
    e.preventDefault();
    if (!selected || !comment.trim()) return;
    setBusy(true);
    try {
      const updated = await postVdpComment(selected.id, comment.trim(), "triage");
      setSelected(updated);
      setComment("");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Comment failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <h1 style={{ marginTop: 0 }}>Vulnerability disclosure intake</h1>
      <p style={{ color: "var(--muted)", fontSize: 14, marginTop: "-0.25rem" }}>
        Inbound reports from external researchers. The public submission page is at{" "}
        <a href="/security" target="_blank" rel="noreferrer" style={{ color: "var(--accent)" }}>
          /security
        </a>
        . Status changes here flow through the audit log → webhook bus → issue trackers
        automatically.
      </p>

      <div style={{ display: "flex", gap: 8, alignItems: "center", marginBottom: "1rem" }}>
        <select value={filter} onChange={(e) => setFilter(e.target.value)} style={input}>
          <option value="">All statuses</option>
          {STATUS_OPTIONS.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </select>
        <button type="button" onClick={() => void reload()} style={btn}>
          Reload
        </button>
      </div>

      {error && <p style={{ color: "var(--critical)", fontSize: 13 }}>{error}</p>}

      <div style={{ display: "grid", gridTemplateColumns: "minmax(320px, 1fr) 2fr", gap: "1rem" }}>
        <div style={{ border: "1px solid #27272f", borderRadius: 8, overflow: "hidden" }}>
          {loading ? (
            <p style={{ color: "var(--muted)", padding: "0.75rem" }}>Loading…</p>
          ) : items.length === 0 ? (
            <p style={{ color: "var(--muted)", padding: "0.75rem", fontSize: 13 }}>
              No reports.
            </p>
          ) : (
            <ul style={{ listStyle: "none", margin: 0, padding: 0, maxHeight: "70vh", overflowY: "auto" }}>
              {items.map((r) => (
                <li
                  key={r.id}
                  onClick={() => void openReport(r.id)}
                  style={{
                    padding: "0.75rem",
                    cursor: "pointer",
                    borderBottom: "1px solid #1f1f26",
                    background: selected?.id === r.id ? "#18181f" : "transparent",
                  }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 6 }}>
                    <strong style={{ fontSize: 13 }}>{r.title}</strong>
                    <span style={{ fontSize: 11, color: STATUS_COLOUR[r.status] }}>
                      {r.status}
                    </span>
                  </div>
                  <div style={{ fontSize: 11, color: "var(--muted)", marginTop: 4 }}>
                    {new Date(r.created_at).toLocaleString()} ·
                    severity: {r.severity_estimate} ·
                    {r.handle ? ` ${r.handle}` : " anonymous"}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div style={{ border: "1px solid #27272f", borderRadius: 8, padding: "1rem" }}>
          {!selected ? (
            <p style={{ color: "var(--muted)" }}>Select a report on the left.</p>
          ) : (
            <>
              <div style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 6 }}>
                <h2 style={{ margin: 0, fontSize: 18 }}>{selected.title}</h2>
                <span style={{ color: STATUS_COLOUR[selected.status], fontWeight: 600 }}>
                  {selected.status}
                </span>
              </div>
              <p style={{ color: "var(--muted)", fontSize: 12, margin: "4px 0" }}>
                Submitted {new Date(selected.created_at).toLocaleString()} · severity{" "}
                {selected.severity_estimate} ·{" "}
                {selected.handle ? `by ${selected.handle}` : "anonymous"}
                {selected.contact_email ? ` · contact: ${selected.contact_email}` : ""}
              </p>
              {selected.affected_project && (
                <p style={{ fontSize: 13 }}>
                  <strong>Affected:</strong> {selected.affected_project}
                  {selected.affected_url ? ` — ${selected.affected_url}` : ""}
                </p>
              )}
              <div style={{ display: "flex", gap: 6, flexWrap: "wrap", marginTop: "0.5rem" }}>
                {STATUS_OPTIONS.map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => void changeStatus(s)}
                    disabled={busy || s === selected.status}
                    style={{
                      ...btn,
                      borderColor: STATUS_COLOUR[s],
                      color: STATUS_COLOUR[s],
                      opacity: s === selected.status ? 0.4 : 1,
                    }}
                  >
                    → {s}
                  </button>
                ))}
              </div>
              <h3 style={{ fontSize: 14, marginTop: "1rem" }}>Description</h3>
              <pre
                style={{
                  whiteSpace: "pre-wrap",
                  fontFamily: "Calibri, sans-serif",
                  fontSize: 13,
                  background: "#111118",
                  border: "1px solid #27272f",
                  borderRadius: 6,
                  padding: "0.75rem",
                }}
              >
                {selected.description}
              </pre>

              <h3 style={{ fontSize: 14, marginTop: "1rem" }}>Internal triage thread</h3>
              {selected.comments.length === 0 ? (
                <p style={{ color: "var(--muted)", fontSize: 12 }}>No comments yet.</p>
              ) : (
                <ul style={{ listStyle: "none", padding: 0, margin: 0 }}>
                  {selected.comments.map((c, i) => (
                    <li
                      key={i}
                      style={{
                        background: "#111118",
                        border: "1px solid #27272f",
                        borderRadius: 6,
                        padding: "0.5rem 0.75rem",
                        marginBottom: 6,
                      }}
                    >
                      <div style={{ fontSize: 11, color: "var(--muted)" }}>
                        {c.author_email} · {c.author_role} ·{" "}
                        {new Date(c.created_at).toLocaleString()}
                      </div>
                      <div style={{ whiteSpace: "pre-wrap", fontSize: 13, marginTop: 4 }}>
                        {c.text}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
              <form onSubmit={(e) => void onComment(e)} style={{ marginTop: 8 }}>
                <textarea
                  rows={3}
                  value={comment}
                  onChange={(e) => setComment(e.target.value)}
                  placeholder="Add a triage note…"
                  style={{ ...input, width: "100%", fontFamily: "Calibri, sans-serif" }}
                />
                <button type="submit" disabled={busy || !comment.trim()} style={btn}>
                  Post comment
                </button>
              </form>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

const input: CSSProperties = {
  padding: "0.4rem 0.6rem",
  borderRadius: 6,
  border: "1px solid #3f3f46",
  background: "#0a0a0f",
  color: "var(--fg)",
  fontSize: 13,
};
const btn: CSSProperties = {
  padding: "0.4rem 0.85rem",
  borderRadius: 6,
  border: "1px solid #3f3f46",
  background: "transparent",
  color: "var(--fg)",
  fontSize: 12,
  cursor: "pointer",
};

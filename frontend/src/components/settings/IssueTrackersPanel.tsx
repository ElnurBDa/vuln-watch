import { useEffect, useState, type CSSProperties } from "react";

import {
  createIssueTracker,
  deleteIssueTracker,
  listIssueTrackers,
  patchIssueTracker,
  type IssueTracker,
  type IssueTrackerProvider,
} from "../../api/issueTrackers";

const ACTION_HINTS = [
  "*",
  "scan.completed",
  "scan.sla_breached",
  "finding.kev_matched",
  "finding.status_change",
  "finding.pr_triggered",
];

const DEFAULTS: Record<IssueTrackerProvider, { base_url: string; target_hint: string }> = {
  github: { base_url: "https://api.github.com", target_hint: "owner/repo" },
  jira: { base_url: "https://yourorg.atlassian.net", target_hint: "PROJECT_KEY (e.g. SEC)" },
  linear: { base_url: "https://api.linear.app", target_hint: "TEAM_KEY (e.g. ENG)" },
};

export function IssueTrackersPanel({ canEdit }: { canEdit: boolean }) {
  const [items, setItems] = useState<IssueTracker[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [provider, setProvider] = useState<IssueTrackerProvider>("github");
  const [form, setForm] = useState({
    name: "",
    base_url: DEFAULTS.github.base_url,
    target: "",
    auth_token: "",
    auth_email: "",
    on_actions: "finding.kev_matched,scan.sla_breached",
    label_prefix: "vulnwatch",
  });
  const [busy, setBusy] = useState(false);

  async function reload() {
    setLoading(true);
    setError(null);
    try {
      setItems(await listIssueTrackers());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load");
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => { void reload(); }, []);

  function onProviderChange(p: IssueTrackerProvider) {
    setProvider(p);
    setForm((f) => ({ ...f, base_url: DEFAULTS[p].base_url }));
  }

  async function onCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!form.name.trim() || !form.target.trim() || !form.auth_token) return;
    setBusy(true);
    setError(null);
    try {
      await createIssueTracker({
        name: form.name.trim(),
        provider,
        base_url: form.base_url.trim(),
        target: form.target.trim(),
        auth_token: form.auth_token,
        auth_email: provider === "jira" ? form.auth_email.trim() : null,
        on_actions: form.on_actions.split(",").map((s) => s.trim()).filter(Boolean),
        label_prefix: form.label_prefix.trim() || "vulnwatch",
        active: true,
      });
      setForm({
        name: "",
        base_url: DEFAULTS[provider].base_url,
        target: "",
        auth_token: "",
        auth_email: "",
        on_actions: "finding.kev_matched,scan.sla_breached",
        label_prefix: "vulnwatch",
      });
      void reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Create failed");
    } finally {
      setBusy(false);
    }
  }

  async function onToggle(t: IssueTracker) {
    try {
      await patchIssueTracker(t.id, { active: !t.active });
      void reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Update failed");
    }
  }

  async function onDelete(t: IssueTracker) {
    if (!window.confirm(`Delete integration "${t.name}"? Existing issues won't be removed.`)) return;
    try {
      await deleteIssueTracker(t.id);
      void reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Delete failed");
    }
  }

  return (
    <div>
      <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
        Workspace-level GitHub Issues / Jira / Linear integrations. When a configured
        action fires, an issue is created with a Markdown body summarising the event.
        Tokens are encrypted at rest. Bidirectional sync (close-issue → close-finding)
        is Phase B.
      </p>

      {canEdit && (
        <form
          onSubmit={(e) => void onCreate(e)}
          style={{
            marginTop: "0.75rem",
            display: "grid",
            gridTemplateColumns: "1fr 1fr 1fr",
            gap: 8,
            alignItems: "end",
          }}
        >
          <label style={lab}>
            Name
            <input
              required
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              style={input}
              maxLength={120}
              placeholder="GitHub: security-tickets"
            />
          </label>
          <label style={lab}>
            Provider
            <select
              value={provider}
              onChange={(e) => onProviderChange(e.target.value as IssueTrackerProvider)}
              style={input}
            >
              <option value="github">GitHub Issues</option>
              <option value="jira">Jira</option>
              <option value="linear">Linear</option>
            </select>
          </label>
          <label style={lab}>
            Base URL
            <input
              required
              value={form.base_url}
              onChange={(e) => setForm({ ...form, base_url: e.target.value })}
              style={input}
            />
          </label>
          <label style={lab}>
            Target ({DEFAULTS[provider].target_hint})
            <input
              required
              value={form.target}
              onChange={(e) => setForm({ ...form, target: e.target.value })}
              style={input}
              placeholder={DEFAULTS[provider].target_hint}
            />
          </label>
          <label style={lab}>
            Auth token
            <input
              required
              type="password"
              value={form.auth_token}
              onChange={(e) => setForm({ ...form, auth_token: e.target.value })}
              style={input}
              placeholder={
                provider === "github"
                  ? "fine-grained PAT"
                  : provider === "jira"
                  ? "Atlassian API token"
                  : "lin_api_..."
              }
            />
          </label>
          {provider === "jira" && (
            <label style={lab}>
              Auth email (Jira only)
              <input
                required
                type="email"
                value={form.auth_email}
                onChange={(e) => setForm({ ...form, auth_email: e.target.value })}
                style={input}
                placeholder="alice@yourorg.com"
              />
            </label>
          )}
          <label style={{ ...lab, gridColumn: "1 / -1" }}>
            Trigger on actions (comma-separated; supports <code>*</code> and <code>foo.*</code>)
            <input
              value={form.on_actions}
              onChange={(e) => setForm({ ...form, on_actions: e.target.value })}
              list="tracker-action-suggestions"
              style={input}
            />
            <datalist id="tracker-action-suggestions">
              {ACTION_HINTS.map((a) => <option key={a} value={a} />)}
            </datalist>
          </label>
          <label style={lab}>
            Label prefix
            <input
              value={form.label_prefix}
              onChange={(e) => setForm({ ...form, label_prefix: e.target.value })}
              style={input}
            />
          </label>
          <button type="submit" disabled={busy} style={btnPrimary(busy)}>
            {busy ? "Creating…" : "+ Add integration"}
          </button>
        </form>
      )}

      {error && <p style={{ color: "var(--critical)", fontSize: 13 }}>{error}</p>}

      <div style={{ marginTop: "1rem", overflowX: "auto" }}>
        {loading ? (
          <p style={{ color: "var(--muted)" }}>Loading…</p>
        ) : items.length === 0 ? (
          <p style={{ color: "var(--muted)", fontSize: 13 }}>No integrations yet.</p>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
            <thead>
              <tr style={{ textAlign: "left", color: "var(--muted)", borderBottom: "1px solid #27272f" }}>
                <th style={{ padding: "0.4rem 0.5rem" }}>Name</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Provider</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Target</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Actions</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Last status</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>State</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {items.map((t) => (
                <tr key={t.id} style={{ borderBottom: "1px solid #1f1f26", opacity: t.active ? 1 : 0.55 }}>
                  <td style={td}>{t.name}</td>
                  <td style={td}>{t.provider}</td>
                  <td style={td}><span className="mono">{t.target}</span></td>
                  <td style={td}><span className="mono" style={{ fontSize: 11 }}>{t.on_actions.join(", ")}</span></td>
                  <td style={td}>
                    {t.last_status ?? "—"}
                    {t.consecutive_failures > 0 && (
                      <span style={{ color: "#ff5577", marginLeft: 6 }}>
                        ({t.consecutive_failures} fails)
                      </span>
                    )}
                  </td>
                  <td style={td}>
                    {t.active ? <span style={{ color: "#5ae8b5" }}>active</span> : <span style={{ color: "var(--muted)" }}>paused</span>}
                  </td>
                  <td style={td}>
                    {canEdit && (
                      <span style={{ display: "flex", gap: 4 }}>
                        <button type="button" onClick={() => void onToggle(t)} style={btn}>
                          {t.active ? "Pause" : "Resume"}
                        </button>
                        <button type="button" onClick={() => void onDelete(t)} style={{ ...btn, color: "#fca5a5" }}>
                          Delete
                        </button>
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

const lab: CSSProperties = { display: "flex", flexDirection: "column", gap: 4, fontSize: 12, color: "var(--muted)" };
const input: CSSProperties = { padding: "0.4rem 0.5rem", borderRadius: 6, border: "1px solid #3f3f46", background: "#0a0a0f", color: "var(--fg)", fontSize: 13 };
const btn: CSSProperties = { padding: "0.3rem 0.65rem", borderRadius: 6, border: "1px solid #3f3f46", background: "transparent", color: "var(--fg)", fontSize: 12, cursor: "pointer" };
function btnPrimary(busy: boolean): CSSProperties {
  return { padding: "0.4rem 0.85rem", borderRadius: 6, border: "none", background: busy ? "#3f3f46" : "var(--accent)", color: "#0a0a0f", fontWeight: 600, cursor: busy ? "not-allowed" : "pointer" };
}
const td: CSSProperties = { padding: "0.5rem", verticalAlign: "middle" };

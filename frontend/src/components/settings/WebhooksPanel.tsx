import { useEffect, useState, type CSSProperties } from "react";

import {
  createWebhook,
  deleteWebhook,
  listWebhooks,
  patchWebhook,
  type Webhook,
  type WebhookFormat,
} from "../../api/webhooks";

const ACTION_HINTS = [
  "*",
  "scan.completed",
  "scan.sla_breached",
  "scan.sbom_uploaded",
  "finding.status_change",
  "finding.pr_triggered",
  "finding.pr_merged",
  "finding.auto_merged",
  "finding.kev_matched",
  "webhook.*",
];

export function WebhooksPanel({ canEdit }: { canEdit: boolean }) {
  const [items, setItems] = useState<Webhook[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [actions, setActions] = useState("scan.completed,finding.kev_matched");
  const [format, setFormat] = useState<WebhookFormat>("generic");
  const [busy, setBusy] = useState(false);
  const [justMinted, setJustMinted] = useState<{ name: string; secret: string } | null>(null);
  const [copied, setCopied] = useState(false);

  async function reload() {
    setLoading(true);
    setError(null);
    try {
      setItems(await listWebhooks(null));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load webhooks");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void reload();
  }, []);

  async function onCreate(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim() || !url.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const out = await createWebhook({
        name: name.trim(),
        url: url.trim(),
        actions: actions.split(",").map((a) => a.trim()).filter(Boolean),
        format,
        active: true,
      });
      setJustMinted({ name: out.webhook.name, secret: out.secret });
      setName("");
      setUrl("");
      void reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Create failed");
    } finally {
      setBusy(false);
    }
  }

  async function onToggleActive(w: Webhook) {
    try {
      await patchWebhook(w.id, { active: !w.active });
      void reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Update failed");
    }
  }

  async function onDelete(w: Webhook) {
    if (!window.confirm(`Delete webhook "${w.name}"?`)) return;
    try {
      await deleteWebhook(w.id);
      void reload();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Delete failed");
    }
  }

  return (
    <div>
      <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
        Workspace-wide webhook subscriptions. Every audit event whose <code>action</code>
        matches one of the configured filters fans out to the URL below with an HMAC
        signature header (<code>X-VulnWatch-Signature: sha256=...</code>).
        Use <code>*</code> to subscribe to everything, or prefix wildcards like{" "}
        <code>finding.*</code>.
      </p>

      {justMinted && (
        <div
          style={{
            marginTop: "0.75rem",
            padding: "0.75rem",
            background: "#1f1605",
            border: "1px solid #ffd16655",
            borderRadius: 6,
          }}
        >
          <div style={{ fontSize: 13, fontWeight: 600, color: "#ffd166" }}>
            Webhook "{justMinted.name}" created — copy the signing secret now
          </div>
          <p style={{ fontSize: 12, color: "var(--muted)", margin: "4px 0 8px" }}>
            Subscribers verify <code>X-VulnWatch-Signature</code> using
            <code> sha256(secret).hex() </code> as the HMAC key. The secret is shown
            once; we only retain a hash.
          </p>
          <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <code
              className="mono"
              style={{
                flex: 1,
                padding: "0.5rem",
                background: "#0a0a0f",
                border: "1px solid #3f3f46",
                borderRadius: 4,
                fontSize: 12,
                wordBreak: "break-all",
              }}
            >
              {justMinted.secret}
            </code>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(justMinted.secret);
                setCopied(true);
                window.setTimeout(() => setCopied(false), 1500);
              }}
              style={btn}
            >
              {copied ? "Copied!" : "Copy"}
            </button>
            <button type="button" onClick={() => setJustMinted(null)} style={btn}>
              Dismiss
            </button>
          </div>
        </div>
      )}

      {canEdit && (
        <form
          onSubmit={(e) => void onCreate(e)}
          style={{
            marginTop: "0.75rem",
            display: "grid",
            gridTemplateColumns: "1fr 2fr 1fr",
            gap: 8,
            alignItems: "end",
          }}
        >
          <label style={lab}>
            Name
            <input
              required
              maxLength={120}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Slack #security"
              style={input}
            />
          </label>
          <label style={lab}>
            URL
            <input
              required
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://hooks.slack.com/services/..."
              style={input}
            />
          </label>
          <label style={lab}>
            Format
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as WebhookFormat)}
              style={input}
            >
              <option value="generic">Generic JSON</option>
              <option value="slack">Slack</option>
              <option value="teams">Microsoft Teams</option>
            </select>
          </label>
          <label style={{ ...lab, gridColumn: "1 / -1" }}>
            Actions (comma-separated; supports <code>*</code> and <code>foo.*</code>)
            <input
              value={actions}
              onChange={(e) => setActions(e.target.value)}
              list="action-suggestions"
              style={input}
            />
            <datalist id="action-suggestions">
              {ACTION_HINTS.map((a) => (
                <option key={a} value={a} />
              ))}
            </datalist>
          </label>
          <button type="submit" disabled={busy} style={btnPrimary(busy)}>
            {busy ? "Creating…" : "+ Create webhook"}
          </button>
        </form>
      )}

      {error && <p style={{ color: "var(--critical)", fontSize: 13 }}>{error}</p>}

      <div style={{ marginTop: "1rem", overflowX: "auto" }}>
        {loading ? (
          <p style={{ color: "var(--muted)" }}>Loading…</p>
        ) : items.length === 0 ? (
          <p style={{ color: "var(--muted)", fontSize: 13 }}>No webhooks yet.</p>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
            <thead>
              <tr style={{ textAlign: "left", color: "var(--muted)", borderBottom: "1px solid #27272f" }}>
                <th style={{ padding: "0.4rem 0.5rem" }}>Name</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>URL</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Format</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Actions</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Last delivery</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>State</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {items.map((w) => (
                <tr key={w.id} style={{ borderBottom: "1px solid #1f1f26", opacity: w.active ? 1 : 0.55 }}>
                  <td style={td}>{w.name}</td>
                  <td style={td}>
                    <span className="mono" style={{ fontSize: 11, wordBreak: "break-all" }}>
                      {w.url}
                    </span>
                  </td>
                  <td style={td}>{w.format}</td>
                  <td style={td}>
                    <span className="mono" style={{ fontSize: 11 }}>
                      {w.actions.join(", ")}
                    </span>
                  </td>
                  <td style={td}>
                    {w.last_delivery_at ? (
                      <>
                        {new Date(w.last_delivery_at).toLocaleString()}
                        {w.last_delivery_status != null ? ` (${w.last_delivery_status})` : ""}
                      </>
                    ) : (
                      "never"
                    )}
                    {w.consecutive_failures > 0 ? (
                      <span style={{ color: "#ff5577", marginLeft: 6 }}>
                        ({w.consecutive_failures} fails)
                      </span>
                    ) : null}
                  </td>
                  <td style={td}>
                    {w.active ? (
                      <span style={{ color: "#5ae8b5" }}>active</span>
                    ) : (
                      <span style={{ color: "var(--muted)" }}>paused</span>
                    )}
                  </td>
                  <td style={td}>
                    {canEdit ? (
                      <span style={{ display: "flex", gap: 4 }}>
                        <button type="button" onClick={() => void onToggleActive(w)} style={btn}>
                          {w.active ? "Pause" : "Resume"}
                        </button>
                        <button
                          type="button"
                          onClick={() => void onDelete(w)}
                          style={{ ...btn, color: "#fca5a5" }}
                        >
                          Delete
                        </button>
                      </span>
                    ) : null}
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

const lab: CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: 4,
  fontSize: 12,
  color: "var(--muted)",
};
const input: CSSProperties = {
  padding: "0.4rem 0.5rem",
  borderRadius: 6,
  border: "1px solid #3f3f46",
  background: "#0a0a0f",
  color: "var(--fg)",
  fontSize: 13,
};
const btn: CSSProperties = {
  padding: "0.3rem 0.65rem",
  borderRadius: 6,
  border: "1px solid #3f3f46",
  background: "transparent",
  color: "var(--fg)",
  fontSize: 12,
  cursor: "pointer",
};
function btnPrimary(busy: boolean): CSSProperties {
  return {
    padding: "0.4rem 0.85rem",
    borderRadius: 6,
    border: "none",
    background: busy ? "#3f3f46" : "var(--accent)",
    color: "#0a0a0f",
    fontWeight: 600,
    cursor: busy ? "not-allowed" : "pointer",
  };
}
const td: CSSProperties = { padding: "0.5rem", verticalAlign: "middle" };

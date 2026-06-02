import { useEffect, useMemo, useState, type CSSProperties } from "react";

import {
  listProjectTokens,
  mintProjectToken,
  revokeProjectToken,
  type ProjectToken,
} from "../../api/projectTokens";

type Props = {
  projectId: string;
  canEdit: boolean;
};

const EXPIRY_OPTIONS: Array<{ label: string; value: number | null }> = [
  { label: "30 days", value: 30 },
  { label: "90 days", value: 90 },
  { label: "1 year", value: 365 },
  { label: "Never (not recommended)", value: null },
];

export function ProjectTokensPanel({ projectId, canEdit }: Props) {
  const [tokens, setTokens] = useState<ProjectToken[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [expiry, setExpiry] = useState<number | null>(90);
  const [busy, setBusy] = useState(false);
  const [justMinted, setJustMinted] = useState<{ name: string; secret: string } | null>(null);
  const [copied, setCopied] = useState(false);

  async function reload() {
    setLoading(true);
    setError(null);
    try {
      setTokens(await listProjectTokens(projectId));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load tokens");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectId]);

  async function onMint(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const out = await mintProjectToken(projectId, name.trim(), expiry);
      setJustMinted({ name: out.token.name, secret: out.secret });
      setName("");
      void reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Mint failed");
    } finally {
      setBusy(false);
    }
  }

  async function onRevoke(t: ProjectToken) {
    if (!window.confirm(`Revoke token "${t.name}"? CI runs using it will start failing immediately.`)) {
      return;
    }
    setError(null);
    try {
      await revokeProjectToken(projectId, t.id);
      void reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Revoke failed");
    }
  }

  const sorted = useMemo(
    () => [...tokens].sort((a, b) => (a.revoked === b.revoked ? 0 : a.revoked ? 1 : -1)),
    [tokens],
  );

  return (
    <section
      style={{
        marginTop: "1.5rem",
        padding: "1rem",
        border: "1px solid #27272f",
        borderRadius: 8,
      }}
    >
      <h2 style={{ fontSize: 16, marginTop: 0 }}>API tokens (push-mode CI)</h2>
      <p style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
        Long-lived, project-scoped credentials for the <code>vulnwatch ci</code> CLI to trigger
        scans and read policy verdicts from a CI pipeline. A token grants access to this
        project only — no cross-project reads.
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
            Token "{justMinted.name}" minted — copy it now
          </div>
          <p style={{ fontSize: 12, color: "var(--muted)", margin: "4px 0 8px" }}>
            This is the only time the secret is shown. After you close this banner, only its
            name and metadata are stored.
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
              style={btnSecondary}
            >
              {copied ? "Copied!" : "Copy"}
            </button>
            <button type="button" onClick={() => setJustMinted(null)} style={btnSecondary}>
              Dismiss
            </button>
          </div>
        </div>
      )}

      {canEdit && (
        <form
          onSubmit={(e) => void onMint(e)}
          style={{
            marginTop: "0.75rem",
            display: "flex",
            gap: 8,
            flexWrap: "wrap",
            alignItems: "flex-end",
          }}
        >
          <label style={lab}>
            Name
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. github-actions-ci"
              maxLength={120}
              required
              style={input}
            />
          </label>
          <label style={lab}>
            Expires in
            <select
              value={String(expiry)}
              onChange={(e) =>
                setExpiry(e.target.value === "null" ? null : Number(e.target.value))
              }
              style={input}
            >
              {EXPIRY_OPTIONS.map((opt) => (
                <option key={opt.label} value={String(opt.value)}>
                  {opt.label}
                </option>
              ))}
            </select>
          </label>
          <button type="submit" disabled={busy || !name.trim()} style={btnPrimary(busy)}>
            {busy ? "Minting…" : "+ Mint token"}
          </button>
        </form>
      )}

      {error && <p style={{ color: "var(--critical)", fontSize: 13 }}>{error}</p>}

      <div style={{ marginTop: "1rem", overflowX: "auto" }}>
        {loading ? (
          <p style={{ color: "var(--muted)" }}>Loading…</p>
        ) : sorted.length === 0 ? (
          <p style={{ color: "var(--muted)", fontSize: 13 }}>No tokens yet.</p>
        ) : (
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 13 }}>
            <thead>
              <tr style={{ textAlign: "left", color: "var(--muted)", borderBottom: "1px solid #27272f" }}>
                <th style={{ padding: "0.4rem 0.5rem" }}>Name</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Created</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Expires</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>Last used</th>
                <th style={{ padding: "0.4rem 0.5rem" }}>State</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {sorted.map((t) => (
                <tr key={t.id} style={{ borderBottom: "1px solid #1f1f26", opacity: t.revoked ? 0.5 : 1 }}>
                  <td style={td}>{t.name}</td>
                  <td style={td}>{new Date(t.created_at).toLocaleDateString()}</td>
                  <td style={td}>
                    {t.expires_at ? new Date(t.expires_at).toLocaleDateString() : "—"}
                  </td>
                  <td style={td}>
                    {t.last_used_at ? new Date(t.last_used_at).toLocaleString() : "never"}
                  </td>
                  <td style={td}>
                    {t.revoked ? (
                      <span style={{ color: "var(--muted)" }}>revoked</span>
                    ) : (
                      <span style={{ color: "#5ae8b5" }}>active</span>
                    )}
                  </td>
                  <td style={td}>
                    {canEdit && !t.revoked ? (
                      <button
                        type="button"
                        onClick={() => void onRevoke(t)}
                        style={{ ...btnSecondary, color: "#fca5a5" }}
                      >
                        Revoke
                      </button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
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
  minWidth: 180,
};

const btnSecondary: CSSProperties = {
  padding: "0.35rem 0.7rem",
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

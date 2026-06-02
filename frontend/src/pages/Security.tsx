import { useState, type CSSProperties, type FormEvent } from "react";
import { Link } from "react-router-dom";

import { submitVdpReport, type VdpSeverity } from "../api/vdp";

/** Public, no-auth security disclosure page. Mounted outside the
    `RequireAuth` shell so external researchers can submit without
    creating an account. */
export function Security() {
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState<VdpSeverity>("medium");
  const [contact, setContact] = useState("");
  const [affectedUrl, setAffectedUrl] = useState("");
  const [affectedProject, setAffectedProject] = useState("");
  const [handle, setHandle] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ id: string; deduped: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      const out = await submitVdpReport({
        title: title.trim(),
        description: description.trim(),
        severity_estimate: severity,
        contact_email: contact.trim() || null,
        affected_url: affectedUrl.trim() || null,
        affected_project: affectedProject.trim() || null,
        handle: handle.trim() || null,
      });
      setResult({ id: out.id, deduped: out.deduped });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Submission failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ maxWidth: 760, margin: "2rem auto", padding: "0 1.5rem", color: "var(--fg)" }}>
      <h1 style={{ marginTop: 0 }}>Vulnerability disclosure</h1>
      <p style={{ color: "var(--muted)", lineHeight: 1.5 }}>
        Found a security issue? Thank you for taking the time to report it. Submit
        below — anonymously if you prefer. We acknowledge submissions within five
        business days.
      </p>
      <p style={{ fontSize: 12, color: "var(--muted)" }}>
        <strong>Safe-harbour.</strong> Good-faith research that follows this VDP
        won't be subject to legal action. Don't access data that isn't yours, don't
        run denial-of-service attacks, and don't disclose publicly until we've
        coordinated a fix.
      </p>

      {result ? (
        <div
          style={{
            marginTop: "1.5rem",
            padding: "1rem",
            border: "1px solid #5ae8b555",
            background: "#0a1f15",
            borderRadius: 8,
          }}
        >
          <strong style={{ color: "#5ae8b5" }}>
            {result.deduped ? "Duplicate accepted." : "Report received."}
          </strong>
          <p style={{ marginTop: 6, fontSize: 13, color: "var(--muted)" }}>
            Reference id: <code className="mono">{result.id}</code>. Quote it in any
            follow-up correspondence so we can find your report quickly.
          </p>
          <button
            type="button"
            onClick={() => {
              setResult(null);
              setTitle("");
              setDescription("");
            }}
            style={{ ...btnSecondary, marginTop: 8 }}
          >
            Submit another report
          </button>
        </div>
      ) : (
        <form onSubmit={(e) => void onSubmit(e)} style={{ marginTop: "1rem" }}>
          <label style={lab}>
            Title<span style={{ color: "#ff5577" }}>*</span>
            <input
              required
              maxLength={200}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Reflected XSS in /api/projects search"
              style={input}
            />
          </label>
          <label style={lab}>
            Description<span style={{ color: "#ff5577" }}>*</span>
            <textarea
              required
              minLength={20}
              maxLength={20000}
              rows={10}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Reproduction steps, impact, suggested fix. Markdown is fine."
              style={{ ...input, fontFamily: "Calibri, sans-serif" }}
            />
          </label>
          <div style={grid}>
            <label style={lab}>
              Severity (your estimate)
              <select
                value={severity}
                onChange={(e) => setSeverity(e.target.value as VdpSeverity)}
                style={input}
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="informational">Informational</option>
              </select>
            </label>
            <label style={lab}>
              Affected project / product (optional)
              <input
                maxLength={200}
                value={affectedProject}
                onChange={(e) => setAffectedProject(e.target.value)}
                placeholder="VulnWatch / customer-portal / …"
                style={input}
              />
            </label>
            <label style={lab}>
              Affected URL (optional)
              <input
                maxLength={2048}
                value={affectedUrl}
                onChange={(e) => setAffectedUrl(e.target.value)}
                placeholder="https://example.com/login"
                style={input}
              />
            </label>
            <label style={lab}>
              Your handle / pseudonym (optional)
              <input
                maxLength={120}
                value={handle}
                onChange={(e) => setHandle(e.target.value)}
                placeholder="@sec_researcher"
                style={input}
              />
            </label>
            <label style={{ ...lab, gridColumn: "1 / -1" }}>
              Contact email (optional — leave blank to remain anonymous)
              <input
                type="email"
                maxLength={200}
                value={contact}
                onChange={(e) => setContact(e.target.value)}
                placeholder="researcher@example.com"
                style={input}
              />
            </label>
          </div>
          {error && <p style={{ color: "var(--critical)", fontSize: 13 }}>{error}</p>}
          <div style={{ display: "flex", gap: 8, marginTop: "1rem" }}>
            <button type="submit" disabled={busy} style={btnPrimary(busy)}>
              {busy ? "Submitting…" : "Submit report"}
            </button>
            <Link to="/login" style={{ ...btnSecondary, textDecoration: "none" }}>
              Operator login →
            </Link>
          </div>
        </form>
      )}
    </div>
  );
}

const lab: CSSProperties = {
  display: "flex",
  flexDirection: "column",
  gap: 4,
  fontSize: 12,
  color: "var(--muted)",
  marginBottom: "0.75rem",
};
const input: CSSProperties = {
  padding: "0.5rem 0.6rem",
  borderRadius: 6,
  border: "1px solid #3f3f46",
  background: "#0a0a0f",
  color: "var(--fg)",
  fontSize: 13,
};
const grid: CSSProperties = {
  display: "grid",
  gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
  gap: "0.5rem",
};
const btnSecondary: CSSProperties = {
  padding: "0.5rem 0.85rem",
  borderRadius: 6,
  border: "1px solid #3f3f46",
  background: "transparent",
  color: "var(--fg)",
  fontSize: 13,
  cursor: "pointer",
  display: "inline-block",
};
function btnPrimary(busy: boolean): CSSProperties {
  return {
    padding: "0.5rem 0.95rem",
    borderRadius: 6,
    border: "none",
    background: busy ? "#3f3f46" : "var(--accent)",
    color: "#0a0a0f",
    fontWeight: 600,
    fontSize: 13,
    cursor: busy ? "not-allowed" : "pointer",
  };
}

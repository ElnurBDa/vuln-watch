import { type FormEvent, useState } from "react";
import { Navigate, useNavigate } from "react-router-dom";

import { useAuthStore } from "../store/auth";

export function Login() {
  const navigate = useNavigate();
  const hydrated = useAuthStore((s) => s.hydrated);
  const accessToken = useAuthStore((s) => s.accessToken);
  const login = useAuthStore((s) => s.login);

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (hydrated && accessToken) {
    return <Navigate to="/dashboard" replace />;
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await login(email, password);
      navigate("/dashboard", { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign in failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div
      style={{
        minHeight: "100vh",
        display: "grid",
        placeItems: "center",
        padding: "1.5rem",
        backgroundColor: "var(--bg)",
        backgroundImage: `
          linear-gradient(rgba(0, 212, 255, 0.04) 1px, transparent 1px),
          linear-gradient(90deg, rgba(0, 212, 255, 0.04) 1px, transparent 1px)
        `,
        backgroundSize: "48px 48px",
      }}
    >
      <div
        style={{
          width: "100%",
          maxWidth: 380,
          padding: "2rem",
          borderRadius: 12,
          border: "1px solid #27272f",
          background: "#111118",
          boxShadow: "0 20px 50px rgba(0, 0, 0, 0.45)",
        }}
      >
        <h2 style={{ marginTop: 0, fontFamily: "Syne, sans-serif" }}>VulnWatch</h2>
        <p style={{ color: "var(--muted)", fontSize: 14, marginTop: "-0.25rem" }}>
          Sign in to triage findings, projects, and scans
        </p>
        <form onSubmit={(e) => void onSubmit(e)} style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
          <label style={{ display: "flex", flexDirection: "column", gap: "0.35rem", fontSize: 14 }}>
            Email
            <input
              type="email"
              autoComplete="username"
              required
              value={email}
              onChange={(ev) => setEmail(ev.target.value)}
              placeholder="you@example.com"
              className="mono"
              style={{
                padding: "0.6rem 0.75rem",
                borderRadius: 8,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
              }}
            />
          </label>
          <label style={{ display: "flex", flexDirection: "column", gap: "0.35rem", fontSize: 14 }}>
            Password
            <input
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(ev) => setPassword(ev.target.value)}
              style={{
                padding: "0.6rem 0.75rem",
                borderRadius: 8,
                border: "1px solid #3f3f46",
                background: "#0a0a0f",
                color: "var(--fg)",
              }}
            />
          </label>
          {error && (
            <p style={{ color: "var(--critical)", fontSize: 14, margin: 0 }} role="alert">
              {error}
            </p>
          )}
          <button
            type="submit"
            disabled={busy || !hydrated}
            style={{
              marginTop: "0.25rem",
              padding: "0.65rem 1rem",
              borderRadius: 8,
              border: "none",
              background: busy ? "#3f3f46" : "var(--accent)",
              color: busy ? "var(--muted)" : "#0a0a0f",
              fontWeight: 600,
              cursor: busy ? "not-allowed" : "pointer",
            }}
          >
            {busy ? "Signing in…" : "Sign in"}
          </button>
        </form>
        {!hydrated && (
          <p style={{ color: "var(--muted)", fontSize: 13, marginBottom: 0 }}>Preparing session…</p>
        )}
      </div>
    </div>
  );
}

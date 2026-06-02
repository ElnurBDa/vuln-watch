import { useState, type CSSProperties, type FormEvent } from "react";
import { useLocation, useParams } from "react-router-dom";

import { postChat, type ChatMessage, type ChatScope } from "../../api/chat";

/** Floating "Ask VulnWatch" button that opens a chat drawer. The
    scope is auto-derived from the current route so a question asked
    on /scans/abc is grounded in that scan, /findings/xyz in that
    finding, etc. */
export function ChatDrawer() {
  const location = useLocation();
  const params = useParams();
  const scope = useDerivedScope(location.pathname, params);

  const [open, setOpen] = useState(false);
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    const text = input.trim();
    if (!text || busy) return;
    const next: ChatMessage[] = [...messages, { role: "user", content: text }];
    setMessages(next);
    setInput("");
    setBusy(true);
    setError(null);
    try {
      const res = await postChat(next.slice(-12), scope);
      setMessages((prev) => [...prev, { role: "assistant", content: res.reply }]);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Chat failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        title="Ask VulnWatch"
        aria-label="Open chat"
        style={fabStyle(open)}
      >
        {open ? "✕" : "💬"}
      </button>

      {open && (
        <div style={drawerStyle}>
          <header style={headerStyle}>
            <strong>Ask VulnWatch</strong>
            <span style={{ fontSize: 11, color: "var(--muted)" }}>
              scope: <code>{scopeLabel(scope)}</code>
            </span>
          </header>

          <div style={listStyle}>
            {messages.length === 0 ? (
              <div style={hintStyle}>
                Try: <em>"summarize this scan's worst findings"</em> or
                <em> "list KEV-marked open findings on this project"</em>.
                Answers are grounded in the workspace context only — no general
                LLM knowledge is mixed in.
              </div>
            ) : (
              messages.map((m, i) => <Bubble key={i} role={m.role} text={m.content} />)
            )}
            {busy && <Bubble role="assistant" text="…" muted />}
            {error && (
              <div style={{ color: "var(--critical)", fontSize: 12, padding: 6 }}>{error}</div>
            )}
          </div>

          <form onSubmit={onSubmit} style={formStyle}>
            <input
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask a question…"
              disabled={busy}
              style={inputStyle}
            />
            <button type="submit" disabled={busy || !input.trim()} style={sendStyle(busy || !input.trim())}>
              Send
            </button>
          </form>
        </div>
      )}
    </>
  );
}

function Bubble({ role, text, muted }: { role: "user" | "assistant"; text: string; muted?: boolean }) {
  const mine = role === "user";
  return (
    <div
      style={{
        alignSelf: mine ? "flex-end" : "flex-start",
        maxWidth: "85%",
        background: mine ? "var(--accent)" : "#18181f",
        color: mine ? "#0a0a0f" : "var(--fg)",
        borderRadius: 8,
        padding: "0.5rem 0.7rem",
        whiteSpace: "pre-wrap",
        fontSize: 13,
        lineHeight: 1.4,
        opacity: muted ? 0.6 : 1,
      }}
    >
      {text}
    </div>
  );
}

function useDerivedScope(pathname: string, params: Record<string, string | undefined>): ChatScope {
  if (pathname.startsWith("/scans/") && params.id) return { scan_id: params.id };
  if (pathname.startsWith("/findings/") && params.id) return { finding_id: params.id };
  if (pathname.startsWith("/projects/") && params.id) return { project_id: params.id };
  return {};
}

function scopeLabel(scope: ChatScope): string {
  if (scope.finding_id) return `finding ${scope.finding_id.slice(0, 8)}…`;
  if (scope.scan_id) return `scan ${scope.scan_id.slice(0, 8)}…`;
  if (scope.project_id) return `project ${scope.project_id.slice(0, 8)}…`;
  return "workspace";
}

const fabStyle = (open: boolean): CSSProperties => ({
  position: "fixed",
  bottom: 24,
  right: 24,
  width: 48,
  height: 48,
  borderRadius: 24,
  border: "none",
  background: "var(--accent)",
  color: "#0a0a0f",
  fontSize: 22,
  fontWeight: 700,
  cursor: "pointer",
  boxShadow: "0 4px 14px rgba(0,0,0,0.4)",
  zIndex: 100,
  display: open ? "none" : "block",
});

const drawerStyle: CSSProperties = {
  position: "fixed",
  bottom: 24,
  right: 24,
  width: 380,
  maxHeight: "70vh",
  background: "#0a0a0f",
  border: "1px solid #27272f",
  borderRadius: 10,
  boxShadow: "0 8px 30px rgba(0,0,0,0.5)",
  display: "flex",
  flexDirection: "column",
  zIndex: 100,
};
const headerStyle: CSSProperties = {
  padding: "0.6rem 0.8rem",
  borderBottom: "1px solid #27272f",
  display: "flex",
  justifyContent: "space-between",
  alignItems: "center",
};
const listStyle: CSSProperties = {
  flex: 1,
  overflowY: "auto",
  padding: "0.6rem",
  display: "flex",
  flexDirection: "column",
  gap: 6,
};
const hintStyle: CSSProperties = {
  fontSize: 12,
  color: "var(--muted)",
  background: "#111118",
  padding: "0.6rem",
  borderRadius: 6,
};
const formStyle: CSSProperties = {
  display: "flex",
  gap: 6,
  padding: "0.5rem",
  borderTop: "1px solid #27272f",
};
const inputStyle: CSSProperties = {
  flex: 1,
  padding: "0.45rem 0.6rem",
  borderRadius: 6,
  border: "1px solid #3f3f46",
  background: "#18181b",
  color: "var(--fg)",
  fontSize: 13,
};
const sendStyle = (disabled: boolean): CSSProperties => ({
  padding: "0.45rem 0.85rem",
  borderRadius: 6,
  border: "none",
  background: disabled ? "#3f3f46" : "var(--accent)",
  color: disabled ? "var(--muted)" : "#0a0a0f",
  fontWeight: 600,
  fontSize: 13,
  cursor: disabled ? "not-allowed" : "pointer",
});

import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";

/**
 * Workspace-wide markdown renderer. Routes every place that holds
 * agent-generated narrative, finding descriptions, or `_md` payloads
 * through one component so the look and the security envelope match.
 *
 * - CommonMark + GFM (tables, strikethrough, autolink).
 * - HTML in source is rendered as text (react-markdown's default — it
 *   does NOT call `dangerouslySetInnerHTML`), so untrusted text is safe.
 * - `compact` reduces the leading/trailing block margin so it slots
 *   into table cells without distorting row height.
 */
export function Markdown({
  children,
  compact = false,
  className,
}: {
  children: string | null | undefined;
  compact?: boolean;
  className?: string;
}) {
  const text = (children ?? "").trim();
  if (!text) {
    return null;
  }
  return (
    <div
      className={className}
      style={{
        // Inherit colour so it sits on dark + light surfaces.
        color: "inherit",
        // Element-level resets so the rendered tree doesn't collide with
        // surrounding cards.
        lineHeight: 1.5,
        wordBreak: "break-word",
      }}
    >
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          p: ({ children: kids }) => (
            <p
              style={{
                margin: compact ? "0.25rem 0" : "0.5rem 0",
                whiteSpace: "pre-wrap",
              }}
            >
              {kids}
            </p>
          ),
          ul: ({ children: kids }) => (
            <ul style={{ margin: compact ? "0.25rem 0" : "0.5rem 0", paddingLeft: "1.25rem" }}>
              {kids}
            </ul>
          ),
          ol: ({ children: kids }) => (
            <ol style={{ margin: compact ? "0.25rem 0" : "0.5rem 0", paddingLeft: "1.25rem" }}>
              {kids}
            </ol>
          ),
          h1: ({ children: kids }) => (
            <h3 style={{ fontSize: 16, margin: "0.6rem 0 0.3rem" }}>{kids}</h3>
          ),
          h2: ({ children: kids }) => (
            <h4 style={{ fontSize: 14, margin: "0.5rem 0 0.25rem" }}>{kids}</h4>
          ),
          h3: ({ children: kids }) => (
            <h5 style={{ fontSize: 13, margin: "0.4rem 0 0.2rem" }}>{kids}</h5>
          ),
          a: ({ children: kids, href }) => (
            <a
              href={href}
              target="_blank"
              rel="noreferrer noopener"
              style={{ color: "var(--link, #7aa2f7)" }}
            >
              {kids}
            </a>
          ),
          code: ({ children: kids, className: cls }) => {
            const inline = !cls;
            if (inline) {
              return (
                <code
                  className="mono"
                  style={{
                    background: "rgba(127,127,127,0.15)",
                    padding: "1px 4px",
                    borderRadius: 3,
                    fontSize: "0.9em",
                  }}
                >
                  {kids}
                </code>
              );
            }
            return <code className={cls}>{kids}</code>;
          },
          pre: ({ children: kids }) => (
            <pre
              className="mono"
              style={{
                background: "rgba(127,127,127,0.1)",
                padding: "0.5rem 0.75rem",
                borderRadius: 4,
                overflowX: "auto",
                fontSize: 12,
                margin: compact ? "0.25rem 0" : "0.5rem 0",
              }}
            >
              {kids}
            </pre>
          ),
          table: ({ children: kids }) => (
            <table
              style={{
                borderCollapse: "collapse",
                margin: "0.5rem 0",
                fontSize: "0.95em",
              }}
            >
              {kids}
            </table>
          ),
          th: ({ children: kids }) => (
            <th
              style={{
                borderBottom: "1px solid #27272f",
                padding: "0.25rem 0.5rem",
                textAlign: "left",
              }}
            >
              {kids}
            </th>
          ),
          td: ({ children: kids }) => (
            <td style={{ borderBottom: "1px solid #1f1f26", padding: "0.25rem 0.5rem" }}>
              {kids}
            </td>
          ),
          blockquote: ({ children: kids }) => (
            <blockquote
              style={{
                borderLeft: "3px solid #3f3f4a",
                paddingLeft: "0.75rem",
                margin: "0.5rem 0",
                color: "var(--muted, #a0a0a8)",
              }}
            >
              {kids}
            </blockquote>
          ),
        }}
      >
        {text}
      </ReactMarkdown>
    </div>
  );
}

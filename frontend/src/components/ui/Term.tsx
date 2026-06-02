import { Link } from "react-router-dom";

import { findTerm } from "../../data/terminology";

/**
 * Inline glossary marker. Wraps a term with a help-cursor + native
 * tooltip and a deep-link to the Knowledge Portal entry.
 *
 *   <Term term="kev" />              → displays "KEV"
 *   <Term term="ghsa-enrichment">GHSA</Term>
 *
 * The native `title` attribute is the tooltip — every browser shows
 * it on hover and respects keyboard focus via Enter, so it works
 * without JS. The link target (`/knowledge#<id>`) opens the portal
 * scrolled to the term card.
 */
export function Term({
  term,
  children,
  underline = true,
}: {
  /** Term id or alias from `data/terminology.ts`. */
  term: string;
  /** Visible label override; defaults to the term's canonical label. */
  children?: React.ReactNode;
  /** Render a dotted underline so the term reads as interactive. */
  underline?: boolean;
}) {
  const t = findTerm(term);
  if (!t) {
    // Unknown term — render the children verbatim so a typo never
    // produces an empty hole, but warn loudly in dev.
    if (typeof console !== "undefined") {
      console.warn(`<Term term="${term}"/> — unknown term`);
    }
    return <>{children ?? term}</>;
  }
  return (
    <Link
      to={`/knowledge#${t.id}`}
      title={t.short}
      style={{
        cursor: "help",
        color: "inherit",
        textDecoration: underline ? "underline dotted #71717a" : "none",
        textUnderlineOffset: "3px",
      }}
    >
      {children ?? t.label}
    </Link>
  );
}

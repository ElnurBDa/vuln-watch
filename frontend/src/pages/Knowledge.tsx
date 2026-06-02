import { useEffect, useMemo, useRef, useState } from "react";
import { Link, useLocation } from "react-router-dom";

import { Markdown } from "../components/ui/Markdown";
import {
  TERMS,
  TOPIC_LABELS,
  TOPIC_ORDER,
  type Term,
} from "../data/terminology";

/**
 * Knowledge Portal — single-page reference for what VulnWatch is and
 * how to read its outputs.
 *
 * Three sections:
 *
 *   1. Overview — short pitch + an inline SVG of the scan pipeline.
 *   2. Scan flow — annotated walkthrough of each pipeline stage.
 *   3. Glossary — every term from `data/terminology.ts`, grouped by
 *      topic, searchable, deep-linkable via URL hash. Inline `<Term/>`
 *      tooltips elsewhere in the app link straight here.
 */
export function Knowledge() {
  const location = useLocation();
  const [search, setSearch] = useState("");
  const [topic, setTopic] = useState<"" | Term["topic"]>("");
  const containerRef = useRef<HTMLDivElement>(null);

  // Scroll to the term referenced in the URL hash (e.g. /knowledge#kev).
  // Runs once on mount and on every hash change.
  useEffect(() => {
    if (!location.hash) return;
    const id = decodeURIComponent(location.hash.slice(1));
    const el = document.getElementById(`term-${id}`);
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
      el.style.outline = "2px solid var(--accent)";
      const t = window.setTimeout(() => {
        el.style.outline = "";
      }, 2000);
      return () => window.clearTimeout(t);
    }
  }, [location.hash]);

  const filtered: Term[] = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return TERMS.filter((t) => {
      if (topic && t.topic !== topic) return false;
      if (!needle) return true;
      const hay = (
        t.label +
        " " +
        (t.aliases ?? []).join(" ") +
        " " +
        t.short +
        " " +
        t.long
      ).toLowerCase();
      return hay.includes(needle);
    });
  }, [search, topic]);

  const grouped = useMemo(() => {
    const out: Record<string, Term[]> = {};
    for (const t of filtered) {
      (out[t.topic] ??= []).push(t);
    }
    return out;
  }, [filtered]);

  return (
    <div ref={containerRef} style={{ color: "var(--fg)", maxWidth: 980 }}>
      <h1 style={{ marginTop: 0, fontFamily: "Syne, sans-serif" }}>Knowledge Portal</h1>
      <p style={{ color: "var(--muted)", maxWidth: 720, marginTop: "-0.25rem" }}>
        How VulnWatch works, what each output means, and the vocabulary the rest of the app
        assumes you already know. Hover any underlined term elsewhere in the app to jump back here.
      </p>

      <Section title="Overview" id="overview">
        <p>
          VulnWatch is an SBOM-driven vulnerability management platform. For every project you add,
          it (1) clones the repo, (2) generates an SBOM with Syft, (3) runs Trivy for CVEs +
          IaC misconfigs + committed secrets, (4) walks the dependency graph against OSV.dev
          for transitive findings, (5) classifies reachability + risk, and (6) hands the result
          to a four-agent CrewAI chain that triages, applies policy, and opens remediation PRs.
        </p>
        <p>
          The Findings page lists every persistent finding across all your scans, sorted by a
          composite <code>risk_score</code> that blends severity with EPSS, KEV, reachability,
          and your project's exposure / criticality settings.
        </p>
        <ScanFlowDiagram />
      </Section>

      <Section title="Scan flow" id="scan-flow">
        <ol style={{ paddingLeft: "1.2rem", lineHeight: 1.7 }}>
          <li>
            <strong>Clone</strong> — shallow by default; <code>full_git_clone</code> pulls the
            full history when blame / log mining matters.
          </li>
          <li>
            <strong>Syft</strong> — emits CycloneDX-JSON + SPDX-JSON in a single pass. If Syft
            yields zero components (some bun.lock layouts), the pipeline backfills from Trivy's
            CycloneDX emitter.
          </li>
          <li>
            <strong>Trivy filesystem scan</strong> — single
            <code> --scanners vuln,misconfig,secret </code>invocation; we split typed rows into
            three classes (<code>vulnerability</code>, <code>misconfig</code>, <code>secret</code>).
          </li>
          <li>
            <strong>Nested OSV walk</strong> — when <code>transitive_enabled=true</code>, we read
            the CycloneDX <code>dependsOn</code> graph and POST to OSV per node between
            <code> transitive_min_depth</code> and <code>transitive_max_depth</code>.
          </li>
          <li>
            <strong>Typosquat heuristic</strong> — Damerau-Levenshtein vs a curated popular-name
            list per ecosystem; flags scoped packages by their full <code>@scope/name</code>.
          </li>
          <li>
            <strong>Reachability + GHSA enrichment</strong> — run concurrently when
            <code> stages_parallel=true</code> (default).
          </li>
          <li>
            <strong>Risk scoring</strong> — bulk EPSS + KEV lookup, then the composite formula
            (severity × reachability × EPSS × KEV × exposure × criticality).
          </li>
          <li>
            <strong>Findings sync</strong> — dedupe, upsert master findings, preserve triage
            state across scans.
          </li>
          <li>
            <strong>Crew chain</strong> — scanner → classifier → policy → remediation, each its
            own ARQ job in broker mode. The remediation agent opens up to 4 PRs per scan
            (capped by <code>crew_pr_min_severity</code>).
          </li>
        </ol>
      </Section>

      <Section title="Glossary" id="glossary">
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginBottom: "1rem", alignItems: "center" }}>
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search terms…"
            style={{
              flex: "1 1 240px",
              minWidth: 240,
              padding: "0.5rem 0.75rem",
              borderRadius: 6,
              border: "1px solid #3f3f46",
              background: "#0a0a0f",
              color: "var(--fg)",
              fontSize: 14,
            }}
          />
          <select
            value={topic}
            onChange={(e) => setTopic(e.target.value as "" | Term["topic"])}
            style={{
              padding: "0.5rem 0.75rem",
              borderRadius: 6,
              border: "1px solid #3f3f46",
              background: "#0a0a0f",
              color: "var(--fg)",
              fontSize: 14,
            }}
          >
            <option value="">All topics</option>
            {TOPIC_ORDER.map((t) => (
              <option key={t} value={t}>
                {TOPIC_LABELS[t]}
              </option>
            ))}
          </select>
          <span style={{ color: "var(--muted)", fontSize: 13 }}>
            {filtered.length} of {TERMS.length} terms
          </span>
        </div>

        {TOPIC_ORDER.map((t) => {
          const list = grouped[t];
          if (!list?.length) return null;
          return (
            <div key={t} style={{ marginBottom: "2rem" }}>
              <h3
                id={`topic-${t}`}
                style={{
                  fontSize: 16,
                  textTransform: "uppercase",
                  letterSpacing: 0.6,
                  color: "var(--muted)",
                  margin: "0 0 0.75rem",
                }}
              >
                {TOPIC_LABELS[t]}
              </h3>
              <div style={{ display: "grid", gap: "0.75rem" }}>
                {list.map((term) => (
                  <TermCard key={term.id} term={term} />
                ))}
              </div>
            </div>
          );
        })}
        {filtered.length === 0 && (
          <p style={{ color: "var(--muted)" }}>No terms match — clear search or pick a different topic.</p>
        )}
      </Section>
    </div>
  );
}

function Section({
  title,
  id,
  children,
}: {
  title: string;
  id: string;
  children: React.ReactNode;
}) {
  return (
    <section id={id} style={{ marginBottom: "2.5rem" }}>
      <h2 style={{ fontSize: 20, marginBottom: "0.75rem" }}>{title}</h2>
      <div style={{ color: "var(--fg)", lineHeight: 1.6 }}>{children}</div>
    </section>
  );
}

function TermCard({ term }: { term: Term }) {
  return (
    <article
      id={`term-${term.id}`}
      style={{
        padding: "1rem 1.1rem",
        borderRadius: 10,
        border: "1px solid #27272f",
        background: "#111118",
        scrollMarginTop: "1.5rem",
        transition: "outline 0.2s ease",
      }}
    >
      <header style={{ display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: "0.75rem" }}>
        <h4 style={{ margin: 0, fontSize: 16, color: "#fafafa" }}>
          <Link
            to={`#${term.id}`}
            style={{ color: "inherit", textDecoration: "none" }}
            title="Permalink"
          >
            {term.label}
          </Link>
        </h4>
        <span style={{ fontSize: 11, color: "var(--muted)", textTransform: "uppercase", letterSpacing: 0.5 }}>
          {TOPIC_LABELS[term.topic]}
        </span>
      </header>
      <p style={{ margin: "0.5rem 0 0.75rem", color: "var(--fg)", fontSize: 14 }}>
        {term.short}
      </p>
      <div style={{ color: "#c4c4cc", fontSize: 13 }}>
        <Markdown>{term.long}</Markdown>
      </div>
      {term.aliases && term.aliases.length > 0 && (
        <p style={{ margin: "0.5rem 0 0", fontSize: 11, color: "#71717a" }}>
          Also known as: {term.aliases.join(", ")}
        </p>
      )}
    </article>
  );
}

/**
 * Inline SVG diagram of the scan pipeline. Pure SVG — no charting
 * library — so it stays light and tweakable as code.
 */
function ScanFlowDiagram() {
  // 9 nodes laid out left-to-right. Coords picked so labels fit
  // and arrows have room. Scroll-pannable on narrow screens.
  const nodes = [
    { x: 30, y: 40, label: "Clone", sub: "shallow / full" },
    { x: 145, y: 40, label: "Syft", sub: "CDX + SPDX" },
    { x: 260, y: 40, label: "Trivy fs", sub: "vuln + IaC + secret" },
    { x: 395, y: 40, label: "Nested OSV", sub: "transitive walk" },
    { x: 520, y: 40, label: "Typosquat", sub: "heuristic" },
    { x: 30, y: 150, label: "Reachability", sub: "import-grep" },
    { x: 175, y: 150, label: "GHSA", sub: "advisories" },
    { x: 300, y: 150, label: "Risk score", sub: "EPSS × KEV × …" },
    { x: 440, y: 150, label: "Findings sync", sub: "dedupe + upsert" },
    { x: 580, y: 150, label: "Crew chain", sub: "4 agents" },
  ];
  const arrows: [number, number][] = [
    [0, 1], [1, 2], [2, 3], [3, 4],
    [4, 7], // typosquat → risk
    [5, 7], // reach → risk
    [6, 7], // ghsa → risk
    [7, 8], [8, 9],
  ];

  const NODE_W = 100;
  const NODE_H = 56;

  return (
    <div style={{ overflowX: "auto", margin: "1rem 0", border: "1px solid #27272f", borderRadius: 10, background: "#0a0a0f" }}>
      <svg width="700" height="240" viewBox="0 0 700 240" role="img" aria-label="Scan pipeline flow diagram">
        <defs>
          <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,0 L8,4 L0,8 Z" fill="#71717a" />
          </marker>
        </defs>
        {arrows.map(([a, b], i) => {
          const ax = nodes[a].x + NODE_W / 2;
          const ay = nodes[a].y + NODE_H;
          const bx = nodes[b].x + NODE_W / 2;
          const by = nodes[b].y;
          // For arrows that cross rows, draw a curve; same-row are straight.
          const sameRow = nodes[a].y === nodes[b].y;
          const path = sameRow
            ? `M ${nodes[a].x + NODE_W} ${nodes[a].y + NODE_H / 2} L ${nodes[b].x} ${nodes[b].y + NODE_H / 2}`
            : `M ${ax} ${ay} C ${ax} ${ay + 30}, ${bx} ${by - 30}, ${bx} ${by}`;
          return <path key={i} d={path} stroke="#71717a" strokeWidth="1.5" fill="none" markerEnd="url(#arrow)" />;
        })}
        {nodes.map((n, i) => (
          <g key={i} transform={`translate(${n.x},${n.y})`}>
            <rect
              width={NODE_W}
              height={NODE_H}
              rx={6}
              fill="#111118"
              stroke="#3f3f46"
              strokeWidth={1}
            />
            <text x={NODE_W / 2} y={22} textAnchor="middle" fill="#fafafa" fontSize="13" fontWeight={600}>
              {n.label}
            </text>
            <text x={NODE_W / 2} y={42} textAnchor="middle" fill="#a1a1aa" fontSize="10">
              {n.sub}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}

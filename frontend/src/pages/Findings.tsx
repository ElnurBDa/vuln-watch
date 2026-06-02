import { useEffect, useMemo, useState, type CSSProperties } from "react";
import { Link } from "react-router-dom";

import {
  fetchFindingsList,
  type FindingKind,
  type FindingListItem,
  type FindingStatus,
  type IdentifierOp,
} from "../api/findings";
import { fetchProjects, type ProjectOut } from "../api/projects";
import { FindingStatusBadge } from "../components/ui/FindingStatusBadge";
import { SeverityBadge } from "../components/ui/SeverityBadge";
import { Term } from "../components/ui/Term";

const LIMIT = 40;

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const STATUSES: FindingStatus[] = ["open", "accepted", "resolved", "false_positive", "remediated"];

export function Findings() {
  const [items, setItems] = useState<FindingListItem[]>([]);
  const [total, setTotal] = useState(0);
  const [skip, setSkip] = useState(0);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [scanId, setScanId] = useState("");
  const [projectId, setProjectId] = useState("");
  const [scope, setScope] = useState<"" | "direct" | "nested">("");
  const [kind, setKind] = useState<"" | FindingKind>("");
  const [sort, setSort] = useState<"risk_score" | "last_seen">("risk_score");
  const [keyword, setKeyword] = useState("");
  // Debounced echo of `keyword` — keeps the input snappy while only
  // round-tripping the API after the user stops typing.
  const [keywordDebounced, setKeywordDebounced] = useState("");
  const [identifierOp, setIdentifierOp] = useState<"" | IdentifierOp>("");
  const [identifierVal, setIdentifierVal] = useState("");
  const [projects, setProjects] = useState<ProjectOut[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Debounce: wait 300ms after the user stops typing before re-fetching.
  useEffect(() => {
    const handle = window.setTimeout(() => {
      setKeywordDebounced(keyword);
      setSkip(0);
    }, 300);
    return () => window.clearTimeout(handle);
  }, [keyword]);

  const query = useMemo(
    () => ({
      skip,
      limit: LIMIT,
      ...(severity ? { severity } : {}),
      ...(status ? { status } : {}),
      ...(scanId.trim() ? { scan_id: scanId.trim() } : {}),
      ...(projectId ? { project_id: projectId } : {}),
      ...(scope ? { scope } : {}),
      ...(kind ? { kind } : {}),
      sort,
      ...(keywordDebounced.trim() ? { q: keywordDebounced.trim() } : {}),
      ...(identifierOp
        ? {
            identifier_op: identifierOp,
            ...(identifierOp === "contains" || identifierOp === "equal" || identifierOp === "in"
              ? { identifier: identifierVal }
              : {}),
          }
        : {}),
    }),
    [skip, severity, status, scanId, projectId, scope, kind, sort, keywordDebounced, identifierOp, identifierVal],
  );

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const list = await fetchProjects();
        if (!cancelled) setProjects(list);
      } catch {
        if (!cancelled) setProjects([]);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      setLoading(true);
      setError(null);
      try {
        const page = await fetchFindingsList(query);
        if (!cancelled) {
          setItems(page.items);
          setTotal(page.total);
        }
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load findings");
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [query]);

  const maxSkip = Math.max(0, total - LIMIT);
  const pageEnd = skip + items.length;

  return (
    <div>
      <h1 style={{ marginTop: 0 }}>Findings</h1>
      <p style={{ color: "var(--muted)", fontSize: 14, maxWidth: 720, marginTop: "-0.25rem" }}>
        Vulnerabilities discovered across all projects. Filter by severity, status, project, or a specific scan.
      </p>

      <div
        style={{
          marginBottom: "1rem",
          display: "flex",
          alignItems: "center",
          gap: "0.5rem",
          flexWrap: "wrap",
        }}
      >
        <input
          type="search"
          value={keyword}
          onChange={(e) => setKeyword(e.target.value)}
          placeholder="Search across CVE, package, rule id, title, description…"
          style={{
            ...inputStyle,
            flex: "1 1 360px",
            minWidth: 260,
            fontSize: 14,
          }}
        />
        {keyword && (
          <button
            type="button"
            onClick={() => setKeyword("")}
            style={{
              padding: "0.4rem 0.7rem",
              borderRadius: 6,
              border: "1px solid #3f3f46",
              background: "#111118",
              color: "var(--muted)",
              fontSize: 12,
              cursor: "pointer",
            }}
          >
            Clear
          </button>
        )}
      </div>

      <div
        style={{
          marginBottom: "1rem",
          display: "flex",
          gap: "0.5rem",
          flexWrap: "wrap",
          alignItems: "flex-end",
        }}
      >
        <label
          style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13, color: "var(--muted)" }}
          title="Filter the Identifier column (CVE / rule id / title)."
        >
          Identifier filter
          <select
            value={identifierOp}
            onChange={(e) => {
              setSkip(0);
              setIdentifierOp(e.target.value as "" | IdentifierOp);
            }}
            style={selectStyle}
          >
            <option value="">— off —</option>
            <option value="contains">contains</option>
            <option value="equal">equals</option>
            <option value="in">in (comma-list)</option>
            <option value="exists">exists</option>
            <option value="missing">missing</option>
          </select>
        </label>
        {identifierOp && identifierOp !== "exists" && identifierOp !== "missing" && (
          <input
            value={identifierVal}
            onChange={(e) => {
              setSkip(0);
              setIdentifierVal(e.target.value);
            }}
            placeholder={
              identifierOp === "in"
                ? "CVE-2026-27606, CVE-2024-21626, …"
                : "e.g. CVE-2026-27606"
            }
            className="mono"
            style={{ ...inputStyle, minWidth: 280 }}
          />
        )}
      </div>

      <div
        style={{
          display: "flex",
          flexWrap: "wrap",
          gap: "0.75rem",
          alignItems: "flex-end",
          marginBottom: "1.25rem",
        }}
      >
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13, color: "var(--muted)" }}>
          Severity
          <select
            value={severity}
            onChange={(e) => {
              setSkip(0);
              setSeverity(e.target.value);
            }}
            style={selectStyle}
          >
            <option value="">All</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13, color: "var(--muted)" }}>
          Status
          <select
            value={status}
            onChange={(e) => {
              setSkip(0);
              setStatus(e.target.value);
            }}
            style={selectStyle}
          >
            <option value="">All</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13, color: "var(--muted)" }}>
          Project
          <select
            value={projectId}
            onChange={(e) => {
              setSkip(0);
              setProjectId(e.target.value);
              if (e.target.value) setScanId("");
            }}
            style={selectStyle}
          >
            <option value="">All</option>
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13, color: "var(--muted)" }}>
          Scope
          <select
            value={scope}
            onChange={(e) => {
              setSkip(0);
              setScope(e.target.value as "" | "direct" | "nested");
            }}
            style={selectStyle}
          >
            <option value="">All</option>
            <option value="direct">Direct</option>
            <option value="nested">Nested</option>
          </select>
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13, color: "var(--muted)" }}>
          Kind
          <select
            value={kind}
            onChange={(e) => {
              setSkip(0);
              setKind(e.target.value as "" | FindingKind);
            }}
            style={selectStyle}
          >
            <option value="">All</option>
            <option value="vulnerability">Vulnerability</option>
            <option value="misconfig">Misconfig (IaC)</option>
            <option value="secret">Secret</option>
          </select>
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13, color: "var(--muted)" }}>
          Sort by
          <select
            value={sort}
            onChange={(e) => {
              setSkip(0);
              setSort(e.target.value as "risk_score" | "last_seen");
            }}
            style={selectStyle}
          >
            <option value="risk_score">Risk score</option>
            <option value="last_seen">Last seen</option>
          </select>
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 13, color: "var(--muted)" }}>
          Scan ID
          <input
            value={scanId}
            onChange={(e) => {
              setSkip(0);
              setScanId(e.target.value);
              if (e.target.value.trim()) setProjectId("");
            }}
            placeholder="Paste scan ID from a project or scan page"
            className="mono"
            style={inputStyle}
          />
        </label>
      </div>

      {error && <p style={{ color: "var(--critical)" }}>{error}</p>}
      {loading ? (
        <p style={{ color: "var(--muted)" }}>Loading…</p>
      ) : items.length === 0 ? (
        <p style={{ color: "var(--muted)" }}>
          No rows match the current filters. Clear filters or run a new scan from a project.
        </p>
      ) : (
        <>
          <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
            Showing {skip + 1}–{pageEnd} of {total}
          </p>
          <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8 }}>
            <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
              <thead>
                <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                  <th style={{ padding: "0.65rem" }}><Term term="risk-score">Risk</Term></th>
                  <th style={{ padding: "0.65rem" }}>Identifier</th>
                  <th style={{ padding: "0.65rem" }}><Term term="kind">Kind</Term></th>
                  <th style={{ padding: "0.65rem" }}>Severity</th>
                  <th style={{ padding: "0.65rem" }}>Signals</th>
                  <th style={{ padding: "0.65rem" }}><Term term="finding-status">Status</Term></th>
                  <th style={{ padding: "0.65rem" }}><Term term="cvss">CVSS</Term></th>
                  <th style={{ padding: "0.65rem" }}>Scan</th>
                  <th style={{ padding: "0.65rem" }} />
                </tr>
              </thead>
              <tbody>
                {items.map((f) => (
                  <tr key={f.id} style={{ borderBottom: "1px solid #1f1f26" }}>
                    <td className="mono" style={{ padding: "0.65rem", fontWeight: 700 }}>
                      <RiskCell score={f.risk_score ?? null} />
                    </td>
                    <td className="mono" style={{ padding: "0.65rem" }}>
                      {f.cve_id ?? f.rule_id ?? "—"}
                    </td>
                    <td style={{ padding: "0.65rem", fontSize: 12, color: "var(--muted)" }}>
                      <KindCell kind={f.kind ?? null} source={f.finding_source ?? null} scope={f.analysis_scope ?? null} depth={f.dependency_depth ?? null} />
                    </td>
                    <td style={{ padding: "0.65rem" }}>
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td style={{ padding: "0.65rem", display: "flex", gap: 4, flexWrap: "wrap" }}>
                      {f.kev ? <KevBadge /> : null}
                      {f.epss_percentile != null ? <EpssBadge percentile={f.epss_percentile} /> : null}
                    </td>
                    <td style={{ padding: "0.65rem" }}>
                      <FindingStatusBadge status={f.status} />
                    </td>
                    <td className="mono" style={{ padding: "0.65rem", color: "var(--muted)" }}>
                      {f.cvss_score != null ? f.cvss_score.toFixed(1) : "—"}
                    </td>
                    <td className="mono" style={{ padding: "0.65rem", fontSize: 12, color: "var(--muted)" }}>
                      <Link to={`/scans/${f.scan_id}`} style={{ color: "var(--accent)" }}>
                        {f.scan_id.slice(0, 8)}…
                      </Link>
                    </td>
                    <td style={{ padding: "0.65rem" }}>
                      <Link to={`/findings/${f.id}`} style={{ fontWeight: 600 }}>
                        View
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div style={{ display: "flex", gap: "0.75rem", marginTop: "1rem", alignItems: "center" }}>
            <button
              type="button"
              disabled={skip === 0}
              onClick={() => setSkip((s) => Math.max(0, s - LIMIT))}
              style={btnStyle(skip === 0)}
            >
              Previous
            </button>
            <button
              type="button"
              disabled={skip >= maxSkip}
              onClick={() => setSkip((s) => Math.min(maxSkip, s + LIMIT))}
              style={btnStyle(skip >= maxSkip)}
            >
              Next
            </button>
          </div>
        </>
      )}
    </div>
  );
}

const selectStyle: CSSProperties = {
  minWidth: 140,
  padding: "0.45rem 0.5rem",
  borderRadius: 6,
  border: "1px solid #27272f",
  background: "#18181b",
  color: "var(--fg)",
};

const inputStyle: CSSProperties = {
  minWidth: 220,
  padding: "0.45rem 0.5rem",
  borderRadius: 6,
  border: "1px solid #27272f",
  background: "#18181b",
  color: "var(--fg)",
};

function btnStyle(disabled: boolean): CSSProperties {
  return {
    padding: "0.45rem 0.9rem",
    borderRadius: 6,
    border: "none",
    background: disabled ? "#3f3f46" : "var(--accent)",
    color: disabled ? "var(--muted)" : "#0a0a0f",
    fontWeight: 600,
    cursor: disabled ? "not-allowed" : "pointer",
  };
}

function RiskCell({ score }: { score: number | null }) {
  if (score == null) return <span style={{ color: "var(--muted)" }}>—</span>;
  const colour =
    score >= 80 ? "#ff5577" : score >= 50 ? "#ffd166" : score >= 25 ? "#5ae8b5" : "var(--muted)";
  return <span style={{ color: colour }}>{score.toFixed(0)}</span>;
}

function KindCell({
  kind,
  source,
  scope,
  depth,
}: {
  kind: string | null;
  source: string | null;
  scope: string | null;
  depth: number | null;
}) {
  if (kind === "misconfig") return <span style={{ color: "#ffd166" }}>Misconfig</span>;
  if (kind === "secret") return <span style={{ color: "#ff5577" }}>Secret</span>;
  if (source === "nested_osv" || scope === "nested_osv") {
    return <span>{`Nested${depth != null ? ` L${depth}` : ""}`}</span>;
  }
  return <span>Direct</span>;
}

function KevBadge() {
  return (
    <span
      title="On the CISA Known Exploited Vulnerabilities catalog"
      style={{
        background: "#ff5577",
        color: "#0a0a0f",
        padding: "1px 6px",
        borderRadius: 4,
        fontSize: 11,
        fontWeight: 700,
        letterSpacing: 0.5,
      }}
    >
      KEV
    </span>
  );
}

function EpssBadge({ percentile }: { percentile: number }) {
  const pct = Math.round(percentile * 100);
  const colour = pct >= 90 ? "#ff5577" : pct >= 50 ? "#ffd166" : "#5ae8b5";
  return (
    <span
      title={`EPSS percentile — probability of being exploited in the next 30 days, relative to all CVEs`}
      style={{
        background: "transparent",
        color: colour,
        border: `1px solid ${colour}`,
        padding: "0 6px",
        borderRadius: 4,
        fontSize: 11,
        fontWeight: 600,
      }}
    >
      EPSS {pct}%
    </span>
  );
}

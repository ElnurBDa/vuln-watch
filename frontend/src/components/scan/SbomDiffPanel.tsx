import { useEffect, useState, type CSSProperties } from "react";

import { fetchProjectScans, type ScanSummary } from "../../api/projects";
import { fetchSbomDiff, type SbomDiff } from "../../api/scans";

type Props = {
  headScanId: string;
  projectId: string;
};

export function SbomDiffPanel({ headScanId, projectId }: Props) {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [base, setBase] = useState<string>("");
  const [diff, setDiff] = useState<SbomDiff | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const list = await fetchProjectScans(projectId);
        if (cancelled) return;
        // Default base = the most recent terminal scan that isn't the head.
        const candidates = list.filter(
          (s) => s.id !== headScanId && (s.status === "completed" || s.status === "failed"),
        );
        setScans(list);
        if (candidates.length > 0) setBase(candidates[0].id);
      } catch (e) {
        if (!cancelled) setError(e instanceof Error ? e.message : "Failed to load project scans");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [projectId, headScanId]);

  async function onCompare() {
    if (!base) return;
    setBusy(true);
    setError(null);
    setDiff(null);
    try {
      setDiff(await fetchSbomDiff(headScanId, base));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Diff failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      style={{
        marginTop: "1.5rem",
        padding: "1rem",
        border: "1px solid #27272f",
        borderRadius: 8,
      }}
    >
      <h2 style={{ fontSize: 16, marginTop: 0 }}>Compare SBOM with another scan</h2>
      <p style={{ fontSize: 12, color: "var(--muted)", marginTop: 4 }}>
        Shows added / removed / upgraded components between this scan and the one you
        select. Use it to explain why a finding suddenly appeared without opening the
        raw CycloneDX.
      </p>

      <div style={{ display: "flex", gap: 8, alignItems: "center", marginTop: 8 }}>
        <select
          value={base}
          onChange={(e) => setBase(e.target.value)}
          style={{
            padding: "0.4rem 0.5rem",
            borderRadius: 6,
            border: "1px solid #3f3f46",
            background: "#0a0a0f",
            color: "var(--fg)",
            fontSize: 13,
            minWidth: 280,
          }}
        >
          <option value="">— pick a base scan —</option>
          {scans
            .filter((s) => s.id !== headScanId)
            .map((s) => (
              <option key={s.id} value={s.id}>
                {new Date(s.created_at).toLocaleString()} · {s.status} · {s.total_components} comp
              </option>
            ))}
        </select>
        <button
          type="button"
          disabled={!base || busy}
          onClick={() => void onCompare()}
          style={{
            padding: "0.45rem 0.9rem",
            borderRadius: 6,
            border: "none",
            background: !base || busy ? "#3f3f46" : "var(--accent)",
            color: !base || busy ? "var(--muted)" : "#0a0a0f",
            fontWeight: 600,
            cursor: !base || busy ? "not-allowed" : "pointer",
          }}
        >
          {busy ? "Comparing…" : "Compare"}
        </button>
      </div>

      {error && <p style={{ color: "var(--critical)", fontSize: 13 }}>{error}</p>}
      {diff && <DiffSummary diff={diff} />}
    </section>
  );
}

function DiffSummary({ diff }: { diff: SbomDiff }) {
  return (
    <div style={{ marginTop: "1rem" }}>
      <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
        Base had <strong>{diff.base_total}</strong> components, head has{" "}
        <strong>{diff.head_total}</strong>. {diff.unchanged} unchanged.
      </p>
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: "1rem" }}>
        <Bucket title={`+ ${diff.added.length} added`} colour="#5ae8b5">
          {diff.added.length === 0 ? (
            <p style={muted}>none</p>
          ) : (
            <ul style={list}>
              {diff.added.slice(0, 50).map((c) => (
                <li key={c.purl ?? `${c.name}@${c.version}`} style={item}>
                  <span className="mono">{c.name}</span>
                  {c.version ? ` @ ${c.version}` : ""}
                </li>
              ))}
              {diff.added.length > 50 && (
                <li style={{ ...muted, fontSize: 11 }}>… and {diff.added.length - 50} more</li>
              )}
            </ul>
          )}
        </Bucket>
        <Bucket title={`− ${diff.removed.length} removed`} colour="#ff5577">
          {diff.removed.length === 0 ? (
            <p style={muted}>none</p>
          ) : (
            <ul style={list}>
              {diff.removed.slice(0, 50).map((c) => (
                <li key={c.purl ?? `${c.name}@${c.version}`} style={item}>
                  <span className="mono">{c.name}</span>
                  {c.version ? ` @ ${c.version}` : ""}
                </li>
              ))}
              {diff.removed.length > 50 && (
                <li style={{ ...muted, fontSize: 11 }}>… and {diff.removed.length - 50} more</li>
              )}
            </ul>
          )}
        </Bucket>
        <Bucket title={`↑ ${diff.upgraded.length} upgraded`} colour="#ffd166">
          {diff.upgraded.length === 0 ? (
            <p style={muted}>none</p>
          ) : (
            <ul style={list}>
              {diff.upgraded.slice(0, 50).map((c) => (
                <li key={c.purl ?? c.name} style={item}>
                  <span className="mono">{c.name}</span>: {c.from_version ?? "?"} → {c.to_version ?? "?"}
                </li>
              ))}
              {diff.upgraded.length > 50 && (
                <li style={{ ...muted, fontSize: 11 }}>… and {diff.upgraded.length - 50} more</li>
              )}
            </ul>
          )}
        </Bucket>
      </div>
    </div>
  );
}

function Bucket({ title, colour, children }: { title: string; colour: string; children: React.ReactNode }) {
  return (
    <div style={{ background: "#111118", border: "1px solid #27272f", borderRadius: 6, padding: "0.75rem" }}>
      <div style={{ color: colour, fontWeight: 600, fontSize: 13 }}>{title}</div>
      <div style={{ marginTop: 6 }}>{children}</div>
    </div>
  );
}

const list: CSSProperties = { listStyle: "none", padding: 0, margin: 0 };
const item: CSSProperties = { fontSize: 12, padding: "2px 0", borderBottom: "1px solid #1f1f26" };
const muted: CSSProperties = { color: "var(--muted)", fontSize: 12, margin: 0 };

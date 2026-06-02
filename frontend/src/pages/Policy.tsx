import { type CSSProperties, type FormEvent, useEffect, useState } from "react";

import {
  createPolicyRule,
  deletePolicyRule,
  fetchPolicyRules,
  togglePolicyRule,
  updatePolicyRule,
  type PolicyAction,
  type PolicyRuleOut,
  type PolicyRuleType,
} from "../api/policy";
import { Badge } from "../components/ui/Badge";
import { useAuthStore } from "../store/auth";

const ruleTypes: { value: PolicyRuleType; label: string }[] = [
  { value: "severity_threshold", label: "Severity threshold" },
  { value: "component_blocklist", label: "Component blocklist" },
  { value: "license_blocklist", label: "License blocklist" },
  { value: "age_threshold", label: "Component age threshold" },
];

const severities = ["critical", "high", "medium", "low"] as const;
const actions: PolicyAction[] = ["flag", "auto-close", "block-pr"];

function emptyConfigForType(t: PolicyRuleType): Record<string, unknown> {
  switch (t) {
    case "severity_threshold":
      return { threshold: "medium", action: "flag" };
    case "component_blocklist":
      return { package_name: "" };
    case "license_blocklist":
      return { license_id: "" };
    case "age_threshold":
      return { max_age_days: 365, action: "flag" };
    default:
      return {};
  }
}

export function Policy() {
  const user = useAuthStore((s) => s.user);
  const isAdmin = user?.role === "admin";

  const [rules, setRules] = useState<PolicyRuleOut[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [modal, setModal] = useState<"create" | "edit" | null>(null);
  const [editing, setEditing] = useState<PolicyRuleOut | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [formErr, setFormErr] = useState<string | null>(null);

  const [formName, setFormName] = useState("");
  const [formDesc, setFormDesc] = useState("");
  const [formType, setFormType] = useState<PolicyRuleType>("severity_threshold");
  const [formActive, setFormActive] = useState(true);
  const [thr, setThr] = useState<(typeof severities)[number]>("medium");
  const [act, setAct] = useState<PolicyAction>("flag");
  const [pkg, setPkg] = useState("");
  const [lic, setLic] = useState("");
  const [ageDays, setAgeDays] = useState(365);

  async function load() {
    setError(null);
    try {
      const data = await fetchPolicyRules();
      setRules(data);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load rules");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (!isAdmin) {
      setLoading(false);
      return;
    }
    void load();
  }, [isAdmin]);

  function openCreate() {
    setEditing(null);
    setFormName("");
    setFormDesc("");
    setFormType("severity_threshold");
    setFormActive(true);
    setThr("medium");
    setAct("flag");
    setPkg("");
    setLic("");
    setAgeDays(365);
    setFormErr(null);
    setModal("create");
  }

  function openEdit(r: PolicyRuleOut) {
    setEditing(r);
    setFormName(r.name);
    setFormDesc(r.description);
    setFormType(r.rule_type);
    setFormActive(r.is_active);
    const c = r.config;
    setThr((c.threshold as (typeof severities)[number]) || "medium");
    setAct((c.action as PolicyAction) || "flag");
    setPkg(String(c.package_name || ""));
    setLic(String(c.license_id || ""));
    setAgeDays(typeof c.max_age_days === "number" ? c.max_age_days : 365);
    setFormErr(null);
    setModal("edit");
  }

  function buildConfig(): Record<string, unknown> {
    switch (formType) {
      case "severity_threshold":
        return { threshold: thr, action: act };
      case "component_blocklist":
        return { package_name: pkg.trim() };
      case "license_blocklist":
        return { license_id: lic.trim() };
      case "age_threshold":
        return { max_age_days: ageDays, action: act };
      default:
        return {};
    }
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setFormErr(null);
    setBusyId("__form__");
    try {
      const config = buildConfig();
      if (modal === "create") {
        const r = await createPolicyRule({
          name: formName,
          description: formDesc,
          rule_type: formType,
          config,
          is_active: formActive,
        });
        setRules((prev) => [r, ...prev]);
      } else if (editing) {
        const r = await updatePolicyRule(editing.id, {
          name: formName,
          description: formDesc,
          rule_type: formType,
          config,
          is_active: formActive,
        });
        setRules((prev) => prev.map((x) => (x.id === r.id ? r : x)));
      }
      setModal(null);
    } catch (err) {
      setFormErr(err instanceof Error ? err.message : "Save failed");
    } finally {
      setBusyId(null);
    }
  }

  async function onToggle(r: PolicyRuleOut) {
    setBusyId(r.id);
    try {
      const updated = await togglePolicyRule(r.id);
      setRules((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Toggle failed");
    } finally {
      setBusyId(null);
    }
  }

  async function onDelete(r: PolicyRuleOut) {
    if (!confirm(`Delete rule "${r.name}"?`)) return;
    setBusyId(r.id);
    try {
      await deletePolicyRule(r.id);
      setRules((prev) => prev.filter((x) => x.id !== r.id));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Delete failed");
    } finally {
      setBusyId(null);
    }
  }

  if (!isAdmin) {
    return (
      <div>
        <h1 style={{ marginTop: 0 }}>Policy</h1>
        <p style={{ color: "var(--muted)" }}>Only administrators can manage policy rules.</p>
      </div>
    );
  }

  if (loading) {
    return <p style={{ color: "var(--muted)" }}>Loading policy rules…</p>;
  }

  const inputStyle: CSSProperties = {
    width: "100%",
    padding: "0.45rem 0.5rem",
    borderRadius: 6,
    border: "1px solid #27272f",
    background: "#0a0a0f",
    color: "var(--fg, #e4e4e7)",
    fontSize: 14,
  };

  const labelStyle: CSSProperties = { display: "block", fontSize: 12, color: "var(--muted)", marginBottom: 4 };

  return (
    <div>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "1rem" }}>
        <h1 style={{ marginTop: 0, fontFamily: "Syne, sans-serif" }}>Policy</h1>
        <button
          type="button"
          onClick={openCreate}
          style={{
            padding: "0.5rem 1rem",
            borderRadius: 8,
            border: "none",
            background: "var(--accent)",
            color: "#0a0a0f",
            fontWeight: 600,
            cursor: "pointer",
          }}
        >
          New rule
        </button>
      </div>
      <p style={{ color: "var(--muted)", marginTop: 0 }}>
        Rules are stored in MongoDB and read by the CrewAI policy agent during scans. Severity threshold with
        &quot;auto-close&quot; sets low-severity findings to false positive when below the threshold.
      </p>
      {error && <p style={{ color: "var(--critical)" }}>{error}</p>}

      <div style={{ marginTop: "1.25rem", display: "flex", flexDirection: "column", gap: "0.75rem" }}>
        {rules.length === 0 ? (
          <p style={{ color: "var(--muted)" }}>No rules yet. Create one to drive automated triage.</p>
        ) : (
          rules.map((r) => (
            <div
              key={r.id}
              style={{
                border: "1px solid #27272f",
                borderRadius: 10,
                padding: "1rem",
                background: "#111118",
                display: "flex",
                flexWrap: "wrap",
                gap: "0.75rem",
                alignItems: "center",
                justifyContent: "space-between",
              }}
            >
              <div style={{ flex: "1 1 240px" }}>
                <div style={{ display: "flex", gap: "0.5rem", alignItems: "center", flexWrap: "wrap" }}>
                  <strong>{r.name}</strong>
                  <Badge variant={r.is_active ? "ok" : "warning"}>{r.is_active ? "active" : "off"}</Badge>
                  <span className="mono" style={{ fontSize: 12, color: "var(--accent)" }}>
                    {r.rule_type}
                  </span>
                </div>
                {r.description && (
                  <p style={{ margin: "0.35rem 0 0", fontSize: 13, color: "var(--muted)" }}>{r.description}</p>
                )}
                <pre
                  className="mono"
                  style={{
                    margin: "0.5rem 0 0",
                    fontSize: 11,
                    color: "var(--muted)",
                    whiteSpace: "pre-wrap",
                    wordBreak: "break-word",
                  }}
                >
                  {JSON.stringify(r.config, null, 2)}
                </pre>
              </div>
              <div style={{ display: "flex", gap: "0.5rem", alignItems: "center" }}>
                <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 13, cursor: "pointer" }}>
                  <input
                    type="checkbox"
                    checked={r.is_active}
                    disabled={busyId === r.id}
                    onChange={() => void onToggle(r)}
                  />
                  enabled
                </label>
                <button
                  type="button"
                  onClick={() => openEdit(r)}
                  disabled={busyId === r.id}
                  style={{
                    padding: "0.35rem 0.65rem",
                    borderRadius: 6,
                    border: "1px solid #27272f",
                    background: "transparent",
                    color: "var(--accent)",
                    cursor: "pointer",
                  }}
                >
                  Edit
                </button>
                <button
                  type="button"
                  onClick={() => void onDelete(r)}
                  disabled={busyId === r.id}
                  style={{
                    padding: "0.35rem 0.65rem",
                    borderRadius: 6,
                    border: "1px solid #3f1d1d",
                    background: "transparent",
                    color: "var(--critical)",
                    cursor: "pointer",
                  }}
                >
                  Delete
                </button>
              </div>
            </div>
          ))
        )}
      </div>

      {modal && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.65)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 50,
            padding: "1rem",
          }}
        >
          <form
            onSubmit={onSubmit}
            style={{
              width: "min(480px, 100%)",
              background: "#111118",
              border: "1px solid #27272f",
              borderRadius: 12,
              padding: "1.25rem",
            }}
          >
            <h2 style={{ marginTop: 0, fontFamily: "Syne, sans-serif" }}>{modal === "create" ? "New rule" : "Edit rule"}</h2>
            {formErr && <p style={{ color: "var(--critical)" }}>{formErr}</p>}
            <label style={labelStyle}>Name</label>
            <input style={inputStyle} value={formName} onChange={(e) => setFormName(e.target.value)} required />
            <label style={{ ...labelStyle, marginTop: 10 }}>Description</label>
            <input style={inputStyle} value={formDesc} onChange={(e) => setFormDesc(e.target.value)} />
            <label style={{ ...labelStyle, marginTop: 10 }}>Rule type</label>
            <select
              style={{ ...inputStyle, marginBottom: 10 }}
              value={formType}
              onChange={(e) => {
                const t = e.target.value as PolicyRuleType;
                setFormType(t);
                const d = emptyConfigForType(t);
                if (d.threshold) setThr(d.threshold as (typeof severities)[number]);
                if (d.action) setAct(d.action as PolicyAction);
                if (t === "component_blocklist") setPkg(String(d.package_name || ""));
                if (t === "license_blocklist") setLic(String(d.license_id || ""));
                if (t === "age_threshold") setAgeDays(Number(d.max_age_days) || 365);
              }}
            >
              {ruleTypes.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>

            {formType === "severity_threshold" && (
              <>
                <label style={labelStyle}>Minimum severity (findings below → auto-close when action says so)</label>
                <select style={inputStyle} value={thr} onChange={(e) => setThr(e.target.value as (typeof severities)[number])}>
                  {severities.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
                <label style={{ ...labelStyle, marginTop: 10 }}>Action</label>
                <select style={inputStyle} value={act} onChange={(e) => setAct(e.target.value as PolicyAction)}>
                  {actions.map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
              </>
            )}
            {formType === "component_blocklist" && (
              <>
                <label style={labelStyle}>Package name (substring match for agent)</label>
                <input className="mono" style={inputStyle} value={pkg} onChange={(e) => setPkg(e.target.value)} required />
              </>
            )}
            {formType === "license_blocklist" && (
              <>
                <label style={labelStyle}>SPDX license id</label>
                <input className="mono" style={inputStyle} value={lic} onChange={(e) => setLic(e.target.value)} required />
              </>
            )}
            {formType === "age_threshold" && (
              <>
                <label style={labelStyle}>Max age (days since publish — informational for agent)</label>
                <input
                  type="number"
                  min={1}
                  style={inputStyle}
                  value={ageDays}
                  onChange={(e) => setAgeDays(Math.max(1, parseInt(e.target.value, 10) || 365))}
                />
                <label style={{ ...labelStyle, marginTop: 10 }}>Action</label>
                <select style={inputStyle} value={act} onChange={(e) => setAct(e.target.value as PolicyAction)}>
                  {actions.map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
              </>
            )}

            <label style={{ ...labelStyle, marginTop: 12, display: "flex", alignItems: "center", gap: 8 }}>
              <input type="checkbox" checked={formActive} onChange={(e) => setFormActive(e.target.checked)} />
              Active (Policy agent only loads active rules)
            </label>

            <div style={{ display: "flex", gap: "0.75rem", marginTop: "1.25rem", justifyContent: "flex-end" }}>
              <button
                type="button"
                onClick={() => setModal(null)}
                style={{
                  padding: "0.5rem 1rem",
                  borderRadius: 8,
                  border: "1px solid #27272f",
                  background: "transparent",
                  color: "var(--muted)",
                  cursor: "pointer",
                }}
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busyId === "__form__"}
                style={{
                  padding: "0.5rem 1rem",
                  borderRadius: 8,
                  border: "none",
                  background: "var(--accent)",
                  color: "#0a0a0f",
                  fontWeight: 600,
                  cursor: "pointer",
                }}
              >
                Save
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

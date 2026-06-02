import { type CSSProperties, type FormEvent, useEffect, useState } from "react";

import type { Role, UserPublic } from "../api/auth";
import {
  fetchAgentSettings,
  putAgentSettings,
  resetAgentSettings,
  type CrewAgentConfigBundle,
  type SingleAgentConfig,
} from "../api/agentSettings";
import {
  fetchAutomationSettings,
  putAutomationSettings,
  resetAutomationSettings,
  type AutomationConfig,
  type AutomationSettingsResponse,
} from "../api/automationSettings";
import {
  fetchSystemTuning,
  putSystemTuning,
  resetSystemTuning,
  type SystemTuningConfig,
  type SystemTuningResponse,
} from "../api/systemTuning";
import {
  fetchLlmSettings,
  putLlmSettings,
  resetLlmSettings,
  testGithubConnection,
  type EffectiveLLMConfig,
  type LLMProvider,
  type LLMSettingsGetResponse,
} from "../api/settings";
import { createUser, fetchUsers, patchUser } from "../api/users";
import { WebhooksPanel } from "../components/settings/WebhooksPanel";
import { IssueTrackersPanel } from "../components/settings/IssueTrackersPanel";
import { useAuthStore } from "../store/auth";

const LLM_PROVIDERS: LLMProvider[] = ["gemini", "claude", "azure_openai", "ollama"];
const ROLES: Role[] = ["admin", "analyst", "viewer"];

const AGENT_ROLES = ["scanner", "classifier", "policy", "remediation"] as const;
type AgentRoleKey = (typeof AGENT_ROLES)[number];

const AGENT_ROLE_LABEL: Record<AgentRoleKey, string> = {
  scanner: "1 · Scanner",
  classifier: "2 · Classifier",
  policy: "3 · Policy",
  remediation: "4 · Remediation",
};

function providerSelect(
  label: string,
  value: LLMProvider,
  onChange: (v: LLMProvider) => void,
) {
  return (
    <label style={labelStyle}>
      {label}
      <select value={value} onChange={(e) => onChange(e.target.value as LLMProvider)} style={controlStyle}>
        {LLM_PROVIDERS.map((p) => (
          <option key={p} value={p}>
            {p}
          </option>
        ))}
      </select>
    </label>
  );
}

export function Settings() {
  const user = useAuthStore((s) => s.user);
  const isAdmin = user?.role === "admin";

  const [tab, setTab] = useState<
    "users" | "llm" | "agents" | "automation" | "tuning" | "webhooks" | "trackers"
  >("users");

  // —— Users ——
  const [users, setUsers] = useState<UserPublic[]>([]);
  const [usersLoading, setUsersLoading] = useState(true);
  const [usersError, setUsersError] = useState<string | null>(null);
  const [userBusy, setUserBusy] = useState<string | null>(null);

  const [nuEmail, setNuEmail] = useState("");
  const [nuPassword, setNuPassword] = useState("");
  const [nuName, setNuName] = useState("");
  const [nuRole, setNuRole] = useState<Role>("viewer");
  const [createErr, setCreateErr] = useState<string | null>(null);
  const [createBusy, setCreateBusy] = useState(false);

  // —— LLM ——
  const [llm, setLlm] = useState<LLMSettingsGetResponse | null>(null);
  const [llmForm, setLlmForm] = useState<EffectiveLLMConfig | null>(null);
  const [llmLoading, setLlmLoading] = useState(true);
  const [llmError, setLlmError] = useState<string | null>(null);
  const [llmBusy, setLlmBusy] = useState(false);
  const [githubTestBusy, setGithubTestBusy] = useState(false);
  const [githubTestMsg, setGithubTestMsg] = useState<string | null>(null);

  // —— Crew agents ——
  const [agentRoleTab, setAgentRoleTab] = useState<AgentRoleKey>("scanner");
  const [agentForm, setAgentForm] = useState<CrewAgentConfigBundle | null>(null);
  const [agentMeta, setAgentMeta] = useState<{ overrides: boolean; updated_at: string | null } | null>(null);
  const [agentLoading, setAgentLoading] = useState(false);
  const [agentError, setAgentError] = useState<string | null>(null);
  const [agentBusy, setAgentBusy] = useState(false);

  // —— Automation (auto-merge agent) ——
  const [automation, setAutomation] = useState<AutomationSettingsResponse | null>(null);
  const [automationForm, setAutomationForm] = useState<AutomationConfig | null>(null);
  const [automationLoading, setAutomationLoading] = useState(false);
  const [automationError, setAutomationError] = useState<string | null>(null);
  const [automationBusy, setAutomationBusy] = useState(false);

  // —— System tuning ——
  const [tuning, setTuning] = useState<SystemTuningResponse | null>(null);
  const [tuningForm, setTuningForm] = useState<SystemTuningConfig | null>(null);
  const [tuningLoading, setTuningLoading] = useState(false);
  const [tuningError, setTuningError] = useState<string | null>(null);
  const [tuningBusy, setTuningBusy] = useState(false);

  async function loadUsers() {
    setUsersError(null);
    try {
      const page = await fetchUsers(0, 200);
      setUsers(page.items);
    } catch (e) {
      setUsersError(e instanceof Error ? e.message : "Failed to load users");
    } finally {
      setUsersLoading(false);
    }
  }

  async function loadLlm() {
    setLlmError(null);
    try {
      const data = await fetchLlmSettings();
      setLlm(data);
      setLlmForm({
        ...data.effective,
        scanner_agent_llm: data.effective.scanner_agent_llm as LLMProvider,
        classifier_agent_llm: data.effective.classifier_agent_llm as LLMProvider,
        policy_agent_llm: data.effective.policy_agent_llm as LLMProvider,
        remediation_agent_llm: data.effective.remediation_agent_llm as LLMProvider,
      });
    } catch (e) {
      setLlmError(e instanceof Error ? e.message : "Failed to load LLM settings");
    } finally {
      setLlmLoading(false);
    }
  }

  async function loadAgents() {
    setAgentError(null);
    setAgentLoading(true);
    try {
      const data = await fetchAgentSettings();
      setAgentForm(data.effective);
      setAgentMeta({ overrides: data.has_database_overrides, updated_at: data.updated_at });
    } catch (e) {
      setAgentError(e instanceof Error ? e.message : "Failed to load agent settings");
    } finally {
      setAgentLoading(false);
    }
  }

  useEffect(() => {
    if (!isAdmin) {
      setUsersLoading(false);
      setLlmLoading(false);
      return;
    }
    void loadUsers();
    void loadLlm();
  }, [isAdmin]);

  useEffect(() => {
    if (!isAdmin || tab !== "agents") return;
    void loadAgents();
  }, [isAdmin, tab]);

  async function loadAutomation() {
    setAutomationError(null);
    setAutomationLoading(true);
    try {
      const data = await fetchAutomationSettings();
      setAutomation(data);
      setAutomationForm(data.effective);
    } catch (e) {
      setAutomationError(e instanceof Error ? e.message : "Failed to load automation settings");
    } finally {
      setAutomationLoading(false);
    }
  }

  useEffect(() => {
    if (!isAdmin || tab !== "automation") return;
    void loadAutomation();
  }, [isAdmin, tab]);

  async function onSaveAutomation(ev: FormEvent) {
    ev.preventDefault();
    if (!automationForm) return;
    setAutomationBusy(true);
    setAutomationError(null);
    try {
      const data = await putAutomationSettings(automationForm);
      setAutomation(data);
      setAutomationForm(data.effective);
    } catch (e) {
      setAutomationError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setAutomationBusy(false);
    }
  }

  async function onResetAutomation() {
    setAutomationBusy(true);
    setAutomationError(null);
    try {
      const data = await resetAutomationSettings();
      setAutomation(data);
      setAutomationForm(data.effective);
    } catch (e) {
      setAutomationError(e instanceof Error ? e.message : "Reset failed");
    } finally {
      setAutomationBusy(false);
    }
  }

  async function loadTuning() {
    setTuningError(null);
    setTuningLoading(true);
    try {
      const data = await fetchSystemTuning();
      setTuning(data);
      setTuningForm(data.effective);
    } catch (e) {
      setTuningError(e instanceof Error ? e.message : "Failed to load system tuning");
    } finally {
      setTuningLoading(false);
    }
  }

  useEffect(() => {
    if (!isAdmin || tab !== "tuning") return;
    void loadTuning();
  }, [isAdmin, tab]);

  async function onSaveTuning(ev: FormEvent) {
    ev.preventDefault();
    if (!tuningForm) return;
    setTuningBusy(true);
    setTuningError(null);
    try {
      const data = await putSystemTuning(tuningForm);
      setTuning(data);
      setTuningForm(data.effective);
    } catch (e) {
      setTuningError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setTuningBusy(false);
    }
  }

  async function onResetTuning() {
    setTuningBusy(true);
    setTuningError(null);
    try {
      const data = await resetSystemTuning();
      setTuning(data);
      setTuningForm(data.effective);
    } catch (e) {
      setTuningError(e instanceof Error ? e.message : "Reset failed");
    } finally {
      setTuningBusy(false);
    }
  }

  async function onCreateUser(ev: FormEvent) {
    ev.preventDefault();
    setCreateErr(null);
    setCreateBusy(true);
    try {
      await createUser({
        email: nuEmail.trim(),
        password: nuPassword,
        full_name: nuName.trim(),
        role: nuRole,
      });
      setNuEmail("");
      setNuPassword("");
      setNuName("");
      setNuRole("viewer");
      await loadUsers();
    } catch (e) {
      setCreateErr(e instanceof Error ? e.message : "Create failed");
    } finally {
      setCreateBusy(false);
    }
  }

  async function onPatchUser(id: string, patch: Parameters<typeof patchUser>[1]) {
    setUserBusy(id);
    setUsersError(null);
    try {
      await patchUser(id, patch);
      await loadUsers();
    } catch (e) {
      setUsersError(e instanceof Error ? e.message : "Update failed");
    } finally {
      setUserBusy(null);
    }
  }

  async function onSaveLlm(ev: FormEvent) {
    ev.preventDefault();
    if (!llmForm) return;
    setLlmBusy(true);
    setLlmError(null);
    try {
      const data = await putLlmSettings({
        scanner_agent_llm: llmForm.scanner_agent_llm as LLMProvider,
        classifier_agent_llm: llmForm.classifier_agent_llm as LLMProvider,
        policy_agent_llm: llmForm.policy_agent_llm as LLMProvider,
        remediation_agent_llm: llmForm.remediation_agent_llm as LLMProvider,
        gemini_model: llmForm.gemini_model.trim(),
        ollama_base_url: llmForm.ollama_base_url.trim(),
        ollama_model: llmForm.ollama_model.trim(),
        crew_agent_max_iter: Number(llmForm.crew_agent_max_iter),
      });
      setLlm(data);
      setLlmForm({
        ...data.effective,
        scanner_agent_llm: data.effective.scanner_agent_llm as LLMProvider,
        classifier_agent_llm: data.effective.classifier_agent_llm as LLMProvider,
        policy_agent_llm: data.effective.policy_agent_llm as LLMProvider,
        remediation_agent_llm: data.effective.remediation_agent_llm as LLMProvider,
      });
    } catch (e) {
      setLlmError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setLlmBusy(false);
    }
  }

  async function onSaveAgents(ev: FormEvent) {
    ev.preventDefault();
    if (!agentForm) return;
    setAgentBusy(true);
    setAgentError(null);
    try {
      const data = await putAgentSettings(agentForm);
      setAgentForm(data.effective);
      setAgentMeta({ overrides: data.has_database_overrides, updated_at: data.updated_at });
    } catch (e) {
      setAgentError(e instanceof Error ? e.message : "Save failed");
    } finally {
      setAgentBusy(false);
    }
  }

  async function onResetAgents() {
    setAgentBusy(true);
    setAgentError(null);
    try {
      const data = await resetAgentSettings();
      setAgentForm(data.effective);
      setAgentMeta({ overrides: data.has_database_overrides, updated_at: data.updated_at });
    } catch (e) {
      setAgentError(e instanceof Error ? e.message : "Reset failed");
    } finally {
      setAgentBusy(false);
    }
  }

  function patchAgentRole<K extends keyof SingleAgentConfig>(role: AgentRoleKey, key: K, value: SingleAgentConfig[K]) {
    setAgentForm((prev) => {
      if (!prev) return prev;
      return { ...prev, [role]: { ...prev[role], [key]: value } };
    });
  }

  async function onTestGithub() {
    setGithubTestBusy(true);
    setGithubTestMsg(null);
    setLlmError(null);
    try {
      const r = await testGithubConnection();
      setGithubTestMsg(
        r.ok && r.github_login
          ? `OK — authenticated as ${r.github_login}.`
          : r.ok
            ? `OK — ${r.message}`
            : r.message,
      );
    } catch (e) {
      setGithubTestMsg(e instanceof Error ? e.message : "GitHub test failed");
    } finally {
      setGithubTestBusy(false);
    }
  }

  async function onResetLlm() {
    setLlmBusy(true);
    setLlmError(null);
    try {
      const data = await resetLlmSettings();
      setLlm(data);
      setLlmForm({
        ...data.effective,
        scanner_agent_llm: data.effective.scanner_agent_llm as LLMProvider,
        classifier_agent_llm: data.effective.classifier_agent_llm as LLMProvider,
        policy_agent_llm: data.effective.policy_agent_llm as LLMProvider,
        remediation_agent_llm: data.effective.remediation_agent_llm as LLMProvider,
      });
    } catch (e) {
      setLlmError(e instanceof Error ? e.message : "Reset failed");
    } finally {
      setLlmBusy(false);
    }
  }

  if (!isAdmin) {
    return (
      <div>
        <h1 style={{ marginTop: 0 }}>Settings</h1>
        <p style={{ color: "var(--muted)" }}>Only administrators can access this page.</p>
      </div>
    );
  }

  return (
    <div>
      <h1 style={{ marginTop: 0 }}>Settings</h1>
      <p style={{ color: "var(--muted)", maxWidth: 760 }}>
        Manage users, LLM routing, and CrewAI agent personas. API keys stay in the backend environment (for example{" "}
        <span className="mono">GOOGLE_API_KEY</span>). Agent prompts are stored in MongoDB and apply to the next scan&apos;s crew
        run.
      </p>

      <div style={{ display: "flex", gap: "0.5rem", marginTop: "1.25rem", borderBottom: "1px solid #27272f", flexWrap: "wrap" }}>
        {(["users", "llm", "agents", "automation", "tuning", "webhooks", "trackers"] as const).map((k) => (
          <button
            key={k}
            type="button"
            onClick={() => setTab(k)}
            style={{
              padding: "0.5rem 0.75rem",
              border: "none",
              background: "transparent",
              color: tab === k ? "var(--accent)" : "var(--muted)",
              borderBottom: tab === k ? "2px solid var(--accent)" : "2px solid transparent",
              marginBottom: -1,
              cursor: "pointer",
              textTransform: "capitalize",
            }}
          >
            {k === "llm"
              ? "LLM & crew"
              : k === "agents"
                ? "Crew agents"
                : k === "automation"
                  ? "Auto-merger"
                  : k === "tuning"
                    ? "System tuning"
                    : k === "webhooks"
                      ? "Webhooks"
                      : k === "trackers"
                        ? "Issue trackers"
                        : k}
          </button>
        ))}
      </div>

      {tab === "users" && (
        <div style={{ marginTop: "1.5rem" }}>
          {usersError && <p style={{ color: "var(--critical)" }}>{usersError}</p>}

          <section
            style={{
              marginBottom: "2rem",
              padding: "1rem",
              border: "1px solid #27272f",
              borderRadius: 8,
              maxWidth: 480,
            }}
          >
            <h2 style={{ fontSize: 16, marginTop: 0 }}>New user</h2>
            <form onSubmit={(e) => void onCreateUser(e)} style={{ display: "flex", flexDirection: "column", gap: "0.65rem" }}>
              <input
                placeholder="colleague@yourcompany.com"
                type="email"
                value={nuEmail}
                onChange={(e) => setNuEmail(e.target.value)}
                required
                style={controlStyle}
              />
              <input
                placeholder="Full name for display"
                value={nuName}
                onChange={(e) => setNuName(e.target.value)}
                required
                style={controlStyle}
              />
              <input
                placeholder="Temporary password — ask them to change after login"
                type="password"
                value={nuPassword}
                onChange={(e) => setNuPassword(e.target.value)}
                required
                minLength={8}
                style={controlStyle}
              />
              <select value={nuRole} onChange={(e) => setNuRole(e.target.value as Role)} style={controlStyle}>
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
              {createErr && <p style={{ color: "var(--critical)", margin: 0 }}>{createErr}</p>}
              <button type="submit" disabled={createBusy} style={primaryBtn(createBusy)}>
                {createBusy ? "Creating…" : "Create user"}
              </button>
            </form>
          </section>

          <h2 style={{ fontSize: 18 }}>All users</h2>
          {usersLoading ? (
            <p style={{ color: "var(--muted)" }}>Loading…</p>
          ) : (
            <div style={{ overflowX: "auto", border: "1px solid #27272f", borderRadius: 8 }}>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 14 }}>
                <thead>
                  <tr style={{ textAlign: "left", borderBottom: "1px solid #27272f" }}>
                    <th style={{ padding: "0.65rem" }}>Email</th>
                    <th style={{ padding: "0.65rem" }}>Name</th>
                    <th style={{ padding: "0.65rem" }}>Role</th>
                    <th style={{ padding: "0.65rem" }}>Active</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id} style={{ borderBottom: "1px solid #1f1f26" }}>
                      <td style={{ padding: "0.65rem" }}>{u.email}</td>
                      <td style={{ padding: "0.65rem" }}>{u.full_name}</td>
                      <td style={{ padding: "0.65rem" }}>
                        <select
                          value={u.role}
                          disabled={userBusy === u.id}
                          onChange={(e) => void onPatchUser(u.id, { role: e.target.value as Role })}
                          style={controlStyle}
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td style={{ padding: "0.65rem" }}>
                        <input
                          type="checkbox"
                          checked={u.is_active}
                          disabled={userBusy === u.id}
                          onChange={(e) => void onPatchUser(u.id, { is_active: e.target.checked })}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tab === "agents" && (
        <div style={{ marginTop: "1.5rem" }}>
          {agentError && <p style={{ color: "var(--critical)" }}>{agentError}</p>}
          {agentLoading || !agentForm ? (
            <p style={{ color: "var(--muted)" }}>Loading…</p>
          ) : (
            <form onSubmit={(e) => void onSaveAgents(e)}>
              {agentMeta && (
                <p style={{ fontSize: 13, color: "var(--muted)", marginTop: 0 }}>
                  {agentMeta.overrides
                    ? `Custom prompts active (saved ${agentMeta.updated_at ? new Date(agentMeta.updated_at).toLocaleString() : "—"}).`
                    : "Showing built-in defaults. Save to store a copy in MongoDB, or edit and save."}
                </p>
              )}
              <div
                style={{
                  display: "flex",
                  gap: "0.35rem",
                  flexWrap: "wrap",
                  marginBottom: "1rem",
                  padding: "0.35rem",
                  background: "#111118",
                  borderRadius: 8,
                  border: "1px solid #27272f",
                }}
              >
                {AGENT_ROLES.map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => setAgentRoleTab(r)}
                    style={{
                      padding: "0.4rem 0.65rem",
                      borderRadius: 6,
                      border: agentRoleTab === r ? "1px solid var(--accent)" : "1px solid transparent",
                      background: agentRoleTab === r ? "rgba(0, 212, 255, 0.12)" : "transparent",
                      color: agentRoleTab === r ? "var(--accent)" : "var(--muted)",
                      cursor: "pointer",
                      fontSize: 13,
                      fontWeight: agentRoleTab === r ? 600 : 400,
                    }}
                  >
                    {AGENT_ROLE_LABEL[r]}
                  </button>
                ))}
              </div>

              {(() => {
                const r = agentRoleTab;
                const a = agentForm[r];
                return (
                  <div
                    style={{
                      display: "grid",
                      gap: "0.85rem",
                      maxWidth: 720,
                      padding: "1.1rem",
                      border: "1px solid #27272f",
                      borderRadius: 10,
                      background: "#0d0d12",
                    }}
                  >
                    <label style={labelStyle}>
                      Role title (CrewAI <span className="mono">role</span>)
                      <input
                        value={a.title}
                        onChange={(e) => patchAgentRole(r, "title", e.target.value)}
                        style={controlStyle}
                      />
                    </label>
                    <label style={labelStyle}>
                      Goal
                      <textarea
                        value={a.goal}
                        onChange={(e) => patchAgentRole(r, "goal", e.target.value)}
                        rows={4}
                        style={{ ...controlStyle, resize: "vertical", minHeight: 88, lineHeight: 1.45 }}
                      />
                    </label>
                    <label style={labelStyle}>
                      Backstory / constraints
                      <textarea
                        value={a.backstory}
                        onChange={(e) => patchAgentRole(r, "backstory", e.target.value)}
                        rows={5}
                        style={{ ...controlStyle, resize: "vertical", minHeight: 110, lineHeight: 1.45 }}
                      />
                    </label>
                    <label style={labelStyle}>
                      Task instructions
                      <span style={{ fontSize: 11, color: "var(--muted)" }}>
                        Must include the literal substring <span className="mono">{"{scan_id}"}</span> — it is replaced at runtime.
                      </span>
                      <textarea
                        className="mono"
                        value={a.task_description}
                        onChange={(e) => patchAgentRole(r, "task_description", e.target.value)}
                        rows={10}
                        style={{ ...controlStyle, resize: "vertical", minHeight: 200, fontSize: 12, lineHeight: 1.45 }}
                      />
                    </label>
                    <label style={labelStyle}>
                      Expected output (task rubric)
                      <textarea
                        value={a.task_expected_output}
                        onChange={(e) => patchAgentRole(r, "task_expected_output", e.target.value)}
                        rows={3}
                        style={{ ...controlStyle, resize: "vertical", lineHeight: 1.45 }}
                      />
                    </label>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "0.75rem" }}>
                      <label style={labelStyle}>
                        Max iterations
                        <input
                          type="number"
                          min={8}
                          max={55}
                          value={a.max_iter}
                          onChange={(e) => patchAgentRole(r, "max_iter", Number(e.target.value))}
                          style={controlStyle}
                        />
                      </label>
                      <label style={labelStyle}>
                        Temperature
                        <input
                          type="number"
                          min={0}
                          max={2}
                          step={0.05}
                          value={a.temperature}
                          onChange={(e) => patchAgentRole(r, "temperature", Number(e.target.value))}
                          style={controlStyle}
                        />
                      </label>
                    </div>
                    <label style={{ ...labelStyle, flexDirection: "row", alignItems: "center", gap: 10 }}>
                      <input
                        type="checkbox"
                        checked={a.verbose}
                        onChange={(e) => patchAgentRole(r, "verbose", e.target.checked)}
                      />
                      Verbose agent logging
                    </label>
                    <label style={{ ...labelStyle, flexDirection: "row", alignItems: "center", gap: 10 }}>
                      <input
                        type="checkbox"
                        checked={a.allow_delegation}
                        onChange={(e) => patchAgentRole(r, "allow_delegation", e.target.checked)}
                      />
                      Allow delegation (usually off for this linear crew)
                    </label>
                  </div>
                );
              })()}

              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginTop: "1.25rem" }}>
                <button type="submit" disabled={agentBusy} style={primaryBtn(agentBusy)}>
                  {agentBusy ? "Saving…" : "Save agents to database"}
                </button>
                <button type="button" disabled={agentBusy} onClick={() => void onResetAgents()} style={ghostBtn}>
                  Restore built-in defaults (clear DB overrides)
                </button>
              </div>
            </form>
          )}
        </div>
      )}

      {tab === "llm" && (
        <div style={{ marginTop: "1.5rem" }}>
          {llmError && <p style={{ color: "var(--critical)" }}>{llmError}</p>}
          {llmLoading || !llmForm ? (
            <p style={{ color: "var(--muted)" }}>Loading…</p>
          ) : (
            <>
              {llm && (
                <p style={{ fontSize: 13, color: "var(--muted)" }}>
                  {llm.has_database_overrides
                    ? `Stored overrides active (updated ${llm.updated_at ? new Date(llm.updated_at).toLocaleString() : "—"}).`
                    : "Using environment defaults only (no document in MongoDB)."}
                </p>
              )}
              <div style={{ marginBottom: "0.75rem" }}>
                <button
                  type="button"
                  disabled={githubTestBusy}
                  onClick={() => void onTestGithub()}
                  style={ghostBtn}
                >
                  {githubTestBusy ? "Testing…" : "Test GitHub token"}
                </button>
                <p style={{ fontSize: 12, color: "var(--muted)", marginTop: "0.35rem", maxWidth: 560 }}>
                  Verifies <span className="mono">GITHUB_APP_TOKEN</span> against the GitHub API (repo automation and remediation PRs).
                </p>
                {githubTestMsg && (
                  <p style={{ fontSize: 13, marginTop: "0.35rem", color: githubTestMsg.startsWith("OK") ? "var(--ok, #10b981)" : "var(--critical)" }}>
                    {githubTestMsg}
                  </p>
                )}
              </div>
              <form onSubmit={(e) => void onSaveLlm(e)} style={{ maxWidth: 520, display: "flex", flexDirection: "column", gap: "0.75rem" }}>
                {providerSelect("Scanner agent", llmForm.scanner_agent_llm as LLMProvider, (v) =>
                  setLlmForm((s) => (s ? { ...s, scanner_agent_llm: v } : s)),
                )}
                {providerSelect("Classifier agent", llmForm.classifier_agent_llm as LLMProvider, (v) =>
                  setLlmForm((s) => (s ? { ...s, classifier_agent_llm: v } : s)),
                )}
                {providerSelect("Policy agent", llmForm.policy_agent_llm as LLMProvider, (v) =>
                  setLlmForm((s) => (s ? { ...s, policy_agent_llm: v } : s)),
                )}
                {providerSelect("Remediation agent", llmForm.remediation_agent_llm as LLMProvider, (v) =>
                  setLlmForm((s) => (s ? { ...s, remediation_agent_llm: v } : s)),
                )}
                <label style={labelStyle}>
                  Gemini model id
                  <input
                    className="mono"
                    value={llmForm.gemini_model}
                    onChange={(e) => setLlmForm((s) => (s ? { ...s, gemini_model: e.target.value } : s))}
                    style={controlStyle}
                  />
                </label>
                <label style={labelStyle}>
                  Ollama base URL
                  <input
                    className="mono"
                    value={llmForm.ollama_base_url}
                    onChange={(e) => setLlmForm((s) => (s ? { ...s, ollama_base_url: e.target.value } : s))}
                    style={controlStyle}
                  />
                </label>
                <label style={labelStyle}>
                  Ollama model
                  <input
                    className="mono"
                    value={llmForm.ollama_model}
                    onChange={(e) => setLlmForm((s) => (s ? { ...s, ollama_model: e.target.value } : s))}
                    style={controlStyle}
                  />
                </label>
                <label style={labelStyle}>
                  Crew agent max iterations
                  <input
                    type="number"
                    min={1}
                    max={120}
                    value={llmForm.crew_agent_max_iter}
                    onChange={(e) =>
                      setLlmForm((s) => (s ? { ...s, crew_agent_max_iter: Number(e.target.value) } : s))
                    }
                    style={controlStyle}
                  />
                </label>
                <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginTop: "0.5rem" }}>
                  <button type="submit" disabled={llmBusy} style={primaryBtn(llmBusy)}>
                    {llmBusy ? "Saving…" : "Save to database"}
                  </button>
                  <button type="button" disabled={llmBusy} onClick={() => void onResetLlm()} style={ghostBtn}>
                    Clear overrides (use .env only)
                  </button>
                </div>
              </form>
            </>
          )}
        </div>
      )}

      {tab === "automation" && (
        <div style={{ marginTop: "1.5rem", maxWidth: 720 }}>
          <h2 style={{ marginTop: 0 }}>Auto-merger agent</h2>
          <p style={{ color: "var(--muted)", fontSize: 13, marginTop: 0 }}>
            The auto-merger agent is a background cron that attempts to merge every open VulnWatch PR for
            projects where <span className="mono">auto_merge_agent_enabled=true</span>. It complements the
            per-scan CI-gate path (three-flag opt-in) with a project-wide opt-in instead.
          </p>
          {automationError && <p style={{ color: "var(--critical)" }}>{automationError}</p>}
          {automationLoading || !automation || !automationForm ? (
            <p style={{ color: "var(--muted)" }}>Loading…</p>
          ) : (
            <>
              <section
                style={{
                  marginBottom: "1.5rem",
                  padding: "1rem",
                  border: "1px solid #27272f",
                  borderRadius: 8,
                  background: "#111118",
                }}
              >
                <h3 style={{ marginTop: 0, fontSize: 14 }}>Infra (read-only; env-controlled)</h3>
                <p style={{ fontSize: 12, color: "var(--muted)", margin: "0 0 0.75rem" }}>
                  These values come from <span className="mono">.env</span> and require a worker restart
                  to change. The kill-switch must be on for the cron to perform any merges.
                </p>
                <dl
                  style={{
                    display: "grid",
                    gridTemplateColumns: "240px 1fr",
                    rowGap: 4,
                    columnGap: 12,
                    fontSize: 13,
                    margin: 0,
                  }}
                >
                  <dt style={{ color: "var(--muted)" }}>Kill-switch</dt>
                  <dd style={{ margin: 0 }}>
                    <span
                      style={{
                        padding: "2px 8px",
                        borderRadius: 999,
                        fontSize: 11,
                        fontWeight: 600,
                        background: automation.infra.pr_auto_merge_globally_enabled
                          ? "#0f2a14"
                          : "#2a0f0f",
                        color: automation.infra.pr_auto_merge_globally_enabled
                          ? "#86efac"
                          : "#fca5a5",
                        border: automation.infra.pr_auto_merge_globally_enabled
                          ? "1px solid #22c55e55"
                          : "1px solid #ef444455",
                      }}
                    >
                      {automation.infra.pr_auto_merge_globally_enabled ? "ENABLED" : "DISABLED"}
                    </span>
                    <span className="mono" style={{ fontSize: 11, color: "var(--muted)", marginLeft: 8 }}>
                      PR_AUTO_MERGE_GLOBALLY_ENABLED
                    </span>
                  </dd>
                  <dt style={{ color: "var(--muted)" }}>Auto-merger tick</dt>
                  <dd style={{ margin: 0 }}>
                    every {automation.infra.auto_merge_agent_tick_minutes} min{" "}
                    <span className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
                      AUTO_MERGE_AGENT_TICK_MINUTES
                    </span>
                  </dd>
                  <dt style={{ color: "var(--muted)" }}>PR-state sweep tick</dt>
                  <dd style={{ margin: 0 }}>
                    every {automation.infra.pr_state_sweep_tick_minutes} min{" "}
                    <span className="mono" style={{ fontSize: 11, color: "var(--muted)" }}>
                      PR_STATE_SWEEP_TICK_MINUTES
                    </span>
                  </dd>
                </dl>
              </section>

              <form onSubmit={(e) => void onSaveAutomation(e)}>
                <h3 style={{ fontSize: 14, marginBottom: 6 }}>Runtime knobs (applies on next tick)</h3>
                <p style={{ fontSize: 12, color: "var(--muted)", marginTop: 0 }}>
                  Stored in MongoDB. Next cron tick picks up the new values without a restart.
                  {automationMeta(automation)}
                </p>
                <div style={{ display: "grid", gap: "0.75rem", marginTop: "0.5rem" }}>
                  <label style={labelStyle}>
                    Merge method
                    <select
                      value={automationForm.merge_method}
                      onChange={(e) =>
                        setAutomationForm((s) =>
                          s
                            ? { ...s, merge_method: e.target.value as AutomationConfig["merge_method"] }
                            : s,
                        )
                      }
                      style={controlStyle}
                    >
                      <option value="squash">squash</option>
                      <option value="merge">merge</option>
                      <option value="rebase">rebase</option>
                    </select>
                  </label>
                  <label
                    style={{ ...labelStyle, flexDirection: "row", alignItems: "center", gap: 10 }}
                  >
                    <input
                      type="checkbox"
                      checked={automationForm.require_ci_success}
                      onChange={(e) =>
                        setAutomationForm((s) => (s ? { ...s, require_ci_success: e.target.checked } : s))
                      }
                    />
                    <span>
                      Require CI <span className="mono">success</span> before merging (stricter —
                      without this, neutral / no-CI also passes)
                    </span>
                  </label>
                  <label
                    style={{ ...labelStyle, flexDirection: "row", alignItems: "center", gap: 10 }}
                  >
                    <input
                      type="checkbox"
                      checked={automationForm.require_branch_protection}
                      onChange={(e) =>
                        setAutomationForm((s) =>
                          s ? { ...s, require_branch_protection: e.target.checked } : s,
                        )
                      }
                    />
                    <span>
                      Require base-branch protection with ≥1 reviewer (NFR S-04). Off only for
                      repos that accept no enforced code review.
                    </span>
                  </label>
                  <label
                    style={{ ...labelStyle, flexDirection: "row", alignItems: "center", gap: 10 }}
                  >
                    <input
                      type="checkbox"
                      checked={automationForm.enable_update_branch_fallback}
                      onChange={(e) =>
                        setAutomationForm((s) =>
                          s ? { ...s, enable_update_branch_fallback: e.target.checked } : s,
                        )
                      }
                    />
                    <span>
                      Recover peer-merge conflicts via <span className="mono">update-branch</span>{" "}
                      (merges main into the PR branch, then retries the merge)
                    </span>
                  </label>
                  <label style={labelStyle}>
                    Max PRs per project per sweep
                    <input
                      type="number"
                      min={1}
                      max={500}
                      value={automationForm.max_prs_per_sweep}
                      onChange={(e) =>
                        setAutomationForm((s) =>
                          s ? { ...s, max_prs_per_sweep: Number(e.target.value) || 1 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    PR CI wait deadline (seconds)
                    <input
                      type="number"
                      min={60}
                      max={86400}
                      value={automationForm.pr_ci_wait_deadline_sec}
                      onChange={(e) =>
                        setAutomationForm((s) =>
                          s ? { ...s, pr_ci_wait_deadline_sec: Number(e.target.value) || 60 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    PR CI poll min (seconds — first re-check after success/wait)
                    <input
                      type="number"
                      min={5}
                      max={600}
                      value={automationForm.pr_ci_poll_min_sec}
                      onChange={(e) =>
                        setAutomationForm((s) =>
                          s ? { ...s, pr_ci_poll_min_sec: Number(e.target.value) || 5 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    PR CI poll max (seconds — exponential-backoff cap)
                    <input
                      type="number"
                      min={30}
                      max={3600}
                      value={automationForm.pr_ci_poll_max_sec}
                      onChange={(e) =>
                        setAutomationForm((s) =>
                          s ? { ...s, pr_ci_poll_max_sec: Number(e.target.value) || 30 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                </div>
                <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginTop: "1rem" }}>
                  <button type="submit" disabled={automationBusy} style={primaryBtn(automationBusy)}>
                    {automationBusy ? "Saving…" : "Save"}
                  </button>
                  <button
                    type="button"
                    disabled={automationBusy}
                    onClick={() => void onResetAutomation()}
                    style={ghostBtn}
                  >
                    Reset to defaults
                  </button>
                </div>
              </form>
            </>
          )}
        </div>
      )}

      {tab === "tuning" && (
        <div style={{ marginTop: "1.5rem", maxWidth: 920 }}>
          <h2 style={{ marginTop: 0 }}>System tuning</h2>
          <p style={{ color: "var(--muted)", fontSize: 13 }}>
            SLA windows, scan limits, and external-API rate limits — all stored in
            the <span className="mono">system_tuning</span> Mongo doc.
            Empty doc = env defaults apply. Worker reads with a 30s cache, so saved
            changes take effect within ~30 seconds across all workers.
          </p>
          {tuningError && <p style={{ color: "var(--critical)" }}>{tuningError}</p>}
          {tuningLoading || !tuning || !tuningForm ? (
            <p>Loading…</p>
          ) : (
            <form onSubmit={(e) => void onSaveTuning(e)} style={{ display: "grid", gap: "1rem" }}>
              <p style={{ color: "var(--muted)", fontSize: 12, margin: 0 }}>
                {tuning.has_database_overrides
                  ? `Last saved ${new Date(tuning.updated_at!).toLocaleString()}.`
                  : "No DB override yet — defaults are in effect."}
              </p>

              <fieldset style={fieldsetStyle}>
                <legend style={legendStyle}>SLA windows (seconds)</legend>
                <div style={gridTwo}>
                  <label style={labelStyle}>
                    Triage SLA (whole scan)
                    <input
                      type="number"
                      min={60}
                      max={86400}
                      value={tuningForm.triage_sla_seconds}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, triage_sla_seconds: Number(e.target.value) || 60 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    SBOM-step SLA
                    <input
                      type="number"
                      min={30}
                      max={3600}
                      value={tuningForm.sbom_sla_seconds}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, sbom_sla_seconds: Number(e.target.value) || 30 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                </div>
              </fieldset>

              <fieldset style={fieldsetStyle}>
                <legend style={legendStyle}>Scan tuning</legend>
                <div style={gridTwo}>
                  <label style={labelStyle}>
                    Transitive (nested-OSV) deadline (seconds)
                    <input
                      type="number"
                      min={10}
                      max={3600}
                      value={tuningForm.transitive_deadline_sec}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, transitive_deadline_sec: Number(e.target.value) || 10 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    Reachability max files / ecosystem
                    <input
                      type="number"
                      min={100}
                      max={200000}
                      value={tuningForm.reachability_max_files_per_ecosystem}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s
                            ? {
                                ...s,
                                reachability_max_files_per_ecosystem:
                                  Number(e.target.value) || 100,
                              }
                            : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                </div>
              </fieldset>

              <fieldset style={fieldsetStyle}>
                <legend style={legendStyle}>Defaults</legend>
                <label
                  style={{ ...labelStyle, flexDirection: "row", alignItems: "center", gap: 10 }}
                >
                  <input
                    type="checkbox"
                    checked={tuningForm.mass_scan_default_sequential}
                    onChange={(e) =>
                      setTuningForm((s) =>
                        s ? { ...s, mass_scan_default_sequential: e.target.checked } : s,
                      )
                    }
                  />
                  <span>
                    Mass scans default to sequential (uncheck = parallel by default; callers
                    can still override per request)
                  </span>
                </label>
                <label
                  style={{ ...labelStyle, flexDirection: "row", alignItems: "center", gap: 10 }}
                >
                  <input
                    type="checkbox"
                    checked={tuningForm.crew_enabled}
                    onChange={(e) =>
                      setTuningForm((s) => (s ? { ...s, crew_enabled: e.target.checked } : s))
                    }
                  />
                  <span>
                    CrewAI enabled workspace-wide. Per-scan{" "}
                    <span className="mono">pipeline.crew_enabled</span> is the request-level
                    override.
                  </span>
                </label>
              </fieldset>

              <fieldset style={fieldsetStyle}>
                <legend style={legendStyle}>External-API rate limits</legend>
                <div style={gridTwo}>
                  <label style={labelStyle}>
                    NVD timeout (s)
                    <input
                      type="number"
                      step="0.1"
                      min={1}
                      max={600}
                      value={tuningForm.nvd_http_timeout}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, nvd_http_timeout: Number(e.target.value) || 1 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    NVD max requests / minute
                    <input
                      type="number"
                      min={1}
                      max={600}
                      value={tuningForm.nvd_max_rpm}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, nvd_max_rpm: Number(e.target.value) || 1 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    OSV timeout (s)
                    <input
                      type="number"
                      step="0.1"
                      min={1}
                      max={600}
                      value={tuningForm.osv_http_timeout}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, osv_http_timeout: Number(e.target.value) || 1 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    OSV max requests / minute
                    <input
                      type="number"
                      min={1}
                      max={600}
                      value={tuningForm.osv_max_rpm}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, osv_max_rpm: Number(e.target.value) || 1 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    GHSA timeout (s)
                    <input
                      type="number"
                      step="0.1"
                      min={1}
                      max={600}
                      value={tuningForm.ghsa_http_timeout}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, ghsa_http_timeout: Number(e.target.value) || 1 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    GHSA max requests / minute
                    <input
                      type="number"
                      min={1}
                      max={600}
                      value={tuningForm.ghsa_max_rpm}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, ghsa_max_rpm: Number(e.target.value) || 1 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                </div>
              </fieldset>

              <fieldset style={fieldsetStyle}>
                <legend style={legendStyle}>Risk scoring (Tier 1 #1)</legend>
                <p style={{ fontSize: 12, color: "var(--muted)", margin: "0 0 0.75rem" }}>
                  Composite score = severity × reachability × EPSS × KEV × exposure × business
                  criticality. Values surface as the "Risk" column on Findings and the breakdown
                  panel on each finding's detail page.
                </p>
                <div style={gridTwo}>
                  <label style={labelStyle}>
                    KEV floor (0 disables)
                    <input
                      type="number"
                      min={0}
                      max={100}
                      step={1}
                      value={tuningForm.risk_kev_floor}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, risk_kev_floor: Number(e.target.value) || 0 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    KEV multiplier
                    <input
                      type="number"
                      min={0.5}
                      max={5}
                      step={0.1}
                      value={tuningForm.risk_kev_multiplier}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, risk_kev_multiplier: Number(e.target.value) || 1 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    EPSS multiplier @ percentile 0
                    <input
                      type="number"
                      min={0}
                      max={5}
                      step={0.05}
                      value={tuningForm.risk_epss_min_mult}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, risk_epss_min_mult: Number(e.target.value) || 0 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                  <label style={labelStyle}>
                    EPSS multiplier @ percentile 1.0
                    <input
                      type="number"
                      min={0}
                      max={5}
                      step={0.05}
                      value={tuningForm.risk_epss_max_mult}
                      onChange={(e) =>
                        setTuningForm((s) =>
                          s ? { ...s, risk_epss_max_mult: Number(e.target.value) || 0 } : s,
                        )
                      }
                      style={controlStyle}
                    />
                  </label>
                </div>
                <details style={{ marginTop: "0.75rem" }}>
                  <summary style={{ cursor: "pointer", fontSize: 12, color: "var(--muted)" }}>
                    Severity / reachability / exposure weights (advanced)
                  </summary>
                  <p style={{ fontSize: 11, color: "var(--muted)", margin: "0.5rem 0 0.75rem" }}>
                    Edit the JSON inline. Keys must stay lowercase. Severity values are 0..100
                    base scores; the others are multipliers.
                  </p>
                  <div style={gridTwo}>
                    <label style={labelStyle}>
                      Severity weights (JSON)
                      <textarea
                        rows={6}
                        style={{ ...controlStyle, fontFamily: "monospace" }}
                        value={JSON.stringify(tuningForm.risk_severity_weights, null, 2)}
                        onChange={(e) => {
                          try {
                            const parsed = JSON.parse(e.target.value);
                            setTuningForm((s) =>
                              s ? { ...s, risk_severity_weights: parsed } : s,
                            );
                          } catch {
                            /* swallow until valid */
                          }
                        }}
                      />
                    </label>
                    <label style={labelStyle}>
                      Reachability weights (JSON)
                      <textarea
                        rows={4}
                        style={{ ...controlStyle, fontFamily: "monospace" }}
                        value={JSON.stringify(tuningForm.risk_reachability_weights, null, 2)}
                        onChange={(e) => {
                          try {
                            const parsed = JSON.parse(e.target.value);
                            setTuningForm((s) =>
                              s ? { ...s, risk_reachability_weights: parsed } : s,
                            );
                          } catch {
                            /* swallow */
                          }
                        }}
                      />
                    </label>
                    <label style={labelStyle}>
                      Exposure weights (JSON)
                      <textarea
                        rows={4}
                        style={{ ...controlStyle, fontFamily: "monospace" }}
                        value={JSON.stringify(tuningForm.risk_exposure_weights, null, 2)}
                        onChange={(e) => {
                          try {
                            const parsed = JSON.parse(e.target.value);
                            setTuningForm((s) =>
                              s ? { ...s, risk_exposure_weights: parsed } : s,
                            );
                          } catch {
                            /* swallow */
                          }
                        }}
                      />
                    </label>
                  </div>
                </details>
              </fieldset>

              <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
                <button type="submit" disabled={tuningBusy} style={primaryBtn(tuningBusy)}>
                  {tuningBusy ? "Saving…" : "Save"}
                </button>
                <button
                  type="button"
                  disabled={tuningBusy}
                  onClick={() => void onResetTuning()}
                  style={ghostBtn}
                >
                  Reset to defaults
                </button>
              </div>
            </form>
          )}
        </div>
      )}

      {tab === "webhooks" && (
        <div style={{ marginTop: "1.5rem" }}>
          <h2 style={{ marginTop: 0 }}>Webhooks</h2>
          <WebhooksPanel canEdit={isAdmin} />
        </div>
      )}

      {tab === "trackers" && (
        <div style={{ marginTop: "1.5rem" }}>
          <h2 style={{ marginTop: 0 }}>Issue trackers</h2>
          <IssueTrackersPanel canEdit={isAdmin} />
        </div>
      )}
    </div>
  );
}

const fieldsetStyle: CSSProperties = {
  border: "1px solid #27272f",
  borderRadius: 8,
  padding: "0.75rem 1rem 1rem",
  margin: 0,
};

const legendStyle: CSSProperties = {
  padding: "0 0.5rem",
  fontSize: 13,
  color: "var(--accent)",
};

const gridTwo: CSSProperties = {
  display: "grid",
  gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
  gap: "0.75rem 1rem",
};

function automationMeta(a: AutomationSettingsResponse): string {
  if (!a.has_database_overrides) return " No DB override yet — defaults are in effect.";
  if (!a.updated_at) return "";
  return ` Last saved ${new Date(a.updated_at).toLocaleString()}.`;
}

const labelStyle: CSSProperties = { display: "flex", flexDirection: "column", gap: 6, fontSize: 13, color: "var(--muted)" };

const controlStyle: CSSProperties = {
  padding: "0.45rem 0.5rem",
  borderRadius: 6,
  border: "1px solid #27272f",
  background: "#18181b",
  color: "var(--fg)",
};

function primaryBtn(disabled: boolean): CSSProperties {
  return {
    padding: "0.5rem 1rem",
    borderRadius: 6,
    border: "none",
    background: disabled ? "#3f3f46" : "var(--accent)",
    color: disabled ? "var(--muted)" : "#0a0a0f",
    fontWeight: 600,
    cursor: disabled ? "not-allowed" : "pointer",
  };
}

const ghostBtn: CSSProperties = {
  padding: "0.5rem 1rem",
  borderRadius: 6,
  border: "1px solid #27272f",
  background: "transparent",
  color: "var(--fg)",
  fontWeight: 600,
  cursor: "pointer",
};

// Idempotent bootstrap of per-actor Mongo users (NFR S-02).
//
// Run from inside a mongosh container that connects as the root user.
// Creates / updates one custom role per actor and a matching user, with
// collection-level grants narrowed to what each agent's tools actually do.
//
// Required env vars (passed in via `--eval` from the wrapper):
//   DB_NAME                — target application database (e.g. "vulnwatch")
//   MONGO_BROKER_PASSWORD       (used by crew_broker orchestration)
//   MONGO_SCANNER_PASSWORD      (read-only — scans + sbom_components)
//   MONGO_CLASSIFIER_PASSWORD   (findings rw + scans read)
//   MONGO_POLICY_PASSWORD       (findings rw + policy_rules read + audit insert)
//   MONGO_REMEDIATION_PASSWORD  (findings rw + projects read + audit insert)
//   MONGO_CI_GATE_PASSWORD      (findings rw + projects/scans read + audit insert)
//
// Empty/missing passwords are skipped so the script is safe to re-run after
// rotating only one actor.

(function () {
  const dbName = (typeof DB_NAME !== "undefined" && DB_NAME) || "vulnwatch";
  const target = db.getSiblingDB(dbName);
  const adminDb = db.getSiblingDB("admin");

  function priv(coll, actions) {
    return { resource: { db: dbName, collection: coll }, actions: actions };
  }

  // Each entry: actor key → { roleName, privileges, password env name }.
  const actors = [
    {
      key: "broker",
      role: "vw_role_broker",
      passwordEnv: "MONGO_BROKER_PASSWORD",
      privileges: [
        // crew orchestration: scan-state pushes, agent_log, agent_pipeline_steps,
        // crew_*, status, completed_at, sla_* — all on the scans collection.
        priv("scans", ["find", "update", "insert"]),
        // SLA finalisation looks up project-level overrides.
        priv("projects", ["find"]),
        // _run_single_agent_sync reads these to load LLM keys + Crew prompts.
        priv("llm_settings", ["find"]),
        priv("crew_agent_settings", ["find"]),
        priv("agent_settings", ["find"]),
        priv("automation_settings", ["find"]),
        // NFR S-04 + system tuning — wrapper looks up these on every merge
        // attempt / hot-path call. Read-only is enough.
        priv("system_tuning", ["find"]),
      ],
    },
    {
      key: "scanner",
      role: "vw_role_scanner",
      passwordEnv: "MONGO_SCANNER_PASSWORD",
      privileges: [
        priv("scans", ["find"]),
        priv("sbom_components", ["find"]),
      ],
    },
    {
      key: "classifier",
      role: "vw_role_classifier",
      passwordEnv: "MONGO_CLASSIFIER_PASSWORD",
      privileges: [
        priv("findings", ["find", "update"]),
        // mongo_list_findings_brief reads scans for pipeline flags.
        priv("scans", ["find"]),
      ],
    },
    {
      key: "policy",
      role: "vw_role_policy",
      passwordEnv: "MONGO_POLICY_PASSWORD",
      privileges: [
        priv("findings", ["find", "update"]),
        priv("policy_rules", ["find"]),
        priv("scans", ["find"]),
        priv("audit_events", ["insert"]),
      ],
    },
    {
      key: "remediation",
      role: "vw_role_remediation",
      passwordEnv: "MONGO_REMEDIATION_PASSWORD",
      privileges: [
        priv("findings", ["find", "update"]),
        priv("projects", ["find"]),
        priv("scans", ["find"]),
        priv("audit_events", ["insert"]),
      ],
    },
    {
      key: "ci_gate",
      role: "vw_role_ci_gate",
      passwordEnv: "MONGO_CI_GATE_PASSWORD",
      privileges: [
        priv("findings", ["find", "update"]),
        priv("projects", ["find"]),
        priv("scans", ["find"]),
        priv("audit_events", ["insert"]),
        priv("automation_settings", ["find"]),
      ],
    },
  ];

  function ensureRole(roleName, privileges) {
    const exists = target.getRole(roleName);
    if (exists) {
      target.updateRole(roleName, { privileges: privileges, roles: [] });
      print("updated role: " + roleName);
    } else {
      target.createRole({
        role: roleName,
        privileges: privileges,
        roles: [],
      });
      print("created role: " + roleName);
    }
  }

  function ensureUser(username, password, roleName) {
    // Users live in the application DB and authenticate against it.
    const existing = target.getUser(username);
    const roleAssignment = [{ role: roleName, db: dbName }];
    if (existing) {
      target.updateUser(username, { pwd: password, roles: roleAssignment });
      print("updated user: " + username);
    } else {
      target.createUser({
        user: username,
        pwd: password,
        roles: roleAssignment,
      });
      print("created user: " + username);
    }
  }

  for (let i = 0; i < actors.length; i++) {
    const a = actors[i];
    const password =
      typeof process !== "undefined" && process.env
        ? process.env[a.passwordEnv]
        : null;
    if (!password) {
      // Allow scripted partial rotations — a missing password skips that actor.
      print("skip " + a.key + ": " + a.passwordEnv + " not set");
      continue;
    }
    ensureRole(a.role, a.privileges);
    ensureUser("vw_" + a.key, password, a.role);
  }
})();

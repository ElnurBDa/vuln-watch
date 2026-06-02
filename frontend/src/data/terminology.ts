/**
 * Terminology dictionary used by both the Knowledge Portal page
 * (/knowledge) and the inline `<Term>` tooltip wrapper from
 * components/ui/Term.tsx.
 *
 * Each entry has a stable `id` that's also the URL hash on the
 * Knowledge page (e.g. /knowledge#kev). When you add a term:
 *   - keep the id lowercase, kebab-case, stable forever (it's a URL).
 *   - keep `short` to one or two sentences — that's what the hover
 *     tooltip shows.
 *   - put expanded details + examples in `long`; that renders on the
 *     portal page below the term card.
 */

export type Term = {
  id: string;
  /** Display label (the canonical capitalisation / spacing). */
  label: string;
  /** Aliases that also resolve to this term — when a `<Term term="..."/>`
   * tag uses one of these the tooltip still finds the right entry. */
  aliases?: string[];
  /** Topic group for the side-nav on the portal page. */
  topic:
    | "scan-pipeline"
    | "risk"
    | "findings"
    | "agents"
    | "policy"
    | "ops"
    | "compliance";
  /** One-or-two-sentence summary used in the hover tooltip. */
  short: string;
  /** Long-form explanation rendered on /knowledge. Plain text — line
   * breaks are paragraph separators on the portal. Keep code-y tokens
   * in backticks. */
  long: string;
};

export const TERMS: Term[] = [
  // ── Scan pipeline ──────────────────────────────────────────────────
  {
    id: "sbom",
    label: "SBOM",
    aliases: ["software bill of materials"],
    topic: "scan-pipeline",
    short:
      "Software Bill of Materials — the inventory of components a build pulled in. VulnWatch generates one with Syft (or backfills from Trivy CycloneDX) and stores both CycloneDX and SPDX-JSON forms.",
    long:
      "An SBOM lists every package + version your project depends on, transitively. VulnWatch produces it during the scan's `syft` stage and persists it in two parallel formats:\n\n• CycloneDX-JSON — the canonical form we use for diffing scans and feeding the nested-OSV walker.\n• SPDX-JSON — the regulatory format (OMB M-22-18, NIS2) you'd hand to an auditor or downstream consumer.\n\nIf Syft yields zero components (some bun.lock layouts, Go modules with no go.sum), the pipeline backfills from Trivy's CycloneDX emitter so the scan still has a SBOM to operate on.",
  },
  {
    id: "purl",
    label: "PURL",
    aliases: ["package url", "package-url"],
    topic: "scan-pipeline",
    short:
      "Canonical package identity — `pkg:npm/@scope/name@1.2.3`. CycloneDX uses it; we key dedupe and OSV lookups off it.",
    long:
      "PURL (Package URL) is the spec for naming a package across ecosystems. The pieces are: scheme (`pkg:`), type (`npm`, `pypi`, `maven`, …), optional namespace / scope, name, and version.\n\nWhy it matters here: scoped npm packages (`@astrojs/check`) and unscoped ones with the same basename (`check`) are *different* packages. We key OSV queries and the typosquat detector off the full scoped form derived from the PURL — bare-basename matching used to produce false-positive malware advisories on legitimate scoped packages.",
  },
  {
    id: "syft",
    label: "Syft",
    topic: "scan-pipeline",
    short:
      "Anchore's SBOM generator. Runs first in the pipeline; emits both CycloneDX and SPDX in a single pass.",
    long:
      "We invoke Syft once per scan with `-o cyclonedx-json -o spdx-json` so both formats come out of one parser pass. When Syft can't produce a non-empty SBOM (some lockfile shapes), we fall back to Trivy's CycloneDX emitter and continue the pipeline against that.",
  },
  {
    id: "trivy",
    label: "Trivy",
    topic: "scan-pipeline",
    short:
      "Aqua's multi-mode scanner. We run a single `trivy fs --scanners vuln,misconfig,secret` invocation and split the typed rows ourselves.",
    long:
      "One Trivy filesystem walk produces three result classes, gated by per-scan flags:\n\n• `vuln` — package CVEs (always on).\n• `misconfig` — Terraform / k8s / Dockerfile rules; controlled by `trivy_iac_enabled`.\n• `secret` — committed credentials; controlled by `trivy_secret_enabled`.\n\nWe also use Trivy's CycloneDX emitter as the SBOM backfill when Syft yields zero components, and Trivy `image` to scan referenced container images.",
  },
  {
    id: "nested-osv",
    label: "Nested OSV",
    aliases: ["transitive osv", "nested-osv pass", "transitive scan"],
    topic: "scan-pipeline",
    short:
      "Walks the CycloneDX dependency graph and queries OSV.dev per node. Surfaces CVEs in *transitive* dependencies that lockfile parsers alone don't flag.",
    long:
      "After Syft / Trivy emit the SBOM, we read the `dependencies[].dependsOn` graph. For every component between `transitive_min_depth` and `transitive_max_depth`, we POST to api.osv.dev with the package + version and dump any returned vulns with full chain metadata (`bun.lock > astro > vite > rollup > rollup`).\n\nThe walker is bounded by `max_transitive_nodes` and a soft deadline (`TRANSITIVE_DEADLINE_SEC`) so it never starves the rest of the pipeline.",
  },
  {
    id: "reachability",
    label: "Reachability",
    aliases: ["reachable", "unreachable"],
    topic: "scan-pipeline",
    short:
      "Heuristic that splits findings into `reachable` / `unreachable` / `unknown` based on whether the package is imported in repo source.",
    long:
      "The default classifier is import-grep: per ecosystem we generate import-statement regexes (`from x`, `require('x')`, `import \"x\"`, …) and flag packages whose name appears in any source file. There's also an opt-in stricter AST classifier that requires the imported symbol to be *invoked*, not just imported.\n\nThe verdict feeds the composite risk score (multipliers default to 1.5 / 1.0 / 0.5) and is rendered on the finding detail panel.",
  },
  {
    id: "ghsa-enrichment",
    label: "GHSA enrichment",
    topic: "scan-pipeline",
    short:
      "Cross-references each CVE against the GitHub Security Advisory database. Backfills `ghsa_id`, `vendor_advisory_url`, and `fixed_version` when Trivy/OSV left them blank.",
    long:
      "GHSA carries fix data Trivy/OSV sometimes don't (especially for npm). The enrichment pass runs concurrently with reachability when `stages_parallel=true` (default) so the parallel I/O doesn't extend the wallclock.",
  },
  {
    id: "typosquat",
    label: "Typosquat",
    aliases: ["typo-squat", "starjacking"],
    topic: "scan-pipeline",
    short:
      "Heuristic flagging components whose name is 1–2 edits from a popular package, or that include suspicious tokens (`-dev2`, `official-`, `_pkg`).",
    long:
      "We compute Damerau-Levenshtein distance against a curated `POPULAR` list per ecosystem and emit a finding when distance is between 1 and 2. The `Identifier` looks like `Possible typo-squat: foo ↔ bar`. False-positive prone — that's why severity caps at `high` and reachability is left at `unknown`.\n\nScoped npm packages (`@scope/name`) compare against the full scoped form so legitimate scoped packages don't false-positive against bare popular names.",
  },
  {
    id: "slsa",
    label: "SLSA / sigstore",
    topic: "scan-pipeline",
    short:
      "Supply-chain attestation chain. We surface signature + provenance status when `cosign` is installed on the worker.",
    long:
      "SLSA (Supply-chain Levels for Software Artifacts) defines build-provenance levels. `sigstore` is the keyless signing toolchain. When the worker has `cosign` installed and the project is built with provenance, the scan detail page shows whether each artefact has a verified signature and what build it came from. Without `cosign` the scan flags `tool_missing`.",
  },

  // ── Risk scoring ───────────────────────────────────────────────────
  {
    id: "risk-score",
    label: "Risk score",
    topic: "risk",
    short:
      "Composite 0–100 score combining severity × reachability × EPSS × KEV × asset exposure × business criticality. Drives the default sort on the Findings page.",
    long:
      "The formula: `base × reach_mult × epss_mult × kev_mult × exposure_mult × crit_mult`, clamped to [0, 100]. Weights live in the `system_tuning` collection and can be overridden without a redeploy.\n\nThe finding detail page renders the full breakdown so you can see exactly which factor is moving the score. KEV-listed findings clamp to a configurable floor (defaults to 60) so a known-exploited CVE never ranks below that even if its other factors are low.",
  },
  {
    id: "epss",
    label: "EPSS",
    topic: "risk",
    short:
      "Exploit Prediction Scoring System — FIRST.org's daily probability that a CVE will be exploited in the next 30 days. We cache the full feed locally.",
    long:
      "EPSS is updated daily; we refresh the local `epss_cache` collection every 24h (`refresh_risk_feeds` cron, 02:17 UTC). Each finding gets `epss_score` (0–1) and `epss_percentile` (0–1). The composite risk score uses the percentile as a multiplier between the configured min and max.",
  },
  {
    id: "kev",
    label: "KEV",
    aliases: ["cisa kev"],
    topic: "risk",
    short:
      "CISA Known Exploited Vulnerabilities catalogue. KEV-listed CVEs are confirmed exploited in the wild — they get a multiplier and a score floor.",
    long:
      "KEV is CISA's curated list of CVEs with documented exploitation. We refresh the JSON feed daily into `kev_cache` and tag every finding whose `cve_id` is on the list. The risk score multiplier defaults to 2.0 and the floor to 60, so a KEV finding with otherwise-low signals still ranks above unscored noise.",
  },
  {
    id: "exposure",
    label: "Asset exposure",
    aliases: ["exposure"],
    topic: "risk",
    short:
      "Per-project field describing where the artefact runs: `public` / `partner` / `internal` / `isolated`. Multiplies the risk score.",
    long:
      "Set this on the project page under Project Settings. A finding on a public-internet-facing project ranks higher than the same finding on an isolated build artefact. Defaults are 1.4 / 1.2 / 1.0 / 0.8; tunable in `system_tuning.risk_exposure_weights`.",
  },
  {
    id: "business-criticality",
    label: "Business criticality",
    topic: "risk",
    short:
      "1 (throw-away) … 5 (mission-critical). Multiplies the risk score so the same vuln on a flagship app ranks above a sandbox repo.",
    long:
      "Set on the project page. The multiplier ramps linearly from ~0.76 at criticality 1 to ~1.40 at criticality 5. When unset (null), the scorer treats the project as a 3 — average importance.",
  },
  {
    id: "cvss",
    label: "CVSS",
    topic: "risk",
    short:
      "Common Vulnerability Scoring System — 0–10 base score from NVD. Used as one input to severity but **not** the same thing as VulnWatch's risk score.",
    long:
      "CVSS is what NVD publishes when a CVE is registered: an impact / exploitability number that's useful but ignores your runtime context (is the package even imported? is the host public?). VulnWatch's `risk_score` overlays the contextual signals on top of the base severity to produce something you can actually triage on.",
  },

  // ── Findings ───────────────────────────────────────────────────────
  {
    id: "finding",
    label: "Finding",
    topic: "findings",
    short:
      "A single deduplicated vulnerability / misconfig / secret / typosquat row. Persists across scans and accumulates triage state (notes, status, PR).",
    long:
      "Findings are the master records. A scan emits raw rows; `finding_sync` collapses duplicates by `dedupe_key` and upserts onto the master, preserving triage fields the human added (`status`, `notes`, `assigned_to`, `agent_summary`, `pr_url`). One finding can be seen on many scans — `last_seen_scan_id` and `first_seen_at` track that range.",
  },
  {
    id: "dedupe-key",
    label: "Dedupe key",
    topic: "findings",
    short:
      "Stable identity for a finding across scans. CVE rows: `cve_id\\x1fpackage\\x1fversion\\x1fcomponent_id`. Misconfig / secret / typosquat use other shapes.",
    long:
      "When a scan finishes, every raw row goes through `_finding_dedupe_key`. CVE-shaped rows hash on (cve_id, package, version, component_id, optional source/path); misconfigs hash on (kind, rule_id, file_path, start_line); typosquat on (`typosquat::npm::name`).\n\nIdentical dedupe_keys upsert onto the same master finding doc — that's how triage state survives rescans.",
  },
  {
    id: "kind",
    label: "Finding kind",
    topic: "findings",
    short:
      "What this finding *is*. One of `vulnerability` (CVE), `misconfig` (Trivy IaC rule), `secret` (committed credential), `typosquat`.",
    long:
      "The `kind` field decides which fields are populated: vulnerabilities have `cve_id` / `cvss_score` / `package_name`; misconfigs have `rule_id` / `file_path` / `start_line`; secrets have `rule_id` / `file_path`; typosquats carry their own `rule_id` (`VW-TYPOSQUAT-NPM`) and reference the suspected popular target in the description.",
  },
  {
    id: "finding-status",
    label: "Finding status",
    topic: "findings",
    short:
      "Workflow state — `open`, `accepted`, `resolved`, `false_positive`, `remediated`. Set by humans, agents, or automatic policy rules.",
    long:
      "• `open` — newly seen, not yet triaged.\n• `accepted` — risk acknowledged but kept (no fix planned).\n• `resolved` — manually closed.\n• `false_positive` — explicitly marked as not-a-real-finding; suppressed on rescan.\n• `remediated` — auto-set when a VulnWatch PR for this finding lands on `main`.\n\nThe Status filter on the Findings page filters by this value.",
  },
  {
    id: "analysis-scope",
    label: "Analysis scope",
    aliases: ["finding source", "finding_source"],
    topic: "findings",
    short:
      "Which pass produced the row: `trivy_fs`, `nested_osv`, `trivy_misconfig`, `trivy_secret`, `typosquat`, `image_scan`.",
    long:
      "When the same CVE shows up via two passes (e.g. trivy_fs *and* nested_osv), the upstream dedupe in `worker._dedupe_combined_rows` keeps the worst-severity row's data and merges in the loser's `dependency_chain` so you keep the transitive trace. The persisted `analysis_scope` reflects whichever pass won.",
  },
  {
    id: "dependency-chain",
    label: "Dependency chain",
    topic: "findings",
    short:
      "How this finding was reached transitively, e.g. `bun.lock > astro > vite > rollup > rollup`. Only set for nested-OSV findings.",
    long:
      "When the nested-OSV walker finds a CVE on a package buried 3 levels deep in your dep graph, it preserves the path so you can see *why* you have the package without diffing lockfiles. Surfaced on the finding detail page and used by the remediation agent to phrase the upgrade target.",
  },

  // ── Agents ─────────────────────────────────────────────────────────
  {
    id: "crew-chain",
    label: "Crew chain",
    aliases: ["crewai", "agent chain"],
    topic: "agents",
    short:
      "Four-agent pipeline that runs after the scanner stage: `scanner → classifier → policy → remediation`. Default mode chains four ARQ jobs (broker mode).",
    long:
      "Each agent is a CrewAI agent with role-specific tools (NVD lookup, OSV query, Mongo write, GitHub PR open). Prompts are stored in `crew_agent_settings` and DB-overridable from the Settings page.\n\nIn broker mode (default) every step is its own ARQ job, so cancellation, retries, and per-stage timing are observable. In-process mode (`CREW_USE_BROKER=false`) is the legacy single-flow fallback.",
  },
  {
    id: "scanner-agent",
    label: "Scanner agent",
    topic: "agents",
    short:
      "First agent — reads the scan snapshot and writes a 4–7 sentence discovery brief. Doesn't call any external API.",
    long:
      "Sees `total_components`, `total_findings`, the severity histogram, and a sample of SBOM components. Produces a plain-language brief that becomes part of `crew_summary_text` and feeds the next agent's prompt context.",
  },
  {
    id: "classifier-agent",
    label: "Classifier agent",
    topic: "agents",
    short:
      "Enriches up to 10 high-severity findings with NVD descriptions, sets `agent_summary`, and reaches OSV when ecosystem context helps.",
    long:
      "Capped on tool calls (10 NVD lookups, 10 enrichment writes) so a long tail of mediums doesn't drain the LLM budget. Writes to the `agent_summary` field on each enriched finding; that summary is what the Findings page shows in the description column.",
  },
  {
    id: "policy-agent",
    label: "Policy agent",
    topic: "agents",
    short:
      "Reads `policy_rules` from Mongo and applies status changes when a rule clearly matches. Never invents rules.",
    long:
      "If an active `severity_threshold` rule says \"auto-close info-level findings\", this agent flips matching rows to `false_positive` and records the rule name in the policy note. With zero active rules it stops gracefully.",
  },
  {
    id: "remediation-agent",
    label: "Remediation agent",
    topic: "agents",
    short:
      "Writes per-finding markdown remediation guidance (saved on `remediation_suggestion`) and opens GitHub PRs when the project has a token + the pipeline allows it.",
    long:
      "Caps: 10 remediation suggestions per scan, 4 PR attempts. Prefers high-severity rows for PRs. Each PR carries a structured description with package + target version + manifest list + verification steps. With `crew_pr_wait_for_ci=true` the broker polls CI and records `pr_ci_status`; with `crew_pr_auto_merge_when_green` (and the project + global flag) the auto-merger lands the PR when CI is green.",
  },

  // ── Policy / governance ────────────────────────────────────────────
  {
    id: "policy-rule",
    label: "Policy rule",
    topic: "policy",
    short:
      "Stored under `policy_rules`. Drives the policy agent and the CI gate (`vulnwatch ci`). Severity-threshold + KEV + risk-score gates supported.",
    long:
      "Each rule has: name, action (block / flag / auto-close / mark-false-positive), and trigger (severity-threshold / kev / risk-score / specific-CVE). The policy preview on the scan page shows what would fire without applying it; the live application happens during the policy agent step.",
  },
  {
    id: "ci-gate",
    label: "CI gate",
    topic: "policy",
    short:
      "Push-mode pre-merge check via the `vulnwatch ci` CLI + project tokens. Returns a verdict the CLI maps to an exit code so CI fails on policy violations.",
    long:
      "Run `vulnwatch ci` in a CI job with `VW_TOKEN=pt_…` and the active project ID. The CLI hits `/api/scans/{id}/policy-verdict?min_severity=high&min_risk_score=…&block_on_kev=true`, parses the structured decision, and exits non-zero on `block`. Designed for PR pipelines that need to fail before merge.",
  },
  {
    id: "vex",
    label: "VEX",
    topic: "policy",
    short:
      "Vulnerability Exploitability eXchange — machine-readable triage decisions exported as OpenVEX / CycloneDX-VEX / CSAF 2.0.",
    long:
      "When you mark a finding `false_positive` or `accepted`, that decision is shareable. The VEX export route emits the project's triage state in three formats so a downstream consumer (e.g. an enterprise customer asking \"are you affected by CVE-X?\") can ingest it directly.",
  },
  {
    id: "sarif",
    label: "SARIF",
    topic: "policy",
    short:
      "Static Analysis Results Interchange Format — what GitHub's Security tab consumes. Each scan exposes `/sarif` for download / upload.",
    long:
      "GitHub's `code-scanning/upload-sarif` action ingests this file alongside CodeQL / Dependabot output. The export contains every finding with severity, rule, and location; it's the right way to surface VulnWatch findings inside a GitHub-native workflow.",
  },

  // ── Ops / SLA ──────────────────────────────────────────────────────
  {
    id: "triage-sla",
    label: "Triage SLA",
    topic: "ops",
    short:
      "Wall-clock budget from scan start → finding sync done. Default 1800s (30 min); per-project override available.",
    long:
      "Measures the path the user actually waits on: clone → SBOM → Trivy → enrichment → finding sync. Crew agent time is tracked separately because it runs asynchronously after the scanner pipeline returns. Breaches fire `POST {SLA_ALERT_WEBHOOK_URL}` (best-effort, never blocks).",
  },
  {
    id: "sbom-sla",
    label: "SBOM SLA",
    topic: "ops",
    short:
      "Sub-budget for the SBOM-generation portion (clone + Syft + Trivy CycloneDX). Default 300s; per-project override available.",
    long:
      "Tighter than the triage SLA because some operators wire it into preflight checks (\"don't even queue a Crew chain if the SBOM step took > 5 min\"). Breaches set `sbom_sla_breached` and emit the same SLA-alert webhook.",
  },
  {
    id: "audit-event",
    label: "Audit event",
    topic: "ops",
    short:
      "Append-only record under `audit_events`. Every status change, PR open, scan trigger, or settings update writes one. The webhook bus and issue-tracker dispatcher fan out off this collection.",
    long:
      "Each event has `actor_type` (user / system / project_token / agent), `action`, `target_type`, `target_id`, `decision`, and arbitrary `details`. The bus subscribes to actions via `actions[]` filters in `webhooks` / `issue_trackers`; an event matching a subscription enqueues a `deliver_webhook` or `create_tracker_issue` ARQ job.",
  },
  {
    id: "scan-states",
    label: "Scan states",
    topic: "ops",
    short:
      "`pending` → `running` → `completed` / `failed` / `cancelled`. Cancel cooperatively via `/cancel` or hard-kill via `/cancel?force=true`.",
    long:
      "`pending` is queued but not yet picked up by a worker. `running` is the worker actively executing. Terminal states are immutable except via the cancel endpoint or scan deletion. A worker boot also runs `_sweep_zombie_scans` which marks anything stuck in `running`/`pending` longer than `ZOMBIE_SCAN_MAX_AGE_SEC` as `failed` so OOM-killed workers don't leave runaway state.",
  },

  // ── Compliance ─────────────────────────────────────────────────────
  {
    id: "compliance-mapping",
    label: "Compliance mapping",
    topic: "compliance",
    short:
      "Maps finding kinds to NIST 800-53 / ISO 27001 / SOC 2 / PCI-DSS controls. Severity boosts add control coverage for critical / high.",
    long:
      "The `compliance/mappings.py` module owns `KIND_CONTROLS` (vulnerability → RA-5/SI-2, misconfig → CM-6/CM-7, secret → AC-3/IA-5/SC-12, typosquat → SR-3/SR-4) and `SEVERITY_BOOSTS` (critical adds AU-6 / CC7.4 / 11.4). The Compliance page renders the report per framework; `?framework={framework}/html` returns a printable form.",
  },
];

export const TERM_BY_ID: Record<string, Term> = Object.fromEntries(
  TERMS.map((t) => [t.id, t]),
);

/**
 * Find a term by its id or any alias. Used by the inline `<Term/>`
 * tooltip wrapper to be forgiving about how a caller refers to a term.
 */
export function findTerm(needle: string): Term | undefined {
  const n = needle.toLowerCase().trim();
  if (TERM_BY_ID[n]) return TERM_BY_ID[n];
  return TERMS.find(
    (t) =>
      t.label.toLowerCase() === n ||
      t.aliases?.some((a) => a.toLowerCase() === n),
  );
}

export const TOPIC_LABELS: Record<Term["topic"], string> = {
  "scan-pipeline": "Scan pipeline",
  risk: "Risk scoring",
  findings: "Findings",
  agents: "CrewAI agents",
  policy: "Policy & governance",
  ops: "Operations & SLA",
  compliance: "Compliance",
};

export const TOPIC_ORDER: Term["topic"][] = [
  "scan-pipeline",
  "risk",
  "findings",
  "agents",
  "policy",
  "ops",
  "compliance",
];

# API Reference Map

Base URL in local compose: `http://localhost:8000`

Health:

- `GET /api/health`

## Auth model

- Access token: Bearer token in `Authorization` header.
- Refresh token: httpOnly cookie from `/api/auth/login`.
- SSE exception: scan log stream accepts `?access_token=` query because EventSource cannot set headers.

## Project tokens (Tier 2 #5)

Long-lived, project-scoped credentials minted from a project's UI for
push-mode CI. Tokens look like `pt_<token_id_hex>_<random>` and are
sent as `Authorization: Bearer pt_…`. The combined dependency
`get_user_or_project_token` accepts either a JWT or a project token;
project-token requests are scoped via `enforce_project_scope` and
return 403 on cross-project access.

Endpoints accepting project tokens:

- `POST /api/projects/{id}/scan` (trigger)
- `POST /api/projects/{id}/sbom` (upload SBOM)
- `GET /api/scans/{id}` / `/summary` / `/findings` / `/sarif` /
  `/policy-verdict`

Tokens are CRUD'd via `/api/projects/{id}/tokens` (admin/analyst).

## Role model

- `admin`
- `analyst`
- `viewer`

## Route groups

### `/api/auth`

- `POST /login`
- `POST /refresh`
- `POST /logout`
- `POST /register` (admin only)
- `GET /me`
- `PUT /me`

### `/api/users` (admin only)

- `GET /`
- `POST /`
- `PATCH /{user_id}`

### `/api/projects`

- `GET /`
- `POST /` (admin/analyst)
- `POST /bulk` (admin/analyst)
- `POST /bulk-csv` (admin/analyst)
- `POST /mass-scan` (admin/analyst)
- `GET /{project_id}`
- `PUT /{project_id}` (admin/analyst)
- `DELETE /{project_id}` (admin only) — refuses with 409 if pending/running scans exist; on success also wipes related `scans`, `sbom_components`, `scan_findings`, and `findings` rows
- `GET /{project_id}/scans`
- `GET /{project_id}/auto-merger` — merged + open PRs driven by the auto-merger
  agent, plus recent audit events (per-project view used by the ProjectDetail
  Auto-Merger panel)
- `POST /{project_id}/scan` (admin/analyst, OR project token)
- `POST /{project_id}/sbom` (admin/analyst, OR project token) —
  Tier 2 #10 multipart upload (CycloneDX or SPDX JSON, ≤16 MB).
  Bypasses clone + Syft + Trivy.
- `GET /{project_id}/vex?format=openvex|cyclonedx|csaf` — Tier 1 #3
  Vulnerability Exploitability eXchange export.
- `POST /{project_id}/tokens` (admin/analyst) — Tier 2 #5 mint a
  project token. Plain secret returned ONCE.
- `GET /{project_id}/tokens` (admin/analyst) — list (no secrets).
- `DELETE /{project_id}/tokens/{token_id}` (admin/analyst) — revoke.

Mass scan payload supports:

- `project_ids: string[]`
- `pipeline?: ScanPipeline`
- `sequential?: boolean`

`ProjectCreate` / `ProjectUpdate` body fields:

- `name`, `description`, `repo_url`, `github_token`
- `scan_interval_hours: int | null` — continuous monitoring. When set (>0)
  the scheduler auto-triggers scans. `0` on update disables the schedule.
- `auto_merge_enabled: bool` — per-project opt-in to CI-gated auto-merge
  of a remediation PR when CI passes.
- `auto_merge_agent_enabled: bool` — per-project toggle for the
  auto-merge-agent cron (periodically merges every open VulnWatch PR for
  the project; respects `PR_AUTO_MERGE_GLOBALLY_ENABLED`).
- `min_pr_severity: str | null` — per-project minimum severity a finding
  must have to receive a PR (`critical|high|medium|low|info`). `""` on
  update clears the override (falls back to the pipeline default).
- `triage_sla_seconds: int | null` — per-project triage SLA override. null
  means fall back to global `TRIAGE_SLA_SECONDS`. `0` on update clears the
  override.
- `sbom_sla_seconds: int | null` — same, for the SBOM-step SLA.
- `exposure: "internet_facing" | "internal" | "dev" | null` —
  Tier 1 #4 asset exposure (feeds composite risk score). Empty string
  on update clears.
- `business_criticality: 1..5 | null` — Tier 1 #4 business criticality
  (1=throw-away, 5=mission-critical). 0 on update clears.

`ScanPipeline` body fields (all optional, server defaults applied):

- `syft_enabled`, `trivy_fs_enabled` (scanner enables)
- `trivy_iac_enabled` — Tier 1 #2 — `trivy --scanners misconfig`
  (Terraform / k8s / Dockerfile / CloudFormation)
- `trivy_secret_enabled` — Tier 1 #2 — `trivy --scanners secret`
  (committed credentials, API keys, private-key blocks)
- `spdx_enabled` — emits SPDX-JSON alongside CycloneDX
- `full_git_clone` — deep clone instead of shallow
- `reachability_enabled` — import-grep reachability pass
- `transitive_enabled`, `transitive_min_depth`, `transitive_max_depth`,
  `max_transitive_nodes` — nested OSV controls
- `crew_enabled`, `crew_include_nested_findings`, `crew_pr_enabled`
- `crew_pr_min_severity` — minimum severity that receives a PR
  (`critical|high|medium|low|info`, default `"high"`). Overridable per
  project via `project.min_pr_severity`.
- `crew_pr_wait_for_ci` — after opening a PR, poll CI until terminal and
  record state on the finding
- `crew_pr_auto_merge_when_green` — attempt merge when CI is green. Only
  effective if project `auto_merge_enabled` AND global
  `PR_AUTO_MERGE_GLOBALLY_ENABLED` are also true
- `stages_parallel` — run GHSA ∥ reachability concurrently

### `/api/scans`

- `GET /{scan_id}` (JWT or project token)
- `POST /{scan_id}/cancel?force=<bool>` (admin/analyst)
  - default (`force=false`): cooperative — pending → cancelled, running → `cancel_requested=true`, worker exits at next checkpoint
  - `force=true`: status flips to `cancelled` immediately; the worker watcher sees the flip and SIGKILLs the active subprocess (git/Syft/Trivy)
- `GET /{scan_id}/summary` (JWT or project token)
- `GET /{scan_id}/agents` — structured crew activity (per-role steps,
  attributed log lines, counters for findings enriched / PRs opened / merged)
- `GET /{scan_id}/components`
- `GET /{scan_id}/findings` (JWT or project token)
- `GET /{scan_id}/policy-verdict` (JWT or project token) — Tier 2 #5
  push-mode CI verdict; aggregates KEV / risk_score / `block-pr`
  policy rules / CLI severity gate. Query: `min_severity`,
  `min_risk_score`, `block_on_kev`. Returns
  `{ blocked, blocking_findings, summary, gates }`.
- `GET /{scan_id}/sarif` (JWT or project token) — Tier 2 #7 SARIF
  2.1.0 export for GitHub's Security tab.
- `GET /{scan_id}/log` (SSE)

Findings scope query on scan endpoints:

- `scope=direct|nested|all`

Findings list also accepts `kind=vulnerability|misconfig|secret`
(Tier 1 #2) to filter by finding kind.

### `/api/findings`

- `GET /` — query params: `severity`, `status`, `scan_id`,
  `project_id`, `scope` (direct|nested|all), `kind`
  (vulnerability|misconfig|secret), `sort` (risk_score|last_seen|updated_at)
- `GET /{finding_id}`
- `PUT /{finding_id}/status` (admin/analyst)
- `POST /{finding_id}/notes` (admin/analyst)
- `PUT /{finding_id}/assign` (admin/analyst)
- `POST /{finding_id}/pr` (admin/analyst) — honours `min_pr_severity`
  (project override) / `crew_pr_min_severity` (pipeline default)
- `POST /{finding_id}/refresh-pr-state` (admin/analyst) — re-query GitHub
  for merge / close / external-merge state
- `POST /consolidate/{project_id}` (admin) — collapse same-CVE+package
  master findings into one row

### `/api/policy`

- `GET /preview` (admin/analyst)
- `GET /rules` (admin)
- `POST /rules` (admin)
- `PUT /rules/{rule_id}` (admin)
- `DELETE /rules/{rule_id}` (admin)
- `POST /rules/{rule_id}/toggle` (admin)

### `/api/dashboard`

- `GET /stats`
- `GET /recent`
- `GET /trend`

### `/api/jobs`

- `GET /queue`

### `/api/research`

- `GET /summary`
- `GET /summary?format=csv`

Risk-score validity (Track A — admin / analyst / viewer):

- `GET /risk-export?project_id=<id>&limit=<n>` — per-finding research
  rows (one per finding) with every input to `compute_risk_score`,
  the unpacked `risk_score_breakdown`, and the human-triage outcome
  (`outcome_label` ∈ `real | false_positive | open`). Add
  `&format=csv` for a downloadable file.
- `GET /risk-ablation?project_id=<id>&top_k=<k>` — per-component
  sensitivity. For each of {severity, reachability, epss, kev,
  exposure, criticality}, returns Spearman rank correlation between
  the full-formula ranking and the ablated-formula ranking, plus
  Top-K overlap. Lower Spearman = more shaping power.
- `GET /risk-logreg?project_id=<id>&epochs=<n>&lr=<f>&l2=<f>` —
  L2-regularised logistic regression (pure-Python, no sklearn) on the
  labelled subset. Returns coefficients on standardised + natural
  scales, the intercept, and the ROC-AUC delta of the learned model
  vs the current `risk_score`. Needs ≥20 labelled findings with both
  classes present.

Reachability heuristic quality (Track B — admin / analyst / viewer):

- `GET /reachability-benchmark` — runs both the production grep
  classifier and the AST / invocation classifier against an in-tree
  labelled corpus (`backend/app/research/reachability_bench/cases.py`,
  ~19 cases across pypi + npm). Returns precision / recall / F1 +
  per-case detail + runtime cost.
- `GET /reachability-followup?project_id=<id>` — bucketed real-evidence
  rates for findings labelled `reachable` / `unreachable` / `unknown`:
  KEV rate, post-hoc KEV-add rate, real-status (resolved / remediated /
  accepted) rate, false-positive rate, and EPSS distribution. Returns a
  headline unreachable / reachable ratio for each metric — values near
  1.0 mean the demote-on-unreachable lever isn't separating signal from
  noise.

Typo-squat detector quality (Track C — admin / analyst / viewer):

- `GET /typosquat-benchmark` — runs the production
  Damerau-Levenshtein detector and a multi-signal ensemble (DL
  distance, normalised DL, char n-gram Jaccard, prefix/suffix match,
  suspicious tokens, substring-of-popular, plus optional
  download/maintainer-age/ownership-transfer metadata) against an
  in-tree labelled corpus of disclosed squats vs benign look-alikes
  (`backend/app/research/typosquat_bench/cases.py`). Returns
  confusion matrix for the production detector, per-signal AUC +
  best-F1 cutoff (sorted by AUC), and AUC + ROC table for the
  name-only and full ensembles. Use the best-F1 cutoff as a
  deploy-time threshold once production data has been labelled.

CrewAI agent evaluation (Track D — admin / analyst / viewer):

- `GET /agent-pr-success?project_id=<id>` — D2: end-to-end
  remediation-PR merge rate. Returns overall plus per-ecosystem,
  per-severity, per-kind buckets, with merge rate, auto-merge share,
  external-merge share, closed-without-merge rate, and time-to-merge
  mean / median. Driven entirely by `findings.pr_*` fields that are
  already maintained by `pr_state_sweep_job`.
- `GET /agent-output-eval?project_id=<id>&limit=<n>` — D1: coverage
  + hallucination upper-bound + run-to-run consistency proxy on
  persisted agent output. The hallucination metric counts CVE IDs
  and package-shaped tokens in `agent_summary` /
  `remediation_suggestion` that don't appear in the input
  fields — a strict syntactic upper bound.
- `GET /agent-broker-vs-inproc?project_id=<id>` — D3: per-stage and
  total crew-time comparison between broker mode (chained ARQ jobs)
  and in-process Crew, plus agent-output coverage per mode and a
  headline speed ratio + coverage delta. Modes are detected from
  `scans.stage_durations` (broker = any of `agent_scanner` /
  `agent_classifier` / `agent_policy` / `agent_remediation`;
  in-process = `crew_inproc`).

Chat-with-findings retrieval (Track E — admin / analyst / viewer):

- `GET /chat-benchmark?top_k=<k>` — runs every retrieval strategy
  (production top-K-by-risk, BM25, exact-CVE, exact-package,
  token-Jaccard, hybrid) against a labelled in-tree Q&A corpus
  (`backend/app/research/chat_bench/cases.py`, ~19 questions across
  identifier / symptom / aggregation categories paired with 15
  synthetic findings). Reports recall@1, recall@5, recall@K, MRR per
  strategy, plus per-category breakdown and per-query detail
  showing which strategy retrieved the gold finding(s) and at what
  rank.

Scanner / SBOM quality (Track F — admin / analyst / viewer):

- `GET /sbom-reproducibility?project_id=<id>&max_scans=<n>` — F1:
  walks the project's completed-scan history in chronological order,
  computes pairwise Jaccard + add/remove/upgrade counts between
  consecutive scans, and detects "flicker" components (identities
  that appear → disappear → reappear, the strong signal for scanner
  / DB non-determinism).
- `GET /scanner-agreement[?project_id=<id>]` — F2: groups findings
  by (CVE, normalised package), takes the union of independent
  sources flagging each group (`trivy_fs`, `nested_osv`, `ghsa`,
  `kev`, `epss`), and reports source coverage, agreement-count
  distribution, pairwise overlap, and real-rate conditioned on
  source-count (multi-source consensus → higher real rate, in theory).
- `GET /sbom-quality-validation[?project_id=<id>]` — F3: distribution
  of components / findings / criticals / highs per `sbom_quality`
  bucket (`ok` / `warn` / `bad`), pipeline-flag distribution per
  bucket, and per-ecosystem skew. Validates whether the heuristic in
  `app/scan_tools/quality.py` correlates with anything operationally
  meaningful.

Triage workflow analytics (Track G — admin / analyst / viewer):

- `GET /risk-export…` and the rest of Track A through F still apply
  (see above). New in Track G:
- `GET /sla-breach-predictor?project_id=<id>&epochs=<n>&lr=<f>&l2=<f>` —
  G1: trains an L2 logistic regression on per-finding signals
  (severity / kind / age / exposure / criticality / reachability /
  KEV / EPSS) with the parent scan's `triage_sla_breached` as the
  label. Returns AUC + sorted coefficients (and a `note` if the
  labelled set is < 20 with both classes). Drives a future
  "likely-to-breach" UI cue when AUC ≥ 0.7.
- `GET /dedupe-audit?project_id=<id>&candidate_limit=<n>` — G2:
  workspace-wide compression ratio (raw rows in vs distinct master
  findings out, sourced from `scans.total_findings_raw` /
  `scans.total_findings`) plus a ranked list of candidate
  false-merges (master findings whose per-scan rows disagree on
  severity / fixed_version).

Corpus reports — named, persisted infographic snapshots:

- `GET /corpus-reports[?limit=<n>]` (admin / analyst / viewer) —
  list of all generated reports newest-first. Lightweight: figures
  and narrative are stripped from the list view, only metadata +
  stats summary returned.
- `GET /corpus-reports/{id}` (admin / analyst / viewer) — full
  report including the eight base64-PNG figures and the markdown
  narrative.
- `POST /corpus-reports` (admin / analyst) — body
  `{name, description?}`. Renders the eight infographics via
  matplotlib in a worker thread from current Mongo state (~5–10 s
  on a 100-project corpus) and persists everything inside a single
  `corpus_reports` document. Returns the new id + metadata.
- `DELETE /corpus-reports/{id}` (admin / analyst).

The figure pipeline is implemented in
`app/research/corpus_report_generator.py`; persistence in
`app/research/corpus_reports_service.py`.

### `/api/settings` (admin only)

LLM settings:

- `GET /llm`
- `PUT /llm`
- `POST /llm/reset`
- `POST /github/test`

Agent prompt settings:

- `GET /agents`
- `PUT /agents`
- `POST /agents/reset`

System tuning (Tier 1 #1 includes risk-score weights):

- `GET /system-tuning`
- `PUT /system-tuning`
- `POST /system-tuning/reset`

### `/api/webhooks` (Tier 2 #6, admin/analyst)

Workspace-wide and per-project event-bus subscriptions. Each subscription
has `name`, `url`, `actions[]` (action filter — supports `*` and prefix
wildcard `foo.*`), and `format` (`generic` | `slack` | `teams`).

Body deliveries are HMAC-SHA256 signed
(`X-VulnWatch-Signature: sha256=<hex>`); 4-attempt retry with backoffs
(immediate / 5s / 30s / 3min). Failed deliveries bump
`consecutive_failures`; full exhaustion logs `webhook.delivery_exhausted`.

- `GET /` (workspace-wide subs)
- `POST /` (admin only — secret returned ONCE)
- `GET /by-project/{project_id}`
- `POST /by-project/{project_id}` (admin/analyst — secret ONCE)
- `PATCH /{webhook_id}`
- `DELETE /{webhook_id}`

### `/api/compliance` (Tier 3 #14, admin/analyst)

Map current open findings to NIST 800-53 / ISO 27001 / SOC 2 / PCI-DSS
controls via a curated kind+severity → control-id overlay.

- `GET /frameworks` — picker data (id, label, controls_total per framework)
- `GET /{framework}` — JSON coverage report (controls + sample findings)
- `GET /{framework}/html` — print-friendly HTML
- `GET /gap-audit` — Track H1: per-framework defensibility view of the
  curated kind+severity → control mapping. Each control is classified
  `base` / `boost-only` / `unmapped`.
- `GET /gap-audit/html` — printable HTML version of the gap audit.
- `GET /trajectory/{framework}?project_id=<id>&days=<n>` — Track H2:
  longitudinal time series read from the weekly snapshot collection.
  Returns headline coverage % over time + per-control finding counts
  for any control that ever became covered in the window.
- `POST /trajectory/snapshot-now` — admin only: idempotent per UTC
  day, fires a snapshot pass synchronously. The cron runs Mondays
  09:30 UTC.

Frameworks: `nist_800_53`, `iso_27001`, `soc2`, `pci_dss`.

### `/api/issue-trackers` (Tier 2 #9, admin only)

GitHub Issues / Jira / Linear integrations. Tokens encrypted with
`FERNET_KEY` at rest. Hooked into the same audit-event fan-out as the
webhook bus; matching `on_actions[]` triggers a worker job that
creates an issue and stores `(finding_id, provider, external_key)` in
`finding_issue_links` for future bidirectional sync.

- `GET /`
- `POST /` (provider ∈ `github|jira|linear`; Jira requires `auth_email`)
- `PATCH /{tracker_id}`
- `DELETE /{tracker_id}`

Phase B (Tier 3 #15a) adds a worker-side cron `poll_tracker_links`
that runs every 15 min and propagates terminal closes (resolved /
false_positive) from the tracker back to the linked finding.

### `/api/internal/*` (internal-key only, hidden if unset)

- `GET /api/internal/diagnostics/scan/{scan_id}`
- `POST /api/internal/backfill-risk-scores[?project_id=<oid>]` —
  Tier 1 #1 one-shot backfill of EPSS / KEV / risk_score onto
  historical findings.

Requires header:

- `X-Internal-Key: <INTERNAL_RESEARCH_API_KEY>`

### `/api/audit` (admin only)

Append-only audit-event stream.

- `GET /events?skip=0&limit=50&actor_type=user|agent|scheduler|system|project_token|issue_tracker&target_type=scan|finding|policy_rule|project|settings&target_id=...&action=...&since=<ISO8601>`

Common actions emitted today (grep codebase for `action="..."`):

- Lifecycle: `scan.triggered`, `scan.cancelled`, `scan.cancel_requested`,
  `scan.force_cancelled`, `project.created`, `project.deleted`
- Triage: `finding.status_change`, `finding.note_added`,
  `finding.assigned`, `finding.pr_triggered`
- Policy: `policy.rule_created`, `policy.rule_updated`,
  `policy.rule_deleted`, `policy.rule_toggled`, `finding.policy_decision`
- Remediation / CI gate: `finding.remediation_suggested`,
  `finding.ci_success`, `finding.ci_failure`, `finding.ci_neutral`,
  `finding.ci_timeout`, `finding.auto_merged`,
  `finding.auto_merge_blocked`, `finding.auto_merge_failed`
- PR state tracking: `finding.pr_merged`, `finding.pr_merged_externally`,
  `finding.pr_closed_without_merge`
- Auto-merge agent: `finding.auto_merge_agent_merged`,
  `finding.auto_merge_agent_skipped`, `finding.auto_merge_agent_failed`
- Project-scope: `project.findings_consolidated`,
  `scan.sbom_uploaded`
- Webhooks (Tier 2 #6): `webhook.created`, `webhook.updated`,
  `webhook.deleted`, `webhook.delivery_exhausted`
- Issue trackers (Tier 2 #9): `issue_tracker.created`,
  `issue_tracker.updated`, `issue_tracker.deleted`,
  `issue_tracker.issue_created`, `issue_tracker.failed`,
  `finding.status_change_from_tracker` (Tier 3 #15a — bidirectional sync)
- Project tokens (Tier 2 #5): `project_token.minted`,
  `project_token.revoked`


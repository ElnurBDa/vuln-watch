# Architecture

## Stack overview

- Frontend: React + TypeScript (`frontend/src`)
- API: FastAPI (`backend/app/main.py`)
- Worker: ARQ (`backend/app/worker.py`)
- Storage: MongoDB
- Queue: Redis
- Scanners: Syft + Trivy CLIs
- Optional: CrewAI + NVD/OSV + GitHub remediation automation

## Core flow

1. User creates project and optionally stores a per-project GitHub token.
2. User triggers a scan (single project or mass scan).
3. API creates a `scans` document in `pending` state and enqueues ARQ job(s).
4. Worker moves scan to `running`, clones repo, executes scanners, stores components/findings.
5. Findings are synced into deduped project-level records.
6. Optional CrewAI enrichment/remediation runs.
7. Scan finishes as `completed`, `failed`, or `cancelled`.

## Scan pipeline stages

Pipeline options are in `backend/app/pipeline/models.py` (`ScanPipeline`):

- `syft_enabled`
- `trivy_fs_enabled`
- `trivy_iac_enabled` (Tier 1 #2 — Terraform / k8s / Dockerfile misconfig)
- `trivy_secret_enabled` (Tier 1 #2 — committed credentials / API keys)
- `full_git_clone`
- `transitive_enabled`
- `transitive_min_depth`, `transitive_max_depth`, `max_transitive_nodes`
- `crew_enabled`
- `crew_include_nested_findings`
- `crew_pr_enabled`
- `uploaded_sbom_path` (Tier 2 #10 — set by the SBOM-upload route to
  bypass clone + Syft + Trivy and use the uploaded file directly)

Stage behavior (`backend/app/worker.py`):

1. Clone repository (shallow or full). **Skipped** in SBOM-upload mode
   (Tier 2 #10) — the uploaded file IS the SBOM.
2. Run Syft — emits CycloneDX-JSON and SPDX-JSON in a single Syft
   invocation. SPDX is written to `scans.sbom_spdx_path`. **Skipped**
   in SBOM-upload mode; the upload is parsed into components instead.
3. If Syft yields zero components and Trivy is enabled, backfill SBOM with Trivy CycloneDX.
4. Run Trivy FS vuln scan with `--scanners vuln,misconfig,secret`
   (which detectors run is controlled by `trivy_iac_enabled` /
   `trivy_secret_enabled`). One invocation produces three result
   classes; `parse_trivy_findings`, `parse_trivy_misconfigs`, and
   `parse_trivy_secrets` split them into typed rows
   (`kind=vulnerability | misconfig | secret`).
5. If transitive enabled and dependency graph exists, run nested OSV pass
   (bounded by `TRANSITIVE_DEADLINE_SEC`).
6. GHSA enrichment and import-grep reachability classification run
   concurrently via `asyncio.gather` when `pipeline.stages_parallel=true`
   (default).
   - GHSA: inline advisory cross-reference; writes `ghsa_id`,
     `vendor_advisory_url`, and backfills `fixed_version` when Trivy/OSV
     left it empty.
   - Reachability: per-ecosystem import-grep over cloned source;
     bounded by `REACHABILITY_MAX_FILES_PER_ECOSYSTEM`. A stricter
     AST / invocation variant lives at
     `backend/app/scan_tools/reachability_ast.py` (Track B) — exposed
     via the `/api/research/reachability-benchmark` route for
     side-by-side evaluation against the labelled fixture corpus.
7. **Risk enrichment** (Tier 1 #1): bulk EPSS + KEV lookup against the
   local `epss_cache` / `kev_cache` collections, then compute
   `risk_score` per row via `compute_risk_score`. Mutates
   `combined_rows` in place; failures are logged but never break
   the pipeline. The full per-finding inputs / outputs / outcome are
   exposed for off-platform validation via the **Track A research
   surface** — see `backend/app/research/risk_export.py`,
   `risk_ablation.py`, `risk_logreg.py` and the corresponding
   `/api/research/risk-*` routes.
8. Sync findings (`findings` + `scan_findings` relation). Per-scan and
   master-level counts are deduped by `dedupe_key`; non-CVE rows
   (misconfig / secret) dedupe by `(kind, rule_id, file_path,
   start_line)` instead. The raw Trivy row count is still available on
   `scans.total_findings_raw` for diagnostics.
9. Crew dispatch — broker mode enqueues
   `agent_scanner_job → agent_classifier_job → agent_policy_job →
   agent_remediation_job` (chained via Redis / Mongo). In-process Crew is
   the legacy fallback when `CREW_USE_BROKER=false`.
10. (Optional, per PR) `pr_ci_wait_job` polls CI and — if all three opt-in
    flags are set — auto-merges.

Background crons (not per-scan):

- `pr_state_sweep_job` — every `PR_STATE_SWEEP_TICK_MINUTES` reconciles
  finding `pr_state` / `pr_merged` against GitHub so external merges and
  closures are recorded without user action.
- `auto_merge_agent_sweep` — every `AUTO_MERGE_AGENT_TICK_MINUTES` merges
  every open VulnWatch PR for each project with
  `auto_merge_agent_enabled=true`, respecting CI state and the infra
  kill-switch. Stops naturally when no pending PRs remain.
- `refresh_risk_feeds` — daily at 02:17 UTC, refreshes the EPSS daily
  CSV and CISA KEV JSON into the `epss_cache` / `kev_cache`
  collections. A worker-startup hook (`bootstrap_risk_feeds_if_empty`)
  also fires the refresh on cold-start so a fresh deployment doesn't
  wait until tomorrow.
- `compliance_trajectory_snapshot_job` — Track H2: weekly per-control
  coverage snapshot. Runs Mondays 09:30 UTC (right after the executive
  report cron). Idempotent per UTC day on
  `(project_id, framework, snapshot_date)`. Persists to the
  `compliance_coverage_snapshots` collection.

Background ARQ worker functions (event-driven, not cron):

- `deliver_webhook` — fires on every `record_event` that matches an
  active subscriber's `actions[]` filter. HMAC-signs the body
  (`X-VulnWatch-Signature: sha256=<hex>`); 4-attempt retry with
  exponential backoff (immediate / 5s / 30s / 3min). Slack and Teams
  formats use dedicated payload adapters; `generic` ships the
  canonical envelope.
- `create_tracker_issue` — fires on the same audit hook for matching
  `issue_trackers` integrations. Calls the GitHub / Jira / Linear
  provider, persists `(finding_id, provider, external_key,
  external_url)` to `finding_issue_links` for future bidirectional
  sync.
- `backfill_risk_scores_job` — one-shot reset of EPSS / KEV /
  risk_score on existing findings, triggered via
  `POST /api/internal/backfill-risk-scores`.
- `poll_tracker_links` (Tier 3 #15a) — every 15 minutes, walks
  `finding_issue_links`, calls each provider's
  `get_*_issue_state`, and propagates terminal-state closes back
  to the linked finding (resolved / false_positive). Re-opens are
  not propagated — security team owns that semantic.

Post-sync consolidation:

- After `sync_findings_for_scan`, `_consolidate_duplicate_findings`
  collapses master findings sharing (project, CVE, normalised package)
  into one row. Also exposed as `POST /api/findings/consolidate/{project_id}`
  for on-demand cleanup.
10. Scan finalization writes `triage_duration_sec`, `triage_sla_breached`,
    `sbom_duration_sec`, `sbom_sla_breached`, and a per-stage breakdown in
    `stage_durations`.

SLA breach emits `POST {SLA_ALERT_WEBHOOK_URL}` — best-effort,
never blocks scan completion.

## Nested/transitive analysis model

- Nested OSV requires CycloneDX dependency edges (`dependencies[].dependsOn`).
- Graph logic is in `backend/app/scan_tools/transitive_osv.py`.
- Nested rows are marked with `finding_source = nested_osv`.
- Direct scanner rows are `trivy_fs` or legacy rows without explicit source.
- **Disconnected-root recovery.** Syft often emits `metadata.component` as a
  `type: file` repo-directory placeholder that is NOT referenced by any
  `dependencies[].ref` block. The walker detects this (root exists in
  `ref_to_comp` but has no children) and synthesizes edges from the root to
  every "orphan" package (refs that no block lists as a dependency). Without
  this, entire transitive graphs looked empty and nested-OSV produced zero
  rows even when the graph had thousands of nodes.

## Cancellation model

API endpoint: `POST /api/scans/{scan_id}/cancel?force=<bool>`

Cooperative cancel (default, `force=false`):

- `pending` -> immediate `cancelled`
- `running` -> set `cancel_requested = true`; worker exits at the next safe
  checkpoint (before clone, before Syft, before Trivy SBOM backfill, before
  Trivy FS, before nested OSV, after findings sync, before Crew)

Force cancel (`force=true`):

- `status` flips to `cancelled` immediately regardless of stage
- the worker has a 1-second async watcher polling Mongo; when it sees the
  flip it sets a `threading.Event` that the in-flight subprocess runner
  observes and SIGKILLs the active process group via `os.killpg(SIGKILL)`
- subprocesses are launched with `start_new_session=True` so the kill is
  bounded to the scan's own git/Syft/Trivy children
- nested OSV (in-process Python loop) and CrewAI cannot be hard-interrupted
  mid-iteration; they exit at their next async/HTTP boundary

In-worker behavior:

- if cancelled before findings sync: partial artifacts are discarded
- if cancelled after sync: findings are retained and scan marked `cancelled`

## Zombie scan handling

If a worker container is killed mid-scan (SIGKILL, OOM, host crash, ARQ
job timeout), the in-process exception handler cannot run and the scan
would otherwise sit forever in `running` / `pending`. Two safeguards exist:

- the worker wraps `trigger_scan` in `except BaseException` so ARQ's own
  `asyncio.CancelledError` / `TimeoutError` (which bypass `except Exception`)
  still mark the scan `failed`
- on every worker boot, `_sweep_zombie_scans` marks any scan stuck in
  `running` / `pending` older than `ZOMBIE_SCAN_MAX_AGE_SEC` as `failed`

## Concurrency model

### Worker-level

- ARQ per-process concurrency is `WorkerSettings.max_jobs`.
- Configured via `WORKER_MAX_JOBS` (`backend/app/config.py`).

### Compose-level

- Horizontal scale uses multiple worker containers:
  - `docker compose up -d --scale worker=N`

Recommended default:

- keep `WORKER_MAX_JOBS=1` for heavy scans
- scale worker replicas for throughput

### Mass-scan modes

`POST /api/projects/mass-scan`:

- `sequential=true` -> one `run_mass_scans` job (ordered)
- `sequential=false` -> many `trigger_scan` jobs (parallel across workers)
- omitted -> `MASS_SCAN_DEFAULT_SEQUENTIAL`

## Data model (high-level)

Main collections:

- `projects` — adds `exposure`, `business_criticality` (Tier 1 #4)
- `scans`
- `sbom_components`
- `findings` — adds `kind` (vulnerability / misconfig / secret),
  `rule_id`, `title`, `resolution`, `file_path`, `start_line`,
  `end_line`, `epss_score`, `epss_percentile`, `kev`,
  `kev_date_added`, `risk_score`, `risk_score_breakdown`,
  `risk_scored_at`
- `scan_findings`
- `policy_rules`
- `users`
- `llm_settings`
- `crew_agent_settings`
- `nvd_cache`
- `epss_cache` (Tier 1 #1 — FIRST.org daily feed; unique on `cve_id`)
- `kev_cache` (Tier 1 #1 — CISA KEV JSON; unique on `cve_id`)
- `system_tuning` (DB-overridable runtime tuning incl. risk-score weights)
- `automation_settings`
- `audit_events` (append-only stream; the bus / tracker hooks fan out
  off this collection's writes)
- `project_tokens` (Tier 2 #5 — long-lived project-scoped CI
  credentials; secret hashed at rest)
- `webhooks` (Tier 2 #6 — workspace + per-project event subscriptions)
- `issue_trackers` (Tier 2 #9 — GitHub / Jira / Linear integrations;
  `auth_token_enc` Fernet-encrypted)
- `finding_issue_links` (Tier 2 #9 — `(finding_id, provider,
  external_key, external_url)` map for future bidirectional sync)
- `compliance_coverage_snapshots` — Track H2: weekly per-control
  coverage snapshots, one row per `(project_id|None, framework,
  snapshot_date)`. Held thin (~one int per control) so the time
  series query stays cheap.
- `corpus_reports` — named, persisted infographic snapshots of the
  workspace's scan state. Each doc holds metadata
  (name / slug / description / created_at / created_by / stats),
  eight base64-PNG figures rendered via matplotlib at write time,
  and the synthesised markdown narrative. ~1 MB per doc — the list
  endpoint strips `figures` + `narrative_md` to keep dropdowns small.

Key `scans` fields:

- lifecycle: `status`, `started_at`, `completed_at`, `error_message`
- pipeline/run controls: `pipeline`, `cancel_requested`
- outputs: `sbom_path`, `sbom_quality`, counts and severity histogram
- logs: `agent_log`


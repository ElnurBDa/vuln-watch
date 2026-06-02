# Operations Guide

## 1) Start and verify

```bash
cp .env.example .env
docker compose up --build -d
```

Verify:

- API: `GET /api/health`
- Frontend: `http://localhost:3000`

## 2) Worker throughput and scaling

### Per-container concurrency

- env: `WORKER_MAX_JOBS`
- applied in `WorkerSettings.max_jobs`

### Horizontal scaling (Compose)

```bash
docker compose up -d --scale worker=4
```

Recommended baseline for heavy scans:

- `WORKER_MAX_JOBS=1`
- scale worker replica count first

### Job and stage timeouts

ARQ's default 300s job timeout is too short for full scans. The worker
overrides it from `WORKER_JOB_TIMEOUT_SEC`, and individual subprocess
stages have their own caps so a hung tool can't burn the whole budget:

| Env var                   | Default | Purpose                                |
| ------------------------- | ------- | -------------------------------------- |
| `WORKER_JOB_TIMEOUT_SEC`  | 1800    | overall ARQ job timeout                |
| `GIT_CLONE_TIMEOUT_SEC`   | 1500    | git clone subprocess cap               |
| `SYFT_TIMEOUT_SEC`        | 1500    | Syft CycloneDX subprocess cap          |
| `TRIVY_TIMEOUT_SEC`       | 1500    | Trivy FS / CycloneDX subprocess cap    |
| `ZOMBIE_SCAN_MAX_AGE_SEC` | 3600    | boot-time sweep cutoff (see below)     |

`max_tries` is pinned to 1 — re-running an already-`running` scan would
just bounce off the `find_one_and_update(status=pending)` guard and look
like silent success.

### Zombie scan recovery

If a worker is SIGKILL'd or its container restarts mid-scan, the
in-process exception handler can't run. Two safeguards exist:

- `except BaseException` in `trigger_scan` catches ARQ's own
  `asyncio.CancelledError` / `TimeoutError` (these inherit from
  BaseException and bypass `except Exception`) and marks the scan failed
- on every worker boot, `_sweep_zombie_scans` (registered as
  `WorkerSettings.on_startup`) marks any scan stuck in `running` /
  `pending` older than `ZOMBIE_SCAN_MAX_AGE_SEC` as `failed`

### Scan lifecycle

Each scan traverses the stages below. Stage wall-clock is recorded on
`scans.stage_durations`; concurrent stages each contribute their own
elapsed so summing exceeds `triage_duration_sec` — that is intentional
(cost per stage, not a gantt).

```
clone
  ↓
syft        ← emits CycloneDX + SPDX-JSON in a single pass
  ↓
trivy_fs    ← vulnerability findings
  ↓
nested_osv  ← bounded by TRANSITIVE_DEADLINE_SEC
  ↓
enrich_parallel   ← GHSA ∥ reachability, when pipeline.stages_parallel
  ↓
findings_sync
  ↓
crew handoff:
   ├─ broker mode (default): enqueue agent_scanner_job → classifier → policy → remediation
   └─ in-process fallback: single Crew(.kickoff())
  ↓
(for each remediation PR with pipeline.crew_pr_wait_for_ci=true)
  pr_ci_wait_job          ← polls GitHub, records pr_ci_status
    └─ CI success + all 3 auto-merge flags → pr.merge(squash)
```

### PR severity threshold

Remediation PRs honour a minimum severity. A finding below the threshold
receives remediation markdown but no branch / PR. Precedence at PR time:

1. `project.min_pr_severity` — per-project override
   (`PUT /api/projects/{id}` with `{"min_pr_severity": "medium"}`, or `""`
   to clear).
2. `pipeline.crew_pr_min_severity` — per-scan default (included in the
   pipeline body on trigger). Defaults to `"high"`.

Values: `critical | high | medium | low | info`. If the agent calls
`github_try_remediation_pr` for a below-threshold finding, the tool returns
a `"PR skipped: below threshold"` message (no GitHub API call).

### PR state tracking (merged / closed / external)

Independent of CI-gate auto-merge, a cron sweep (`pr_state_sweep_job`,
interval = `PR_STATE_SWEEP_TICK_MINUTES`, default 15) polls every open PR
for state changes and persists to the finding:

| Field | Meaning |
| ----- | ------- |
| `pr_state` | `"open"` or `"closed"` from GitHub |
| `pr_merged` | `true` iff GitHub reports the PR merged |
| `pr_merged_at`, `pr_closed_at` | GitHub timestamps |
| `pr_merged_by` | GitHub login of the merger |
| `pr_merged_externally` | `true` when the PR was merged outside our auto-merge |
| `pr_closed_without_merge` | `true` when the PR was closed without merging |
| `pr_state_checked_at` | last sweep timestamp |

When merge is detected (either ours or external) the finding is moved to
`status=remediated`. A user can also re-check on demand via
`POST /api/findings/{id}/refresh-pr-state`.

Audit actions emitted: `finding.pr_merged`, `finding.pr_merged_externally`,
`finding.pr_closed_without_merge`.

### Per-project Auto-Merger panel

Every project detail page includes an **Auto-Merger** panel showing:

- Kill-switch + agent-cron badges (`auto_merge_enabled`, `auto_merge_agent_enabled`)
- Merge method currently in effect
- Merged PRs table (with target version, sibling CVE coverage, merge timestamp)
- Open PRs still being tracked
- Recent audit events (merged / failed / skipped / conflict-closed) with
  per-event links

Backed by `GET /api/projects/{id}/auto-merger` — reads `findings` collection
for merged / open PR summary and `audit_events` for the action log. Project
actions (`⚙ Scan options`, `⚡ Project settings`, `▶ Trigger scan`) are
grouped into a single action bar above this panel.

### Auto-merge agent

A second path for project teams who want every VulnWatch PR merged
automatically without the three-flag pipeline gate. Controlled by:

- `project.auto_merge_agent_enabled` (`PUT /api/projects/{id}`).
- `PR_AUTO_MERGE_GLOBALLY_ENABLED` (infra kill-switch — same one used by
  the CI-gate path). Must be `true` or the agent is a no-op.

Cron interval: `AUTO_MERGE_AGENT_TICK_MINUTES` (default 10).

Behaviour each tick:

1. Pick every project with `auto_merge_agent_enabled=true`.
2. For each finding in that project with an open, unmerged PR updated in
   the last 60 days: first refresh the GitHub state (catches external
   merges), then check CI state (skips `failure`), then call
   `pr.merge(merge_method=PR_AUTO_MERGE_METHOD)`.
3. On success: `pr_auto_merged_at`, `pr_merge_commit_sha`, `status=remediated`.
4. Stops naturally when no open VulnWatch PRs remain. The toggle stays on
   so future scans' PRs are still auto-merged.

Audit actions: `finding.auto_merge_agent_merged`, `_skipped`,
`_failed`.

### Findings dedupe hardening

After every scan `sync_findings_for_scan` runs a consolidation pass that
merges master findings sharing `(project_id, cve_id, normalized_package)`
— catches drift where a component id differs across scans or where
Trivy emits the same logical vuln with slightly different
`affected_versions`. Admin-triggerable on demand:

- `POST /api/findings/consolidate/{project_id}` — returns `{"removed": N}`.

### Scan detail — Agents tab

`GET /api/scans/{id}/agents` returns the structured agent-pipeline view the
Scan page renders under the "Agents" tab: per-role card (scanner,
classifier, policy, remediation) with status, timestamps, duration, output
excerpt and attributed log lines, plus counters (findings enriched,
reachability decisions, policy decisions, PRs opened / merged).

### PR CI validation + opt-in auto-merge

When a remediation PR is opened (agent or `POST /api/findings/{id}/pr`),
the framework records `pr_head_sha` on the finding and — if the scan's
pipeline has `crew_pr_wait_for_ci=true` — enqueues `pr_ci_wait_job`.

Each tick of the job:

1. Calls PyGithub `commit.get_combined_status()` + `get_check_runs()`.
2. Reduces to one of: `pending | success | failure | neutral | timeout`.
3. Writes `pr_ci_status`, `pr_ci_status_at`, `pr_ci_checks[]` on the
   finding.
4. If still pending and the deadline hasn't been hit, re-enqueues with
   exponential backoff (`PR_CI_POLL_MIN_SEC` → `PR_CI_POLL_MAX_SEC`).
5. On success, evaluates the three-flag auto-merge gate. All three must
   be true:

   | Flag                                           | Where                                   |
   | ---------------------------------------------- | --------------------------------------- |
   | `PR_AUTO_MERGE_GLOBALLY_ENABLED=true`          | env / `Settings`                        |
   | `project.auto_merge_enabled=true`              | per-project (`PUT /api/projects/{id}`)  |
   | `pipeline.crew_pr_auto_merge_when_green=true`  | per-scan (pipeline body on trigger)     |

   Any one flag false → `finding.auto_merge_blocked` audit event, PR
   left open for human review.

6. On merge success: writes `pr_merge_commit_sha`, sets finding
   `status=remediated`, emits `finding.auto_merged` audit event.

All transitions emit audit events under the `ci_gate` actor (grep
`finding.ci_success`, `finding.ci_failure`, `finding.ci_timeout`,
`finding.auto_merged`, `finding.auto_merge_blocked`,
`finding.auto_merge_failed`).

### Performance SLAs + alerting

- **Whole-triage** — `triage_sla_seconds` (default 1800). Breach sets
  `triage_sla_breached=true` on the scan *and* (if configured)
  POSTs a JSON payload to `SLA_ALERT_WEBHOOK_URL`. Payload shape is
  documented in `app/alerts.py`.
- **SBOM step only** — `sbom_sla_seconds` (default 300). Breach sets
  `sbom_sla_breached=true`. This is the SLA that fits inside a CI/CD
  pipeline budget.
- Per-stage costs are available on every scan at
  `GET /api/scans/{id}` → `stage_durations`.

### Scheduled scans (continuous monitoring)

- Set `projects.scan_interval_hours` via `POST /api/projects/` or
  `PUT /api/projects/{id}`.
- Every `SCHEDULER_TICK_MINUTES` (default 5) the worker cron
  `auto_trigger_scheduled_scans` fires on a Redis lock — only one
  worker actually runs each tick.
- Each tick finds projects whose `last_auto_scan_at + interval <= now`
  and enqueues a default-pipeline `trigger_scan`. Manual scans do NOT
  update `last_auto_scan_at`, so the cadence is independent of ad-hoc
  runs.

### Audit log

- Append-only collection `audit_events` (indexes on `ts`,
  `(target_type, target_id, ts)`, `(actor_type, ts)`).
- Events are emitted from:
  - project + scan + finding lifecycle handlers (actor=`user`)
  - scheduler cron (actor=`scheduler`)
  - Crew agents — policy decisions + remediation suggestions (actor=`agent`)
  - CI gate — ci terminal states + merge attempts (actor=`system`)
- Read API: `GET /api/audit/events` (admin only). Filters:
  `actor_type`, `target_type`, `target_id`, `action`, `since`.

## 3) Mass-scan execution modes

`POST /api/projects/mass-scan` supports:

- `sequential=true`: queue one `run_mass_scans` job (ordered execution)
- `sequential=false`: queue independent `trigger_scan` jobs (parallel workers)
- omitted: fallback to `MASS_SCAN_DEFAULT_SEQUENTIAL`

## 4) Cancellation behavior

Endpoint: `POST /api/scans/{scan_id}/cancel?force=<bool>`

Cooperative cancel (default, `force=false`):

- pending -> immediate `cancelled`
- running -> `cancel_requested=true`, worker stops at the next checkpoint
  (checkpoints exist before clone, before Syft, before Trivy SBOM backfill,
  before Trivy FS, before nested OSV, after findings sync, before Crew)

Force cancel (`force=true`):

- status flips to `cancelled` in Mongo immediately, regardless of stage
- the worker has a 1-second watcher polling Mongo; on cancel it SIGKILLs the
  active subprocess group (git / Syft / Trivy) via `os.killpg(SIGKILL)` —
  subprocesses are launched in their own session (`start_new_session=True`)
  so the kill is bounded
- nested OSV (in-process Python loop) and CrewAI cannot be hard-interrupted
  mid-iteration; they will exit at their next async/HTTP boundary

Result semantics:

- before findings sync: partial artifacts discarded
- after findings sync: findings retained, scan marked `cancelled`

## 5) Bulk import operations

### JSON bulk

`POST /api/projects/bulk`

Body:

```json
{
  "projects": [
    { "name": "repo-a", "repo_url": "https://github.com/org/repo-a", "description": "" }
  ]
}
```

### CSV bulk

`POST /api/projects/bulk-csv`

Body:

```json
{ "csv_text": "repo_url,description,name\nhttps://github.com/org/repo-a,desc,repo-a\n" }
```

CSV notes:

- required repo column alias: `repo_url|url|repo_path|repository|git_url|repo`
- optional: `name`, `description`, `github_token`
- bare `org/repo` is normalized to `https://github.com/org/repo`

## 6) Internal diagnostics endpoint

Route:

- `GET /api/internal/diagnostics/scan/{scan_id}`

Header required:

- `X-Internal-Key: <INTERNAL_RESEARCH_API_KEY>`

Security behavior:

- if key env var is unset, endpoint returns 404 (hidden)
- wrong/missing key also returns 404

## 7) Redis auth + TLS (NFR S-01)

Redis runs the ARQ task queue, the broker-decoupled CrewAI agent chain, and
the PR CI-gate job — every async path crosses it. Two independent layers of
hardening are wired in and gate-flagged so dev stays effortless:

| Env var | Purpose | Default |
|---|---|---|
| `REDIS_PASSWORD` | enables `requirepass` on the server; auto-injected into the client URL | `""` (no auth — legacy mode) |
| `REDIS_URL` | DSN. `rediss://` switches the client to TLS | `redis://redis:6379/0` |
| `REDIS_TLS_CA_CERT` | path inside the container to a private CA (optional) | `""` |
| `REDIS_TLS_CLIENT_CERT`, `REDIS_TLS_CLIENT_KEY` | client-cert auth | `""`, `""` |
| `REDIS_TLS_VERIFY` | verify peer cert | `true` |

All six callsites — backend pool, worker pool, scheduler crons, github tool,
ci-gate enqueue, health check — go through `app/redis_config.py`, so adding
auth or TLS is a single env-var flip rather than a code change.

**Password mode (recommended in any non-dev setup)**

1. Set `REDIS_PASSWORD` to ≥ 32 chars of entropy in `.env`.
2. Compose's `redis` service reads it and starts with `--requirepass`. The
   container's healthcheck switches to `redis-cli -a "$REDIS_PASSWORD" ping`.
3. The Python helper rebuilds the URL as `redis://:<pw>@host:port/db` at
   client-construction time. The password never lives in `REDIS_URL` itself,
   so it doesn't leak into stack-trace context or `docker compose config`.

The Terraform deploy generates a 256-bit hex password automatically on first
apply and writes it to `/opt/vulnwatch/.env`.

**TLS mode**

For deployments where Redis is reachable beyond the docker bridge (managed
Redis, cross-host worker fleet, etc.):

```env
REDIS_URL=rediss://redis.example.com:6380/0
REDIS_TLS_CA_CERT=/etc/ssl/certs/redis-ca.pem
# Client-cert auth — both required if your provider uses mTLS:
REDIS_TLS_CLIENT_CERT=/etc/ssl/certs/redis-client.pem
REDIS_TLS_CLIENT_KEY=/etc/ssl/private/redis-client.key
```

`redis_config.py` only attaches the SSL kwargs when the URL is `rediss://`,
so plain-HTTP setups are unaffected.

**Test matrix**

| Mode | Healthcheck | ARQ pool | Backend pool | Worker pool |
|---|---|---|---|---|
| no auth, no TLS | `redis-cli ping` | ok | ok | ok |
| password, no TLS | `redis-cli -a … ping` | ok | ok | ok |
| password + TLS (`rediss://` + CA) | `redis-cli -a … --tls --cacert … ping` | ok | ok | ok |

The first two are exercised by the local `docker compose up` baseline; the
third needs a Redis 7+ instance with TLS configured (out of scope for the
default compose stack — the redis 7-alpine image we pull does not generate a
cert at boot).

## 8) Per-actor Mongo users (NFR S-02)

Each broker-decoupled agent's CrewAI tools open a dedicated MongoDB
connection bound to a user with collection-level grants narrowed to what
that agent actually needs. The orchestration code (status pushes,
agent_log, scan-finalisation SLA writes) keeps using the privileged
`vw_broker` user — the LLM never controls those code paths.

### Actors and grants

| User | Grants |
|---|---|
| `vw_broker` | rw `scans`; r `projects`, `llm_settings`, `crew_agent_settings`, `agent_settings`, `automation_settings` |
| `vw_scanner` | r `scans`, `sbom_components` |
| `vw_classifier` | rw `findings`; r `scans` |
| `vw_policy` | rw `findings`; r `scans`, `policy_rules`; insert `audit_events` |
| `vw_remediation` | rw `findings`; r `scans`, `projects`; insert `audit_events` |
| `vw_ci_gate` | rw `findings`; r `scans`, `projects`, `automation_settings`; insert `audit_events` |

Field-level restrictions stay in code — every Mongo write tool already
scopes itself to the right fields (e.g. classifier writes only
`agent_summary`/`reachability` even though it has collection-level update).

### Provisioning

`scripts/bootstrap_mongo_users.js` runs as a one-shot compose service
(`mongo-bootstrap`) on every `docker compose up`. It is idempotent:
existing roles/users get `updateRole` / `updateUser`, missing actors
(empty `MONGO_<ACTOR>_PASSWORD`) are skipped. Worker depends on the
service via `service_completed_successfully`, so agents never start
before their users exist.

### Env vars

For each of `broker | scanner | classifier | policy | remediation | ci_gate`:

| Var | Purpose |
|---|---|
| `MONGO_<ACTOR>_PASSWORD` | password the bootstrap script writes onto the user |
| `MONGO_URL_<ACTOR>` | DSN the backend uses (`mongodb://vw_<actor>:<pw>@mongo:27017/vulnwatch?authSource=vulnwatch`) |

Empty `MONGO_URL_<ACTOR>` falls back to the global `MONGO_URL` (root
admin), so pre-bootstrap deployments keep running while the migration
rolls out.

The Azure Terraform deploy autogenerates 256-bit-of-entropy passwords on
first apply; existing deployments get a one-shot migration block appended
to their `.env` on the next `terraform apply`.

### Verification

After `compose up`, prove the restriction:

```bash
docker compose exec mongo \
  mongosh "mongodb://vw_scanner:$(grep ^MONGO_SCANNER_PASSWORD .env | cut -d= -f2)@localhost:27017/vulnwatch" \
  --quiet --eval 'db.findings.find().limit(1)'
# → MongoServerError: not authorized on vulnwatch to execute command
```

The same query as `vw_classifier` succeeds. Per-collection isolation is
real, not just a code-side convention.

### What's still open

Per-agent **Redis** ACLs were in the original plan. They're left as a
separate item: ARQ workers all read/write the same `arq:queue` keyspace,
so meaningful per-agent isolation requires either splitting the worker
into per-actor processes (heavy) or per-actor queues (architectural
change).

## 9) Auto-merge safety rails (NFR S-04)

Both auto-merge paths — the CI-gate path inside `pr_ci_wait_job` and the
periodic `auto_merge_agent_sweep` — funnel through one guarded wrapper,
`_attempt_merge_with_guards`. The wrapper runs three checks before
calling `pr.merge()`, in order:

| Guard | Source | Default | Behaviour |
|---|---|---|---|
| Branch protection | **AutomationConfig** (`require_branch_protection`) — toggle in **Settings → Auto-merger** | `true` | Reads `repo.get_branch(base).get_protection()` and refuses merge unless `required_pull_request_reviews.required_approving_review_count >= 1`. Treats "no protection configured" the same as "0 reviewers required" — refuses. |
| Signed commits | env `PR_AUTO_MERGE_REQUIRE_SIGNED_COMMITS` | `false` | Walks every commit on the PR via `pr.get_commits()` and refuses if any commit's `verification.verified` is False. |
| Dry-run | env `PR_AUTO_MERGE_DRY_RUN` | `false` | Skip `pr.merge()` entirely. The wrapper returns `("dry_run", "would-have-merged …", None)` and both paths emit a dedicated audit action so you can prove the gate is firing on real CI before flipping the switch. |

The branch-protection rail is DB-overridable so admins can turn it off
in-app for an org that doesn't enforce reviewer requirements. The other
two stay env-only — sensitive enough that a Mongo write must not be able
to lower them. The wrapper falls back to `True` on any DB lookup failure
(safe default).

### Status taxonomy

`_attempt_merge_with_guards` returns `(status, message, sha)` where
`status` is one of:

- `merged` — real merge succeeded.
- `dry_run` — every guard passed but `PR_AUTO_MERGE_DRY_RUN=true`.
- `blocked` — a guard refused. Message carries the reason.
- `failed` — guards passed but GitHub rejected the merge call.

### Audit actions emitted

| Path | Status | Action |
|---|---|---|
| CI-gate | merged | `finding.auto_merged` |
| CI-gate | dry_run | `finding.auto_merge_dry_run` |
| CI-gate | blocked | `finding.auto_merge_blocked` (decision: `blocked_by_guard`) |
| CI-gate | failed | `finding.auto_merge_failed` |
| Sweep | merged | `finding.auto_merge_agent_merged` |
| Sweep | dry_run | `finding.auto_merge_agent_dry_run` |
| Sweep | blocked | `finding.auto_merge_agent_blocked` |
| Sweep | failed | `finding.auto_merge_agent_failed` |

The existing pre-existing `finding.auto_merge_blocked` audit action keeps
firing for opt-in flag misalignment (project / pipeline / infra) — that
isn't a safety-rail block, it's "you didn't ask for auto-merge."

### Recommended rollout

1. First deploy: keep `PR_AUTO_MERGE_DRY_RUN=true`. Watch for
   `finding.auto_merge_dry_run` audit events on real green PRs over a
   few cycles.
2. Confirm `PR_AUTO_MERGE_REQUIRE_BRANCH_PROTECTION=true` doesn't block
   you in unexpected places (it will if any target repo lacks branch
   protection).
3. Flip `PR_AUTO_MERGE_DRY_RUN=false`.
4. Optionally enable `PR_AUTO_MERGE_REQUIRE_SIGNED_COMMITS=true` if your
   org enforces commit signing.

The guards run on the same code path that the auto-merger's
update-branch retry uses. The retry attempts merge again *through the
guards*, so a stale "dirty" flag never becomes a back-door past branch
protection.

## 10) System tuning + Auto-merger DB overrides

Sixteen settings that used to live in env are now editable at runtime via
Settings UI. Env vars stay as bootstrap defaults — the DB doc, when
present, takes precedence. Empty doc = env defaults apply.

### Where each setting lives now

| Setting | Old env | New home |
|---|---|---|
| Branch-protection requirement | `PR_AUTO_MERGE_REQUIRE_BRANCH_PROTECTION` | `automation_settings.require_branch_protection` (Settings → Auto-merger) |
| PR CI wait deadline | `PR_CI_WAIT_DEADLINE_SEC` | `automation_settings.pr_ci_wait_deadline_sec` |
| PR CI poll min/max | `PR_CI_POLL_MIN_SEC`, `PR_CI_POLL_MAX_SEC` | `automation_settings.pr_ci_poll_*` |
| Crew agent max iterations | `CREW_AGENT_MAX_ITER` | already on `llm_settings.crew_agent_max_iter` (Settings → LLM & crew) |
| Triage SLA | `TRIAGE_SLA_SECONDS` | `system_tuning.triage_sla_seconds` (Settings → System tuning). Per-project override on `projects.triage_sla_seconds` still wins. |
| SBOM SLA | `SBOM_SLA_SECONDS` | `system_tuning.sbom_sla_seconds` (same project override) |
| Transitive deadline | `TRANSITIVE_DEADLINE_SEC` | `system_tuning.transitive_deadline_sec` |
| Reachability cap | `REACHABILITY_MAX_FILES_PER_ECOSYSTEM` | `system_tuning.reachability_max_files_per_ecosystem` |
| Mass-scan default | `MASS_SCAN_DEFAULT_SEQUENTIAL` | `system_tuning.mass_scan_default_sequential` |
| Crew workspace default | `CREW_ENABLED` | `system_tuning.crew_enabled` (per-scan `pipeline.crew_enabled` still wins) |
| NVD HTTP timeout / RPM | `NVD_HTTP_TIMEOUT`, `NVD_MAX_RPM` | `system_tuning.nvd_*` |
| OSV HTTP timeout / RPM | `OSV_HTTP_TIMEOUT`, `OSV_MAX_RPM` | `system_tuning.osv_*` |
| GHSA HTTP timeout / RPM | `GHSA_HTTP_TIMEOUT`, `GHSA_MAX_RPM` | `system_tuning.ghsa_*` |

### Resolution order

For every setting above:

1. DB doc (`automation_settings` / `system_tuning` / `llm_settings`) wins.
2. Falls back to the matching env var on any DB lookup error.
3. Falls back to the Pydantic model default (which was set to match the env
   default) when both fail.

### Cache behaviour

Hot-path consumers (external-API rate-limiters, reachability tool) read
`system_tuning` through a 30s TTL cache to avoid hammering Mongo. Saved
changes take effect within ~30 seconds. PUT through the REST router
invalidates the cache eagerly so the writing process sees its own change
immediately. Other workers see it on their next 30s tick.

### What stayed env-only

| Setting | Why |
|---|---|
| `PR_AUTO_MERGE_DRY_RUN`, `PR_AUTO_MERGE_REQUIRE_SIGNED_COMMITS` | safety rails — DB writes must not be able to lower them |
| `PR_AUTO_MERGE_GLOBALLY_ENABLED` | infra kill-switch (already exposed read-only on AutomationInfra) |
| `SLA_ALERT_WEBHOOK_URL` | usually carries a token |
| Boot-time bindings (`WORKER_*`, `*_TIMEOUT_SEC`, `SCHEDULER_TICK_MINUTES`, `AUTO_MERGE_AGENT_TICK_MINUTES`, `PR_STATE_SWEEP_TICK_MINUTES`, `ZOMBIE_SCAN_MAX_AGE_SEC`, `LOG_LEVEL`, `BACKEND_CORS_ORIGINS`, `CREW_USE_BROKER`) | bound at app/worker startup; DB writes wouldn't take effect without restart |
| All secrets | env / secrets-manager only |

## 11) Risk fidelity — EPSS + CISA KEV + composite risk score (Tier 1 #1)

VulnWatch combines six signals into a single 0–100 ``risk_score`` per
finding so triage isn't driven by CVSS alone.

### Inputs

| Input                    | Source                                                                  | Refresh                                       |
| ------------------------ | ----------------------------------------------------------------------- | --------------------------------------------- |
| Severity (base 0–100)    | Trivy / OSV / GHSA                                                      | Per scan                                      |
| Reachability multiplier  | `scan_tools.reachability` (import-grep)                                  | Per scan                                      |
| EPSS percentile + score  | FIRST.org daily CSV → `epss_cache` collection                           | Daily cron (02:17 UTC) + worker cold-start    |
| CISA KEV listing         | CISA JSON feed → `kev_cache` collection                                 | Daily cron + worker cold-start                |
| Project asset exposure   | `projects.exposure` (`internet_facing` / `internal` / `dev`)            | Manual                                        |
| Business criticality     | `projects.business_criticality` (1..5)                                  | Manual                                        |

The cache collections live in the application Mongo DB. A ``unique`` index on
``cve_id`` keeps lookups sub-millisecond and dedups upserts on re-fetch.
Cold-start: if either cache is empty on worker boot, ``bootstrap_risk_feeds_if_empty``
runs an immediate refresh so a fresh deployment doesn't wait until tomorrow's
cron tick.

### Formula

```
score = clamp(
    base × reach × epss × kev × exposure × criticality,
    floor = kev_floor if kev else 0,
    cap   = 100
)
```

All weights are tunable via `system_tuning.risk_*` fields (Settings → System tuning →
Risk scoring). Worth knowing:

- `risk_kev_floor` (default 80) — actively-exploited CVEs cannot fall below this,
  even on unreachable code in dev environments. Set to 0 to disable.
- `risk_epss_min_mult` / `risk_epss_max_mult` (0.5 / 1.5) — lerp endpoints
  for the EPSS percentile. Unknown EPSS = neutral 1.0 (no penalty, no lift).
- Severity / reachability / exposure weights are dict overrides; missing keys
  fall back to 1.0.

### Pipeline integration

The worker runs ``risk_enrich`` after the parallel GHSA + reachability stage
and before ``findings_sync``. It bulk-fetches every distinct CVE in
``combined_rows`` against the cache (two ``$in`` queries) — beats per-row
round-trips at any nontrivial scan size.

The stage is wrapped in a try/except: if the cache is empty or the lookup
errors out, the scan continues and findings persist *without* a risk
score. The Findings list shows them at the bottom of the risk-sort.

### Backfill historical findings

After the first deploy, existing findings have no ``risk_score``. Trigger
the one-shot backfill via the internal-key endpoint:

```bash
curl -X POST -H "X-Internal-Key: $INTERNAL_RESEARCH_API_KEY" \
  https://vulnwatch.example.com/api/internal/backfill-risk-scores
```

Pass ``?project_id=<oid>`` to scope to one project. The job iterates the
``findings`` collection in 500-row batches, each batch doing one bulk
EPSS/KEV lookup. Safe to interrupt and re-run — every UpdateOne is
independent.

### Per-finding "why this score"

The Finding detail page renders the full breakdown: base severity,
each multiplier with its source value, raw vs. clamped, and whether
the KEV floor applied. Same data lives in
``findings.risk_score_breakdown`` for programmatic consumers.

## 12) Trivy IaC + secrets (Tier 1 #2)

The fs walk now runs `--scanners vuln,misconfig,secret` in a single
invocation. Trivy parses the tree once; each scanner contributes its own
``Results[]`` block that the parsers fan out into typed finding rows.

### Pipeline toggles

| Flag                     | Default | What it adds                                                  |
| ------------------------ | ------- | ------------------------------------------------------------- |
| `trivy_fs_enabled`       | true    | dependency CVE rows (`kind=vulnerability`)                    |
| `trivy_iac_enabled`      | true    | Terraform / k8s / Dockerfile / CloudFormation misconfigurations (`kind=misconfig`) |
| `trivy_secret_enabled`   | true    | committed credentials / API keys / private-key blocks (`kind=secret`) |

All three default ON. Flip per-scan in the Project detail scan-trigger
form. `trivy_iac_enabled` and `trivy_secret_enabled` require
`trivy_fs_enabled` (the IaC + secret scanners ride on the fs walk).

### Finding identity

CVE rows dedupe by `(cve_id, package_name, affected_versions, component_id, scope, path)`.
Misconfig + secret rows have no CVE / package, so identity is
`(kind, rule_id, file_path, start_line)` — the same Terraform file flagged
by the same Trivy rule on the next rescan collapses to one master finding,
preserving triage state.

The (cve, package) consolidation pass that catches duplicates from
component_id drift skips non-CVE rows.

### Risk score and the "kind" column

Risk scoring (Tier 1 #1) handles non-CVE kinds with no special-casing:
EPSS / KEV are absent → multipliers fall to neutral (1.0), and the score
is driven by severity × reachability × exposure × criticality. Reachability
on misconfig/secret rows is `unknown`.

### Secrets — what is and isn't persisted

The Trivy `Match` field (the actual leaked literal) is intentionally
**never** stored. The DB persists only:

- `rule_id` (e.g. `aws-access-key-id`, `private-key`)
- `file_path` + `start_line` + `end_line`
- severity + Trivy's title

Why: a credentials-detection database that logs the credentials becomes a
honeypot. To view the match, open the file in your IDE at the line
range. The Finding detail page surfaces a note explaining this.

### What about Trivy `image` scanning?

Container-image scanning has a different runtime model (registry
authentication, image pull / build, tag resolution) and is deferred to a
separate iteration.

## 13) VEX export (Tier 1 #3)

VulnWatch already captures triage decisions on every finding (`status`,
`reachability`, notes). VEX export serializes those decisions into a
machine-readable Vulnerability Exploitability eXchange document so
downstream consumers — customers, regulators, supply-chain monitors —
can ingest "this CVE appears in our SBOM but doesn't affect us" without
re-doing the analysis.

### Endpoint

```
GET /api/projects/{project_id}/vex
    ?format=openvex|cyclonedx|csaf       (default: openvex)
    &include_under_investigation=true    (default: false)
```

Returns JSON with a `Content-Disposition: attachment; filename="…"`
header so it downloads cleanly from the UI.

### Format choice

| Format          | When to choose                                                            |
| --------------- | ------------------------------------------------------------------------- |
| OpenVEX         | Default. Sigstore / SLSA-aligned. Smallest; consumed by most tooling.     |
| CycloneDX-VEX   | When publishing alongside an existing CycloneDX SBOM (Dependency-Track). |
| CSAF 2.0        | Regulatory / vendor-advisory contexts (NIST, CISA, EU CRA).               |

### Status mapping

| VulnWatch `status`  | OpenVEX                  | CycloneDX state         | CSAF state              |
| ------------------- | ------------------------ | ----------------------- | ----------------------- |
| `open`              | `under_investigation` *  | `in_triage`             | `under_investigation`   |
| `accepted`          | `affected`               | `affected`              | `known_affected`        |
| `false_positive`    | `not_affected`           | `not_affected`          | `known_not_affected`    |
| `resolved`          | `fixed`                  | `resolved`              | `fixed`                 |
| `remediated`        | `fixed`                  | `resolved`              | `fixed`                 |

\* `open` rows are excluded by default; pass `include_under_investigation=true`
to surface them as `under_investigation` statements.

### Justification (required for `not_affected`)

The OpenVEX spec mandates a justification when status is `not_affected`.
The serializer picks based on reachability:

- `reachability=unreachable` → `vulnerable_code_not_in_execute_path`
- otherwise → `vulnerable_code_cannot_be_controlled_by_adversary`

Free-form impact text comes from the finding's `agent_summary` (or its
last note) when present.

### What's excluded

- Misconfigs and secrets — VEX is for CVE-shaped findings only.
- Findings with no upstream `cve_id`.
- Duplicate `(cve, package)` rows are collapsed to one statement.

### UI

Project detail page → "📤 Export VEX" dropdown next to "Project
settings". Three format options, downloads as
`vex-{project_id}-{format}-{timestamp}.json`.

## 14) Push-mode CI: pre-merge gate (Tier 2 #5)

Phase A delivers the end-to-end push-mode pipeline. Phase B (GitHub
Action wrapper + PR-comment formatter) is a thin layer on top.

### Components

- **`project_tokens`** collection + `/api/projects/{id}/tokens` CRUD —
  long-lived project-scoped credentials, hashed at rest, with optional
  expiry (30/90/365 days or never).
- **Combined auth** — `get_user_or_project_token` accepts JWT *or*
  `Authorization: Bearer pt_…`. Token requests are constrained to the
  token's project via `enforce_project_scope` (cross-project access →
  403).
- **`GET /api/scans/{id}/policy-verdict`** — applies severity / risk
  score / KEV gates and the project's existing `block-pr` policy rules,
  returns `{ blocked, blocking_findings, summary, gates }`.
- **`vulnwatch ci` CLI** — `cli/` directory; `pip install ./cli`. Single
  command triggers a scan, polls until terminal, fetches the verdict,
  exits 0 (pass) / 1 (blocked) / 2 (infra).

### Gate hierarchy

The verdict checks each open finding against gates in this order; the
first match wins as the "reason" surfaced to the developer:

1. **KEV listing** — actively exploited per CISA. Strongest signal.
2. **Risk-score floor** (`min_risk_score`) — composite signal that
   already includes severity × reachability × EPSS × KEV × exposure ×
   criticality.
3. **`block-pr` policy rules** — `severity_threshold` and
   `component_blocklist` rules with `action=block-pr`.
4. **CLI severity gate** (`min_severity`) — fallback for environments
   without policy rules configured.

### Token lifecycle

Mint via UI → secret shown once. Copy to CI secret store. The DB only
keeps a SHA-256 hash. Verification is `hmac.compare_digest` against the
hash so token comparison is constant-time.

`last_used_at` is touched on every successful auth so the UI can show
"last used N minutes ago" — best-effort write that never fails the
auth path.

Revoke is hard: the token's `revoked` flag is checked on every request,
so a leaked token can be killed in seconds.

### What's *not* covered by Phase A

- GitHub Action / PR comment formatter — Phase B.
- Token rotation / reminder emails before expiry — keep an eye on
  the UI list.
- Per-token scope (e.g. read-only) — currently all tokens have full
  project access (trigger + read).

### CLI exit semantics in CI

| Exit | Meaning                                                      |
| ---- | ------------------------------------------------------------ |
| 0    | scan completed, policy verdict is PASS                       |
| 1    | scan completed, policy verdict is BLOCKED                    |
| 2    | network / auth / wait-timeout — treat as infra failure        |

Wire the CLI into a CI step and rely on the exit code to gate the
merge. See `cli/README.md` for a copy-pasteable GitHub Actions snippet.

## 15) Single-VM Azure deployment

Reproducible cloud install lives at `terraform/`. It assumes the deployer
has Contributor on an existing resource group (subscription-wide rights are
**not** required) and an SSH key pair locally.

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
# edit: resource_group_name (existing RG), domain, vm_size if needed
terraform init
terraform apply
```

What the apply does:

- creates a Debian 12 VM (`Standard_B2s` default, 64 GB OS disk) **inside**
  the existing RG (referenced as `data.azurerm_resource_group`)
- attaches an NSG with inbound 22/80/443
- cloud-init installs Docker + Caddy, prepares `/opt/vulnwatch`
- a `null_resource` provisioner waits for cloud-init, rsyncs the repo, and
  runs `terraform/deploy.sh` on the VM:
  - generates `.env` with random Mongo / JWT / Fernet / admin secrets on
    first run (preserved across re-applies)
  - writes `/etc/caddy/Caddyfile` mapping `var.domain → http://localhost:3000`
  - runs `docker compose up -d --build`
  - waits for backend health and runs the seeder
- prints the public IP, SSH command, and seeded admin location

Expected next step: create a DNS A record pointing `var.domain` at the
output IP. Caddy auto-issues a Let's Encrypt cert on first HTTPS hit.

Tear-down:

```bash
./destroy.sh
```

Removes the VM and its networking; leaves the resource group untouched
(it's a data source, never managed by Terraform). Remember to delete the
DNS A record afterwards.

For the full variable matrix, sizing trade-offs, security notes, and SSH
recipes see `terraform/README.md`.

## 16) Common troubleshooting

### SBOM 0 components

- check manifest/lockfile presence in repo
- try `full_git_clone=true`
- keep Trivy enabled for CycloneDX backfill

### Nested analysis 0 findings

- verify `transitive_enabled=true`
- verify CycloneDX has dependency edges (`dependsOn`)
- ensure lockfiles are committed

### Crew output seems stale

- prompt overrides in DB take precedence over defaults
- use `/api/settings/agents/reset` if you want defaults again

### Queue backlog grows

- scale workers
- switch mass-scan to parallel mode (`sequential=false`)


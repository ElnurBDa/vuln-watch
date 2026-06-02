# Backend (FastAPI + ARQ)

## Local dev (without Compose)

```bash
uv venv
source .venv/bin/activate
uv pip install -e .
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Worker (separate shell):

```bash
arq app.worker.WorkerSettings
```

## Key Modules

- `app/main.py` - API app, router mounting, startup indexes
- `app/worker.py` - scan execution jobs (`trigger_scan`, `run_mass_scans`,
  chained per-agent jobs, `pr_ci_wait_job`, scheduler cron)
- `app/scheduler.py` - cron that auto-triggers projects with
  `scan_interval_hours` set
- `app/agents/crew.py` - legacy in-process CrewAI (fallback when
  `CREW_USE_BROKER=false`)
- `app/agents/crew_broker.py` - broker-decoupled CrewAI
  (four chained ARQ jobs: scanner → classifier → policy → remediation)
- `app/agents/ci_gate.py` - PR CI polling + opt-in auto-merge
- `app/agents/tools/ghsa_tool.py` - GitHub Security Advisories lookup
- `app/scan_tools/reachability.py` - import-grep reachability analyzer
- `app/scan_tools/vendor_advisories.py` - inline GHSA enrichment
- `app/audit/` - append-only audit event stream (+ admin read API).
  Hooks fan-out to webhook subscribers (Tier 2 #6) and issue-tracker
  integrations (Tier 2 #9) on every write.
- `app/alerts.py` - SLA-breach webhook emitter (legacy single-target;
  the generic event bus is the modern path)
- `app/risk_intel/` - EPSS + CISA KEV cache + nightly refresh cron
  (Tier 1 #1)
- `app/scan_tools/risk.py` - composite risk-score formula and the
  `risk_enrich` pipeline stage (Tier 1 #1)
- `app/scan_tools/parsers.py` - Trivy result splitters; emits typed
  rows with `kind=vulnerability|misconfig|secret` (Tier 1 #2)
- `app/projects/` - project CRUD, bulk import, mass scan enqueue,
  SBOM upload, VEX export
- `app/project_tokens/` - long-lived project-scoped CI credentials
  (Tier 2 #5)
- `app/scans/` - scan detail/log/components/findings + cancel API +
  SARIF export (Tier 2 #7) + policy-verdict (Tier 2 #5)
- `app/findings/` - global findings and remediation actions; non-CVE
  kinds (misconfig / secret) supported alongside vulnerabilities
- `app/vex/` - OpenVEX / CycloneDX-VEX / CSAF 2.0 serializers
  (Tier 1 #3)
- `app/webhooks/` - generic event bus + Slack / Teams adapters
  (Tier 2 #6 / #8)
- `app/issue_trackers/` - GitHub Issues / Jira / Linear integrations
  with one-way auto-create-on-event (Tier 2 #9 Phase A)
- `app/research/` - research summary data + CSV export
- `app/internal_api/` - internal diagnostics + risk-score backfill
  endpoint protected by `X-Internal-Key`

## ARQ worker concurrency

Configured through `Settings.worker_max_jobs` (`WORKER_MAX_JOBS` env var).

Worker class:

- `WorkerSettings.functions = [trigger_scan, run_mass_scans,
  agent_scanner_job, agent_classifier_job, agent_policy_job,
  agent_remediation_job, pr_ci_wait_job, backfill_risk_scores_job,
  deliver_webhook, create_tracker_issue]`
- `WorkerSettings.cron_jobs = [auto_trigger_scheduled_scans,
  pr_state_sweep_job, auto_merge_agent_sweep, refresh_risk_feeds]`
- `WorkerSettings.max_jobs = settings.worker_max_jobs`
- `WorkerSettings.on_startup = _on_startup` — composite hook
  (zombie-scan sweep + EPSS / KEV cold-start refresh)

## Mass-scan modes

`POST /api/projects/mass-scan` accepts `sequential`:

- `true` -> enqueue one `run_mass_scans` job (ordered)
- `false` -> enqueue many `trigger_scan` jobs (parallel across workers)
- omitted -> uses `MASS_SCAN_DEFAULT_SEQUENTIAL`

## Cancellation semantics

`POST /api/scans/{scan_id}/cancel?force=<bool>`:

Cooperative (default, `force=false`):

- `pending` scan -> immediately becomes `cancelled`
- `running` scan -> sets `cancel_requested=true`; worker stops at the next
  safe checkpoint

Force (`force=true`):

- status flips to `cancelled` immediately regardless of stage
- a 1-second watcher in the worker sees the flip and SIGKILLs the active
  subprocess group (git / Syft / Trivy) via `os.killpg(SIGKILL)`
- nested OSV and CrewAI exit at their next async/HTTP boundary

If cancelled before findings sync, partial scan artifacts are discarded.
If cancelled after sync, findings remain and scan ends as `cancelled`.

## Related docs

- `../docs/ARCHITECTURE.md`
- `../docs/API.md`
- `../docs/OPERATIONS.md`

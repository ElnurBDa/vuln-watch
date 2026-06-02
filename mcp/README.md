# VulnWatch MCP Server

An MCP (Model Context Protocol) server that exposes every VulnWatch REST
endpoint as an authenticated tool, so an LLM (e.g. Claude Code) can drive the
platform without the UI.

## What it does

- Reads credentials from the repo-root `.env` (`ADMIN_EMAIL` /
  `ADMIN_PASSWORD`, same ones the `seed` container creates).
- Logs in against `POST /api/auth/login`, caches the JWT, and re-logs in
  automatically on 401.
- Exposes every router group as a namespaced tool set — see
  [Tool inventory](#tool-inventory-by-router) below for the complete
  list. Coverage at a glance: `projects_*`, `scans_*`, `findings_*`,
  `policy_*`, `dashboard_*`, `jobs_*`, `users_*`, `research_*` (full
  Track A–H surface + corpus reports), `compliance_*`, `webhooks_*`,
  `issue_trackers_*`, `reports_*`, `chat_ask`, `vdp_*`,
  `audit_events`, `settings_llm_*` / `settings_agents_*` /
  `settings_automation_*` / `settings_system_tuning_*`, `internal_*`,
  and `health` / `whoami`.
- For `/api/internal/*` the server sends `X-Internal-Key` from
  `INTERNAL_RESEARCH_API_KEY` (no JWT).

## Configuration

Set these in the repo-root `.env` (falls back to seed defaults):

| Variable                    | Default                      | Purpose                                            |
| --------------------------- | ---------------------------- | -------------------------------------------------- |
| `VULNWATCH_API_URL`         | `http://localhost:8000`      | Base URL of the FastAPI backend                    |
| `VULNWATCH_EMAIL`           | `ADMIN_EMAIL` or seeded one  | Account the MCP logs in as                         |
| `VULNWATCH_PASSWORD`        | `ADMIN_PASSWORD` or seeded one | Password for the above                           |
| `INTERNAL_RESEARCH_API_KEY` | *(unset)*                    | Enables `internal_*` tools (`internal_scan_diagnostics`, `internal_backfill_risk_scores`); both hidden if empty |

An optional `mcp/.env` file overrides the repo-root `.env`.

## Wiring to Claude Code

The project ships with `.mcp.json` at the repo root:

```json
{
  "mcpServers": {
    "vulnwatch": {
      "type": "stdio",
      "command": "uv",
      "args": ["run", "--directory", "./mcp", "vulnwatch-mcp"]
    }
  }
}
```

Claude Code picks this up automatically when launched from the repo root.
The first invocation triggers `uv` to install `mcp`, `httpx`, and
`python-dotenv` into an isolated environment.

## Manual run (debugging)

```bash
cd mcp
uv run vulnwatch-mcp          # speaks MCP over stdio
```

## Tool inventory (by router)

- **auth**: `whoami`, `update_me`, `register_user`
- **users**: `users_list`, `users_create`, `users_patch`
- **projects**: `projects_list`, `projects_get`, `projects_create`,
  `projects_update`, `projects_delete`, `projects_bulk_create`,
  `projects_bulk_create_csv`, `projects_list_scans`,
  `projects_trigger_scan`, `projects_mass_scan`,
  `projects_auto_merger`, `projects_vex_export`, `projects_sbom_upload`,
  `projects_tokens_list`, `projects_tokens_mint`, `projects_tokens_revoke`
- **scans**: `scans_get`, `scans_cancel`, `scans_summary`,
  `scans_components`, `scans_findings`, `scans_agents`, `scans_log`,
  `scans_sarif`, `scans_policy_verdict`
- **findings**: `findings_list`, `findings_get`, `findings_update_status`,
  `findings_add_note`, `findings_assign`, `findings_trigger_pr`,
  `findings_refresh_pr_state`, `findings_consolidate_project`
- **policy**: `policy_preview`, `policy_list_rules`, `policy_create_rule`,
  `policy_update_rule`, `policy_delete_rule`, `policy_toggle_rule`
- **dashboard**: `dashboard_stats`, `dashboard_recent`, `dashboard_trend`
- **jobs**: `jobs_queue`
- **research**: `research_summary`, `research_risk_export`,
  `research_risk_ablation`, `research_risk_logreg`,
  `research_reachability_benchmark`, `research_reachability_followup`,
  `research_typosquat_benchmark`, `research_agent_pr_success`,
  `research_agent_output_eval`, `research_agent_broker_vs_inproc`,
  `research_chat_benchmark`, `research_sbom_reproducibility`,
  `research_scanner_agreement`, `research_sbom_quality_validation`,
  `research_sla_breach_predictor`, `research_dedupe_audit`,
  `research_corpus_reports_list`, `research_corpus_reports_get`,
  `research_corpus_reports_create`, `research_corpus_reports_delete`
- **audit**: `audit_events`
- **webhooks**: `webhooks_list`, `webhooks_create`,
  `webhooks_list_by_project`, `webhooks_create_by_project`,
  `webhooks_patch`, `webhooks_delete`
- **issue trackers**: `issue_trackers_list`, `issue_trackers_create`,
  `issue_trackers_patch`, `issue_trackers_delete`
- **compliance**: `compliance_frameworks`, `compliance_report`,
  `compliance_gap_audit`, `compliance_trajectory`,
  `compliance_trajectory_snapshot_now`
- **reports**: `reports_executive`, `reports_list`, `reports_get`
- **chat**: `chat_ask`
- **vdp**: `vdp_list`, `vdp_get`, `vdp_update_status`, `vdp_add_comment`
- **settings**: `settings_llm_get`, `settings_llm_put`,
  `settings_llm_reset`, `settings_github_test`, `settings_agents_get`,
  `settings_agents_put`, `settings_agents_reset`,
  `settings_automation_get`, `settings_automation_put`,
  `settings_automation_reset`, `settings_system_tuning_get`,
  `settings_system_tuning_put`, `settings_system_tuning_reset`
- **internal**: `internal_scan_diagnostics`, `internal_backfill_risk_scores`
- **misc**: `health`

## Notes

- The scan log stream (`/api/scans/{id}/log`) is SSE, which MCP tools cannot
  stream. `scans_log` snapshots the current `agent_log` via the standard
  scan-detail endpoint instead.
- Pipeline knobs on `projects_trigger_scan` / `projects_mass_scan` mirror
  `ScanPipeline` in `backend/app/pipeline/models.py`; any `None` argument is
  omitted so server defaults apply.
- The tool list above is hand-maintained in `vulnwatch_mcp/server.py`. Every
  documented backend route is now wrapped — VEX, SARIF, SBOM upload (uses a
  multipart helper on the client), policy-verdict, project tokens, webhooks,
  issue trackers, audit, compliance (incl. Track H1 / H2), reports, chat,
  VDP admin, and the full research surface (Tracks A–G + corpus reports).
  Add a new tool when a new backend route lands.

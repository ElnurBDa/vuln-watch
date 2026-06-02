from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    mongo_url: str = "mongodb://admin:changeme@localhost:27017/vulnwatch?authSource=admin"
    mongo_db_name: str = "vulnwatch"
    # Per-actor Mongo URLs (NFR S-02). Each agent's tools open its own
    # connection with collection-level grants set up by the mongo bootstrap
    # service. Empty default = fall back to ``mongo_url`` (root admin), so
    # pre-bootstrap deployments keep working until the users are provisioned.
    mongo_url_broker: str | None = None
    mongo_url_scanner: str | None = None
    mongo_url_classifier: str | None = None
    mongo_url_policy: str | None = None
    mongo_url_remediation: str | None = None
    mongo_url_ci_gate: str | None = None

    redis_url: str = "redis://localhost:6379/0"

    # Redis auth + TLS (NFR S-01). All optional; with empty defaults the stack
    # behaves exactly as before. See `app/redis_config.py` for how they combine.
    # If `redis_url` already carries an auth segment, it wins over redis_password.
    redis_password: str | None = None
    redis_tls_ca_cert: str | None = None
    redis_tls_client_cert: str | None = None
    redis_tls_client_key: str | None = None
    redis_tls_verify: bool = True

    jwt_secret: str = "changeme"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7
    refresh_cookie_name: str = "refresh_token"
    cookie_secure: bool = False
    cookie_samesite: str = "lax"

    fernet_key: str | None = None

    scanner_agent_llm: str = "gemini"
    classifier_agent_llm: str = "gemini"
    policy_agent_llm: str = "gemini"
    remediation_agent_llm: str = "gemini"

    anthropic_api_key: str | None = None
    azure_openai_endpoint: str | None = None
    azure_openai_key: str | None = None
    azure_openai_deployment: str | None = None
    google_api_key: str | None = None
    gemini_model: str = "gemini/gemini-2.5-flash"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3"

    github_app_token: str | None = None
    backend_cors_origins: str = "http://localhost:3000"
    log_level: str = "INFO"

    # External HTTP — timeouts (seconds) and per-process rate limits (requests/minute, 0 = unlimited)
    nvd_http_timeout: float = 25.0
    nvd_max_rpm: int = 45
    osv_http_timeout: float = 20.0
    osv_max_rpm: int = 60
    github_pygithub_timeout: float = 35.0

    # Phase 5 — CrewAI (sequential agents after Syft/Trivy)
    crew_enabled: bool = True
    # Classifier+NVD+Mongo needs many tool rounds; too low → "max iterations" then empty final LLM reply.
    crew_agent_max_iter: int = 30
    # ARQ worker per-process concurrency (pair with `docker compose --scale worker=N`).
    worker_max_jobs: int = 1
    # ARQ default job timeout is 300s — far too short. Full scan = clone + Syft + Trivy
    # + nested OSV + Crew, easily 10+ min on big repos. 30 min covers most cases.
    worker_job_timeout_sec: int = 1800
    # Per-stage subprocess timeouts. Cap individual git/Syft/Trivy stages so a hung
    # subprocess can't burn the whole job_timeout. Tune `git_clone_timeout_sec` up
    # for full clones of huge repos (netdata, kernel) — default 25 min.
    git_clone_timeout_sec: int = 1500
    syft_timeout_sec: int = 1500
    trivy_timeout_sec: int = 1500
    # Boot-time sweep: mark scans stuck in `running`/`pending` older than this as
    # failed. Catches scans abandoned by SIGKILL'd workers / container restarts.
    zombie_scan_max_age_sec: int = 3600
    # Default behavior for POST /projects/mass-scan when body omits `sequential`.
    mass_scan_default_sequential: bool = True

    # FR-01 continuous monitoring: cron interval (minutes) at which the scheduler
    # tick runs. Each tick checks every project with `scan_interval_hours` set and
    # triggers a scan when the interval has elapsed.
    scheduler_tick_minutes: int = 5

    # FR-12 triage SLA: max wall-clock seconds for a single scan from creation to
    # completion. Exceeding this sets `triage_sla_breached=True` on the scan and
    # surfaces a warning in the dashboard.
    triage_sla_seconds: int = 1800

    # FR-13 broker-decoupled agents: when True, run scanner→classifier→policy→
    # remediation as four separately-enqueued ARQ jobs (loose coupling via Redis).
    # When False, fall back to the single in-process Crew (legacy / debug).
    crew_use_broker: bool = True

    # FR-04 GitHub Security Advisories — anonymous calls work but are rate-limited;
    # a token (project PAT or GITHUB_APP_TOKEN) lifts the cap. Defaults shown.
    ghsa_http_timeout: float = 20.0
    ghsa_max_rpm: int = 30

    # FR-09 PR CI validation — how long to wait for CI to go terminal before giving up.
    pr_ci_wait_deadline_sec: int = 3600
    pr_ci_poll_min_sec: int = 30
    pr_ci_poll_max_sec: int = 300
    # Global kill-switch for auto-merge. Even with project + pipeline flags set, the
    # worker refuses to merge unless this is True — deployments must opt in at the
    # infrastructure layer.
    pr_auto_merge_globally_enabled: bool = False
    pr_auto_merge_method: str = "squash"

    # NFR S-04 — auto-merge safety rails.
    # `pr_auto_merge_require_branch_protection` lives on AutomationConfig (DB
    # override via Settings UI), not here — admins toggle it in-app. The other
    # two stay env-only so a DB write can't lower them:
    # When True, auto-merge refuses if the PR head commit is unsigned.
    # Off by default — most repos don't enforce signing, so this is opt-in.
    pr_auto_merge_require_signed_commits: bool = False
    # First-deployment safety: when True, every "would merge" code path logs
    # the decision + an audit event but does NOT call pr.merge(). Lets you
    # observe the gate's behaviour against real CI before letting it fire.
    pr_auto_merge_dry_run: bool = False

    # Auto-merge agent cron — project.auto_merge_agent_enabled gates which
    # projects this sweep touches. The infra kill-switch
    # `pr_auto_merge_globally_enabled` still governs destructive actions.
    auto_merge_agent_tick_minutes: int = 10
    # PR-state sweep cron — polls open PRs for external merges / closes so the
    # UI reflects user-side GitHub activity without manual refresh.
    pr_state_sweep_tick_minutes: int = 15

    # NFR P-01 — webhook fires when a scan completes with triage_sla_breached=True.
    # Empty string disables.
    sla_alert_webhook_url: str = ""

    # NFR P-02 — per-stage SBOM SLA (just clone+Syft+Trivy-SBOM backfill).
    sbom_sla_seconds: int = 300

    # NFR P-04 — wall-clock deadline for the nested OSV pass.
    transitive_deadline_sec: int = 240

    # NFR P-05 — reachability per-ecosystem file-count cap.
    reachability_max_files_per_ecosystem: int = 5000

    # Set in server env only — protects /api/internal/* diagnostics (no JWT). Leave unset to disable those routes.
    internal_research_api_key: str | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()

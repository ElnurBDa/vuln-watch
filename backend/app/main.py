from contextlib import asynccontextmanager

import redis.asyncio as redis
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.logging_setup import setup_logging
from app.middleware.request_id import RequestIdMiddleware
from app.database import connect_db, disconnect_db, get_database
from app.arq_pool import close_arq_pool
from app.redis_client import close_redis
from app.redis_config import export_redis_url_to_env, get_redis_url, redis_client_kwargs

# Mutate REDIS_URL with the password so libraries that read it
# directly (e.g. CrewAI lock_store) authenticate correctly.
export_redis_url_to_env()
from app.auth.router import router as auth_router
from app.projects.router import router as projects_router
from app.project_tokens.router import router as project_tokens_router
from app.scans.router import router as scans_router
from app.findings.router import router as findings_router
from app.policy.router import router as policy_router
from app.dashboard.router import router as dashboard_router
from app.agent_settings.router import router as agent_settings_router
from app.automation_settings.router import router as automation_settings_router
from app.system_tuning.router import router as system_tuning_router
from app.llm_settings.router import router as llm_settings_router
from app.jobs.router import router as jobs_router
from app.users.router import router as users_router
from app.research.router import router as research_router
from app.internal_api.router import router as internal_diagnostics_router
from app.audit.router import router as audit_router
from app.webhooks.router import router as webhooks_router
from app.issue_trackers.router import router as issue_trackers_router
from app.reports.router import router as reports_router
from app.chat.router import router as chat_router
from app.vdp.router import router as vdp_public_router, admin_router as vdp_admin_router
from app.compliance.router import router as compliance_router

setup_logging(settings.log_level)


def _cors_origins() -> list[str]:
    return [o.strip() for o in settings.backend_cors_origins.split(",") if o.strip()]


@asynccontextmanager
async def lifespan(_: FastAPI):
    await connect_db()
    db = get_database()
    await db.users.create_index("email", unique=True)
    await db.scans.create_index([("project_id", 1), ("created_at", -1)])
    await db.sbom_components.create_index("scan_id")
    await db.findings.create_index("scan_id")
    await db.findings.create_index([("created_at", -1)])
    await db.findings.create_index([("last_seen_at", -1)])
    await db.findings.create_index([("last_seen_scan_id", 1)])
    await db.findings.create_index(
        [("project_id", 1), ("dedupe_key", 1)],
        unique=True,
        partialFilterExpression={"dedupe_key": {"$type": "string"}},
    )
    await db.scan_findings.create_index("scan_id")
    await db.scan_findings.create_index("project_id")
    await db.policy_rules.create_index("is_active")
    await db.policy_rules.create_index("updated_at")
    await db.nvd_cache.create_index("fetched_at", expireAfterSeconds=86400)
    await db.nvd_cache.create_index("cve_id", unique=True)
    # FR-14 audit log indexes — query by recency and by target.
    await db.audit_events.create_index([("ts", -1)])
    await db.audit_events.create_index([("target_type", 1), ("target_id", 1), ("ts", -1)])
    await db.audit_events.create_index([("actor_type", 1), ("ts", -1)])
    yield
    await close_arq_pool()
    await close_redis()
    await disconnect_db()


app = FastAPI(title="VulnWatch API", lifespan=lifespan)

app.add_middleware(RequestIdMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router, prefix="/api/auth", tags=["auth"])
app.include_router(users_router, prefix="/api/users", tags=["users"])
app.include_router(llm_settings_router, prefix="/api/settings", tags=["settings"])
app.include_router(agent_settings_router, prefix="/api/settings", tags=["settings"])
app.include_router(automation_settings_router, prefix="/api/settings", tags=["settings"])
app.include_router(system_tuning_router, prefix="/api/settings", tags=["settings"])
app.include_router(projects_router, prefix="/api/projects", tags=["projects"])
app.include_router(project_tokens_router, prefix="/api/projects", tags=["project-tokens"])
app.include_router(scans_router, prefix="/api/scans", tags=["scans"])
app.include_router(findings_router, prefix="/api/findings", tags=["findings"])
app.include_router(policy_router, prefix="/api/policy", tags=["policy"])
app.include_router(dashboard_router, prefix="/api/dashboard", tags=["dashboard"])
app.include_router(jobs_router, prefix="/api/jobs", tags=["jobs"])
app.include_router(research_router, prefix="/api/research", tags=["research"])
app.include_router(audit_router, prefix="/api/audit", tags=["audit"])
app.include_router(webhooks_router, prefix="/api/webhooks", tags=["webhooks"])
app.include_router(issue_trackers_router, prefix="/api/issue-trackers", tags=["issue-trackers"])
app.include_router(reports_router, prefix="/api/reports", tags=["reports"])
app.include_router(chat_router, prefix="/api/chat", tags=["chat"])
# VDP submit is intentionally unauthenticated; admin triage routes
# share the prefix but go through JWT + role gates.
app.include_router(vdp_public_router, prefix="/api/vdp", tags=["vdp"])
app.include_router(vdp_admin_router, prefix="/api/vdp", tags=["vdp"])
app.include_router(compliance_router, prefix="/api/compliance", tags=["compliance"])
app.include_router(internal_diagnostics_router, prefix="/api")


@app.get("/api/health")
async def health():
    mongo_ok = False
    redis_ok = False
    try:
        db = get_database()
        await db.command("ping")
        mongo_ok = True
    except Exception:
        mongo_ok = False

    try:
        client = redis.from_url(get_redis_url(), **redis_client_kwargs())
        await client.ping()
        await client.aclose()
        redis_ok = True
    except Exception:
        redis_ok = False

    if mongo_ok and redis_ok:
        status = "ok"
    elif mongo_ok or redis_ok:
        status = "degraded"
    else:
        status = "down"

    return {"status": status, "mongo": mongo_ok, "redis": redis_ok}

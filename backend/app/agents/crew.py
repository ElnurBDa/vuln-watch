"""CrewAI sequential crew — Phase 5 (invoked from ARQ worker after Syft/Trivy)."""

from __future__ import annotations

from datetime import datetime, timezone

from bson import ObjectId
from bson.errors import InvalidId
from crewai import Crew
from crewai.process import Process
from pymongo import MongoClient

from app.agent_settings.service import load_crew_bundle_sync
from app.agents.agents import build_vulnwatch_agents
from app.agents.llm_factory import crew_llm_credentials_configured
from app.agents.tasks import build_vulnwatch_tasks
from app.agents.tools.ghsa_tool import ghsa_lookup_cve, ghsa_lookup_id
from app.agents.tools.github_tool import build_github_remediation_tool
from app.agents.tools.mongo_tool import build_mongo_scan_tools
from app.pipeline.models import parse_pipeline
from app.agents.tools.nvd_tool import nvd_lookup_cve
from app.agents.tools.osv_tool import osv_lookup_package
from app.agents.tools.sbom_tool import scanner_worker_sbom_note
from app.agents.tools.trivy_tool import scanner_worker_trivy_note
from app.config import Settings, get_settings


def _append_agent_log(db, scan_oid: ObjectId, message: str) -> None:
    db.scans.update_one(
        {"_id": scan_oid},
        {
            "$push": {
                "agent_log": {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "message": message[:4000],
                }
            }
        },
    )


def run_scan_crew(scan_id: str, settings: Settings | None = None) -> None:
    """Run the four agents sequentially; mutates findings via Mongo tools."""
    s = settings or get_settings()
    # System tuning DB doc wins; falls back to env via service helper.
    from app.system_tuning.service import get_effective_system_tuning_sync

    if not get_effective_system_tuning_sync().crew_enabled:
        return
    try:
        scan_oid = ObjectId(scan_id)
    except InvalidId:
        return

    client = MongoClient(s.mongo_url, serverSelectionTimeoutMS=30000)
    try:
        db = client[s.mongo_db_name]
        if not crew_llm_credentials_configured(s):
            _append_agent_log(
                db,
                scan_oid,
                "CrewAI skipped: configure LLM credentials for the scanner provider (e.g. GOOGLE_API_KEY for gemini).",
            )
            return

        sdoc = db.scans.find_one({"_id": scan_oid})
        pl_run = parse_pipeline((sdoc or {}).get("pipeline"))
        if not pl_run.crew_pr_enabled:
            _append_agent_log(
                db,
                scan_oid,
                "CrewAI: GitHub PR automation disabled for this scan (crew_pr_enabled=false in pipeline).",
            )

        mongo_tools = build_mongo_scan_tools(scan_id, db)
        (
            mongo_get_scan_snapshot,
            mongo_list_sbom_sample,
            mongo_list_findings_brief,
            mongo_update_finding_enrichment,
            mongo_list_active_policy_rules,
            mongo_apply_policy_decision,
            mongo_save_remediation_suggestion,
            mongo_update_finding_pr_stub,
        ) = mongo_tools

        gh_tool = build_github_remediation_tool(scan_id, db)

        tools_by_role = {
            "scanner": [
                scanner_worker_sbom_note,
                scanner_worker_trivy_note,
                mongo_get_scan_snapshot,
                mongo_list_sbom_sample,
            ],
            "classifier": [
                mongo_list_findings_brief,
                nvd_lookup_cve,
                osv_lookup_package,
                ghsa_lookup_cve,
                ghsa_lookup_id,
                mongo_update_finding_enrichment,
            ],
            "policy": [
                mongo_list_active_policy_rules,
                mongo_list_findings_brief,
                mongo_apply_policy_decision,
            ],
            "remediation": [
                mongo_list_findings_brief,
                mongo_save_remediation_suggestion,
                gh_tool,
                mongo_update_finding_pr_stub,
            ],
        }

        bundle = load_crew_bundle_sync(db)
        agents = build_vulnwatch_agents(s, tools_by_role, bundle)
        tasks = build_vulnwatch_tasks(scan_id, *agents, bundle)

        _append_agent_log(db, scan_oid, "CrewAI: kickoff (sequential crew).")

        started = datetime.now(timezone.utc)
        db.scans.update_one(
            {"_id": scan_oid},
            {"$set": {"crew_started_at": started}, "$unset": {"crew_error": ""}},
        )

        crew = Crew(
            agents=list(agents),
            tasks=list(tasks),
            process=Process.sequential,
            verbose=False,
            memory=False,
        )
        result = crew.kickoff()
        full_text = str(result) if result is not None else ""
        finished = datetime.now(timezone.utc)
        db.scans.update_one(
            {"_id": scan_oid},
            {
                "$set": {
                    "crew_summary_text": full_text[:16000],
                    "crew_finished_at": finished,
                },
                "$unset": {"crew_error": ""},
            },
        )
        excerpt = full_text[:1500] if full_text else ""
        _append_agent_log(db, scan_oid, f"CrewAI: finished. Output excerpt: {excerpt}")
    except Exception as exc:  # noqa: BLE001
        try:
            db.scans.update_one(
                {"_id": scan_oid},
                {"$set": {"crew_error": str(exc)[:4000]}},
            )
        except Exception:
            pass
        try:
            _append_agent_log(db, scan_oid, f"CrewAI failed: {exc!s}"[:2000])
        except Exception:
            pass
    finally:
        client.close()

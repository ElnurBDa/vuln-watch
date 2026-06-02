"""Broker-decoupled CrewAI agents (FR-13).

Each of the four agents (scanner → classifier → policy → remediation) runs as
its own ARQ job. State and inter-agent "messages" flow through:

  - Redis (the broker): each step enqueues the next via `pool.enqueue_job`
  - MongoDB (the durable message log): each step persists its `output_excerpt`
    on `scans.agent_pipeline_steps[]`, the next step prepends the previous
    step's excerpt to its task description as additional context

Compared to the legacy in-process `run_scan_crew`:

  - parallel execution across scans is bounded only by ARQ worker count, not by
    a single Python process
  - one agent crashing leaves the scan in a recoverable state (the next step
    isn't enqueued; the scan's `crew_error` carries the failure)
  - per-agent retries / timeouts / queue placement become possible

Triggered from `app.worker.trigger_scan` when `settings.crew_use_broker=True`.
The legacy in-process `run_scan_crew` remains usable when the flag is False.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

from arq import ArqRedis
from bson import ObjectId
from bson.errors import InvalidId
from crewai import Crew
from crewai.process import Process

from app.agent_settings.service import load_crew_bundle_sync
from app.agents.agents import build_vulnwatch_agents
from app.agents.llm_factory import crew_llm_credentials_configured
from app.agents.tasks import build_vulnwatch_tasks
from app.agents.tools.ghsa_tool import ghsa_lookup_cve, ghsa_lookup_id
from app.agents.tools.github_tool import build_github_remediation_tool
from app.agents.tools.mongo_tool import build_mongo_scan_tools
from app.agents.tools.nvd_tool import nvd_lookup_cve
from app.agents.tools.osv_tool import osv_lookup_package
from app.agents.tools.sbom_tool import scanner_worker_sbom_note
from app.agents.tools.trivy_tool import scanner_worker_trivy_note
from app.config import Settings, get_settings, settings as global_settings
from app.db_per_actor import get_motor_db, get_sync_db
from app.llm_settings.service import LLM_DOC_ID, apply_llm_overrides

CHAIN: tuple[str, ...] = ("scanner", "classifier", "policy", "remediation")


def _step_record(role: str, status: str, **extra: Any) -> dict[str, Any]:
    return {"role": role, "status": status, "ts": datetime.now(timezone.utc), **extra}


def _build_tools_by_role(scan_id: str, db_sync) -> dict[str, list[Any]]:
    mongo_tools = build_mongo_scan_tools(scan_id, db_sync)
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
    gh_tool = build_github_remediation_tool(scan_id, db_sync)
    return {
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


def _previous_step_context(scan_doc: dict[str, Any], up_to_role: str) -> str:
    """Concat prior-step excerpts so the next agent has handoff context.

    Bounded to ~6kB total to keep the prompt manageable on smaller-context LLMs.
    """
    steps = scan_doc.get("agent_pipeline_steps") or []
    if not isinstance(steps, list):
        return ""
    pieces: list[str] = []
    for s in steps:
        if not isinstance(s, dict):
            continue
        role = s.get("role")
        if role == up_to_role:
            break
        ex = (s.get("output_excerpt") or "").strip()
        if ex:
            pieces.append(f"--- Previous step ({role}) ---\n{ex}")
    if not pieces:
        return ""
    blob = "\n\n".join(pieces)
    return blob[-6000:]


def _scan_was_cancelled(scan_doc: dict[str, Any]) -> bool:
    return (
        scan_doc.get("status") == "cancelled"
        or bool(scan_doc.get("cancel_requested"))
    )


def _run_single_agent_sync(role: str, scan_id: str, scan_oid: ObjectId) -> str:
    """Synchronous per-agent Crew run. Returns the textual output (capped).

    Two Mongo connections are used:

    - ``broker_db`` for the orchestration reads (LLM settings, agent prompt
      bundle, scan snapshot). These are deterministic Python lookups, not
      LLM-controlled, so they use the privileged broker user.
    - ``agent_db`` (per-role, restricted) is what the CrewAI tools see. The
      LLM only ever invokes those tools, so this is the surface we lock down.
    """
    s_eff: Settings = get_settings()

    broker_db = get_sync_db("broker")
    llm_doc = broker_db.llm_settings.find_one({"_id": LLM_DOC_ID})
    merged = apply_llm_overrides(s_eff, llm_doc)
    if not crew_llm_credentials_configured(merged):
        raise RuntimeError(
            "LLM credentials not configured for the scanner provider."
        )

    scan_doc = broker_db.scans.find_one({"_id": scan_oid}) or {}
    bundle = load_crew_bundle_sync(broker_db)

    # Agent-side connection — only the role's user, only what the tools need.
    agent_db = get_sync_db(role)  # type: ignore[arg-type]
    tools_by_role = _build_tools_by_role(scan_id, agent_db)
    agents = build_vulnwatch_agents(merged, tools_by_role, bundle)
    tasks = build_vulnwatch_tasks(scan_id, *agents, bundle)
    idx = CHAIN.index(role)
    agent = agents[idx]
    task = tasks[idx]

    prev_ctx = _previous_step_context(scan_doc, up_to_role=role)
    if prev_ctx:
        task.description = (
            f"{prev_ctx}\n\n--- Your task ---\n{task.description}"
        )
    # Drop the in-process Task.context — broker mode threads context via prompt text
    # rather than CrewAI's intra-process Task references (which point at agents that
    # never ran in this process).
    try:
        task.context = []
    except Exception:
        pass

    crew = Crew(
        agents=[agent],
        tasks=[task],
        process=Process.sequential,
        verbose=False,
        memory=False,
    )
    result = crew.kickoff()
    return (str(result) if result is not None else "")[:8000]


async def _kick_next(ctx: object, scan_id: str, role: str) -> None:
    """Enqueue the next-in-chain agent job, if any."""
    pool = ctx.get("redis") if isinstance(ctx, dict) else None  # type: ignore[union-attr]
    if pool is None:
        return
    i = CHAIN.index(role)
    if i >= len(CHAIN) - 1:
        return
    next_role = CHAIN[i + 1]
    assert isinstance(pool, ArqRedis)
    await pool.enqueue_job(f"agent_{next_role}_job", scan_id)


async def _run_agent_job(ctx: object, scan_id: str, role: str) -> None:
    """Shared body for the four ARQ-callable agent jobs.

    All scan-level bookkeeping (status pushes, agent_pipeline_steps,
    agent_log) goes through the broker user. Tool work happens inside
    ``_run_single_agent_sync`` under the agent's own restricted user.
    """
    try:
        oid = ObjectId(scan_id)
    except InvalidId:
        return

    db = get_motor_db("broker")
    try:
        scan_doc = await db.scans.find_one({"_id": oid})
        if not scan_doc:
            return
        if _scan_was_cancelled(scan_doc):
            await _append_log(
                db,
                oid,
                f"Agent {role}: scan cancelled before this step started — skipping.",
            )
            return

        # Mark the scan as crew-running on the very first agent step.
        if role == CHAIN[0]:
            await db.scans.update_one(
                {"_id": oid, "crew_started_at": {"$exists": False}},
                {"$set": {"crew_started_at": datetime.now(timezone.utc)}},
            )

        await db.scans.update_one(
            {"_id": oid},
            {"$push": {"agent_pipeline_steps": _step_record(role, "running")}},
        )
        await _append_log(db, oid, f"Agent {role}: started (broker chain).")

        try:
            output = await asyncio.to_thread(_run_single_agent_sync, role, scan_id, oid)
        except Exception as exc:  # noqa: BLE001
            err = str(exc)[:2000]
            await db.scans.update_one(
                {"_id": oid},
                {
                    "$push": {
                        "agent_pipeline_steps": _step_record(
                            role, "failed", error=err
                        )
                    },
                    "$set": {"crew_error": f"{role}: {err}"},
                },
            )
            await _append_log(db, oid, f"Agent {role}: failed — {err}"[:1500])
            await _finalize_if_terminal(db, oid, role, success=False)
            return

        excerpt = output[:1500] if output else ""
        await db.scans.update_one(
            {"_id": oid},
            {
                "$push": {
                    "agent_pipeline_steps": _step_record(
                        role, "completed", output_excerpt=excerpt
                    )
                }
            },
        )
        await _append_log(
            db, oid, f"Agent {role}: completed. Excerpt: {excerpt[:400]}"
        )

        await _finalize_if_terminal(db, oid, role, success=True)
        if role != CHAIN[-1]:
            await _kick_next(ctx, scan_id, role)
    finally:
        # Connection is shared/cached in db_per_actor; no per-job close.
        pass


async def _append_log(db: Any, oid: ObjectId, message: str) -> None:
    await db.scans.update_one(
        {"_id": oid},
        {
            "$push": {
                "agent_log": {
                    "ts": datetime.now(timezone.utc).isoformat(),
                    "message": message[:4000],
                }
            }
        },
    )


async def _finalize_if_terminal(
    db: Any, oid: ObjectId, role: str, *, success: bool
) -> None:
    """If this is the last agent (remediation), mark scan completed + recompute SLA.

    Failure mid-chain: still terminal — flip status to completed but record `crew_error`
    so the dashboard shows the partial run instead of a stuck "running" scan.
    """
    if role != CHAIN[-1] and success:
        return

    now = datetime.now(timezone.utc)
    cur = await db.scans.find_one({"_id": oid}) or {}
    if cur.get("status") in ("cancelled", "failed", "completed"):
        # Already terminal — don't clobber.
        return

    excerpts: list[str] = []
    for s in cur.get("agent_pipeline_steps") or []:
        if isinstance(s, dict) and s.get("output_excerpt"):
            excerpts.append(f"## {s.get('role')}\n{s['output_excerpt']}")
    summary = "\n\n".join(excerpts)[:16000]

    sla_fields: dict[str, Any] = {}
    created = cur.get("created_at")
    if isinstance(created, datetime):
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        dur = (now - created).total_seconds()
        # P-07: per-project override > global default.
        proj = await db.projects.find_one({"_id": cur.get("project_id")})
        sla = int(global_settings.triage_sla_seconds)
        if proj and isinstance(proj.get("triage_sla_seconds"), (int, float)) and proj["triage_sla_seconds"] > 0:
            sla = int(proj["triage_sla_seconds"])
        sla_fields = {
            "triage_duration_sec": round(dur, 3),
            "triage_sla_seconds": sla,
            "triage_sla_breached": bool(dur > sla),
        }

    await db.scans.update_one(
        {"_id": oid},
        {
            "$set": {
                "status": "completed",
                "completed_at": now,
                "crew_finished_at": now,
                "crew_summary_text": summary,
                **sla_fields,
            }
        },
    )
    await _append_log(
        db,
        oid,
        (
            "Crew chain finished — scan completed."
            if success
            else f"Crew chain stopped at {role} (see crew_error)."
        ),
    )
    # P-01: SLA breach webhook (broker-mode terminal write).
    if sla_fields.get("triage_sla_breached"):
        try:
            from app.alerts import emit_sla_breach_alert_sync

            fresh = await db.scans.find_one({"_id": oid})
            proj = await db.projects.find_one({"_id": (fresh or {}).get("project_id")})
            await asyncio.to_thread(
                emit_sla_breach_alert_sync, fresh or {}, proj
            )
        except Exception:
            pass


# ---- ARQ-callable entry points ----


async def agent_scanner_job(ctx: object, scan_id: str) -> None:
    await _run_agent_job(ctx, scan_id, "scanner")


async def agent_classifier_job(ctx: object, scan_id: str) -> None:
    await _run_agent_job(ctx, scan_id, "classifier")


async def agent_policy_job(ctx: object, scan_id: str) -> None:
    await _run_agent_job(ctx, scan_id, "policy")


async def agent_remediation_job(ctx: object, scan_id: str) -> None:
    await _run_agent_job(ctx, scan_id, "remediation")

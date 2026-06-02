"""Per-actor MongoDB clients (NFR S-02 — least-privilege per agent).

Each agent's CrewAI tools open a dedicated connection whose underlying Mongo
user has collection-level grants restricted to what that agent actually needs:

  - ``broker``: orchestration code in ``app.agents.crew_broker``. Reads the
    LLM/agent settings, scans, projects; writes scans bookkeeping fields
    (``crew_*``, ``agent_log``, ``agent_pipeline_steps``, ``status``).
  - ``scanner``: read-only. ``scans`` + ``sbom_components``.
  - ``classifier``: read+write ``findings`` (writes ``agent_summary`` /
    ``reachability``); reads ``scans``.
  - ``policy``: read+write ``findings``, read ``policy_rules``, read
    ``scans``, insert ``audit_events``.
  - ``remediation``: read+write ``findings``, read ``projects``, read
    ``scans``, insert ``audit_events``.
  - ``ci_gate``: read+write ``findings`` (PR-state fields), read ``projects``,
    read ``scans``, insert ``audit_events``. Used by ``ci_gate.py``,
    ``auto_merger.py``, and the PR-state sweep cron.

If the per-actor URL is unset (empty default) the helper falls back to the
admin ``mongo_url`` so pre-bootstrap deployments keep running. Field-level
restrictions stay enforced at the application layer (the existing Mongo
tools already write only the fields each role needs).
"""
from __future__ import annotations

from typing import Literal

from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase
from pymongo import MongoClient
from pymongo.database import Database as SyncDatabase

from app.config import settings

Actor = Literal[
    "broker", "scanner", "classifier", "policy", "remediation", "ci_gate"
]

# Cached clients per (actor, async_or_sync) so repeated agent ticks reuse the
# pool. Cleared on tests by `_reset_cache_for_tests`.
_motor_clients: dict[Actor, AsyncIOMotorClient] = {}
_pymongo_clients: dict[Actor, MongoClient] = {}


def _url_for(actor: Actor) -> str:
    direct = getattr(settings, f"mongo_url_{actor}")
    if direct:
        return direct
    # Fallback — keeps old deployments working while users are provisioned.
    return settings.mongo_url


def get_motor_client(actor: Actor) -> AsyncIOMotorClient:
    """Async client for ``actor``. Cached for the process lifetime."""
    cli = _motor_clients.get(actor)
    if cli is None:
        cli = AsyncIOMotorClient(_url_for(actor))
        _motor_clients[actor] = cli
    return cli


def get_motor_db(actor: Actor) -> AsyncIOMotorDatabase:
    return get_motor_client(actor)[settings.mongo_db_name]


def get_sync_client(actor: Actor) -> MongoClient:
    """Sync client for ``actor`` (PyMongo). Cached for the process lifetime.

    Crew tools run in a thread (``asyncio.to_thread``) which can't share an
    asyncio Motor client with the calling task, so the agent path uses
    PyMongo here.
    """
    cli = _pymongo_clients.get(actor)
    if cli is None:
        cli = MongoClient(_url_for(actor), serverSelectionTimeoutMS=30000)
        _pymongo_clients[actor] = cli
    return cli


def get_sync_db(actor: Actor) -> SyncDatabase:
    return get_sync_client(actor)[settings.mongo_db_name]


async def aclose_all() -> None:
    for cli in _motor_clients.values():
        try:
            cli.close()
        except Exception:
            pass
    _motor_clients.clear()
    for cli in _pymongo_clients.values():
        try:
            cli.close()
        except Exception:
            pass
    _pymongo_clients.clear()


def _reset_cache_for_tests() -> None:
    _motor_clients.clear()
    _pymongo_clients.clear()

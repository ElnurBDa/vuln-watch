"""Bidirectional issue-tracker sync — Phase B (Tier 3 #15a).

Closes the loop on the outbound integration shipped in Tier 2 #9. A
periodic ARQ cron walks ``finding_issue_links`` (the foreign-key
table created when an issue is auto-opened), fetches each linked
issue's live state from the originating provider, and — when the
issue transitions to closed — flips the matching VulnWatch finding's
status to ``resolved`` (or ``false_positive`` for "won't do" /
"cancelled" reasons).

We never *re-open* findings on this path. If the tracker reopens an
issue we just clear the cached terminal state so the link stays
relevant; the security team is the source of truth for re-opening.

Failures are per-link: a 404 for one issue doesn't stop the rest of
the run. Provider creds are decrypted from `issue_trackers.auth_token_enc`.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from cryptography.fernet import Fernet, InvalidToken
from motor.motor_asyncio import AsyncIOMotorClient

from app.audit.service import record_event
from app.config import settings as app_settings
from app.issue_trackers.providers import STATE_FETCHERS

logger = logging.getLogger(__name__)


def _decrypt(enc: str) -> str:
    if not enc:
        return ""
    try:
        return Fernet(app_settings.fernet_key.encode("utf-8")).decrypt(
            enc.encode("utf-8")
        ).decode("utf-8")
    except InvalidToken:
        return ""


_TERMINAL_RESOLVED = {"completed", "done", "fixed", "resolved", "closed"}
_TERMINAL_DECLINED = {"canceled", "cancelled", "not_planned", "won't do", "wont do", "duplicate"}


def _map_terminal(raw_state: str) -> str | None:
    """Translate a provider's terminal label into a VulnWatch finding
    status. Returns None if the state isn't terminal (still polling)."""
    s = (raw_state or "").strip().lower()
    if not s:
        return None
    if s in _TERMINAL_DECLINED:
        return "false_positive"
    if s in _TERMINAL_RESOLVED:
        return "resolved"
    # Unknown terminal label: be conservative — log and keep polling.
    return None


async def poll_tracker_links(ctx: object) -> None:
    """ARQ cron — invoked periodically. Walks finding_issue_links,
    polls each provider, propagates terminal state to findings."""
    del ctx
    client = AsyncIOMotorClient(app_settings.mongo_url)
    try:
        db = client[app_settings.mongo_db_name]

        # Cache integrations by id so we only decrypt each token once
        # per run.
        integrations_cache: dict[str, dict[str, Any]] = {}

        async def _load_integration(tracker_id: ObjectId) -> dict[str, Any] | None:
            cache_key = str(tracker_id)
            if cache_key in integrations_cache:
                return integrations_cache[cache_key]
            doc = await db.issue_trackers.find_one({"_id": tracker_id})
            if not doc or not doc.get("active"):
                integrations_cache[cache_key] = {}
                return {}
            inflated = {
                "provider": str(doc.get("provider") or ""),
                "base_url": doc.get("base_url"),
                "target": doc.get("target"),
                "auth_token": _decrypt(str(doc.get("auth_token_enc") or "")),
                "auth_email": doc.get("auth_email"),
                "label_prefix": doc.get("label_prefix") or "vulnwatch",
            }
            integrations_cache[cache_key] = inflated
            return inflated

        # Skip links we've already terminated — no point hammering the
        # provider for issues we've already closed locally.
        cursor = db.finding_issue_links.find(
            {
                "$or": [
                    {"polled_terminal": {"$ne": True}},
                    {"polled_terminal": {"$exists": False}},
                ]
            }
        )
        promoted = 0
        polled = 0
        async for link in cursor:
            polled += 1
            provider = str(link.get("provider") or "")
            external_key = str(link.get("external_key") or "")
            tracker_id = link.get("tracker_id")
            finding_id = link.get("finding_id")
            if not (provider and external_key and tracker_id and finding_id):
                continue
            fetcher = STATE_FETCHERS.get(provider)
            if fetcher is None:
                continue
            integration = await _load_integration(tracker_id)
            if not integration:
                continue
            try:
                state = await fetcher(integration, external_key)
            except Exception as exc:  # noqa: BLE001 — per-link best effort
                logger.warning(
                    "tracker poll failed: provider=%s key=%s err=%s",
                    provider, external_key, exc,
                )
                await db.finding_issue_links.update_one(
                    {"_id": link["_id"]},
                    {
                        "$set": {
                            "last_polled_at": datetime.now(timezone.utc),
                            "last_poll_error": str(exc)[:240],
                        }
                    },
                )
                continue

            now = datetime.now(timezone.utc)
            was_closed = bool(link.get("external_closed"))
            is_closed = bool(state.get("closed"))
            await db.finding_issue_links.update_one(
                {"_id": link["_id"]},
                {
                    "$set": {
                        "last_polled_at": now,
                        "last_poll_error": None,
                        "external_state": state.get("state"),
                        "external_raw_state": state.get("raw_state"),
                        "external_closed": is_closed,
                    }
                },
            )

            if not is_closed:
                # Issue might have been reopened upstream; clear our
                # terminal flag so we keep polling, but don't re-open
                # the finding (security team owns re-open semantics).
                if was_closed:
                    await db.finding_issue_links.update_one(
                        {"_id": link["_id"]},
                        {"$set": {"polled_terminal": False}},
                    )
                continue

            # Closed — propagate to the finding once.
            target_status = _map_terminal(str(state.get("raw_state") or ""))
            if not target_status:
                # Closed but the reason wasn't recognised — defer.
                continue

            f = await db.findings.find_one(
                {"_id": finding_id}, {"status": 1, "project_id": 1, "cve_id": 1}
            )
            if not f:
                # Finding was deleted; mark link terminal so we stop polling.
                await db.finding_issue_links.update_one(
                    {"_id": link["_id"]},
                    {"$set": {"polled_terminal": True}},
                )
                continue

            current = str(f.get("status") or "open")
            if current == target_status or current in {"remediated", "resolved"} and target_status == "resolved":
                # Already there; just lock the link.
                await db.finding_issue_links.update_one(
                    {"_id": link["_id"]},
                    {"$set": {"polled_terminal": True}},
                )
                continue

            await db.findings.update_one(
                {"_id": finding_id},
                {
                    "$set": {
                        "status": target_status,
                        "updated_at": now,
                        **({"remediated_at": now} if target_status == "resolved" else {}),
                    }
                },
            )
            await db.finding_issue_links.update_one(
                {"_id": link["_id"]},
                {"$set": {"polled_terminal": True}},
            )
            await record_event(
                db,
                actor_type="issue_tracker",
                actor_id=str(tracker_id),
                actor_label=provider,
                action="finding.status_change_from_tracker",
                target_type="finding",
                target_id=str(finding_id),
                decision=target_status,
                details={
                    "previous_status": current,
                    "provider": provider,
                    "external_key": external_key,
                    "external_url": link.get("external_url"),
                    "external_raw_state": state.get("raw_state"),
                    "project_id": str(f.get("project_id") or ""),
                    "cve_id": f.get("cve_id"),
                },
            )
            promoted += 1
        if polled or promoted:
            logger.info(
                "tracker sync: polled=%d promoted=%d",
                polled, promoted,
            )
            print(f"[issue_trackers] sync: polled={polled} promoted={promoted}")
    finally:
        client.close()

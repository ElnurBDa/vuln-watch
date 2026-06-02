"""Policy rules — MongoDB CRUD (Phase 6)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.audit.service import record_event
from app.auth.models import CurrentUser
from app.database import get_database
from app.policy.models import PolicyRuleCreate, PolicyRuleOut, PolicyRuleUpdate, PolicyRuleType


def _oid(s: str) -> ObjectId:
    try:
        return ObjectId(s)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Invalid id") from exc


def _validate_config(rule_type: PolicyRuleType, config: dict[str, Any]) -> None:
    if rule_type == "severity_threshold":
        th = config.get("threshold")
        if th not in ("critical", "high", "medium", "low"):
            raise HTTPException(
                status_code=400,
                detail="severity_threshold requires config.threshold: critical|high|medium|low",
            )
        act = config.get("action", "flag")
        if act not in ("flag", "auto-close", "block-pr"):
            raise HTTPException(status_code=400, detail="config.action must be flag|auto-close|block-pr")
    elif rule_type == "component_blocklist":
        if not str(config.get("package_name", "")).strip():
            raise HTTPException(
                status_code=400,
                detail="component_blocklist requires config.package_name",
            )
    elif rule_type == "license_blocklist":
        if not str(config.get("license_id", "")).strip():
            raise HTTPException(
                status_code=400,
                detail="license_blocklist requires config.license_id (SPDX id)",
            )
    elif rule_type == "age_threshold":
        days = config.get("max_age_days")
        if not isinstance(days, int) or days < 1:
            raise HTTPException(
                status_code=400,
                detail="age_threshold requires config.max_age_days as positive integer",
            )
        act = config.get("action", "flag")
        if act not in ("flag", "auto-close", "block-pr"):
            raise HTTPException(status_code=400, detail="config.action must be flag|auto-close|block-pr")


def _doc_out(doc: dict[str, Any]) -> PolicyRuleOut:
    return PolicyRuleOut(
        id=str(doc["_id"]),
        name=doc["name"],
        description=doc.get("description") or "",
        rule_type=doc["rule_type"],
        config=dict(doc.get("config") or {}),
        is_active=bool(doc.get("is_active", True)),
        created_by=str(doc["created_by"]),
        created_at=doc["created_at"],
        updated_at=doc["updated_at"],
    )


async def list_rules() -> list[PolicyRuleOut]:
    db = get_database()
    cursor = db.policy_rules.find({}).sort("updated_at", -1)
    out: list[PolicyRuleOut] = []
    async for d in cursor:
        out.append(_doc_out(d))
    return out


async def create_rule(body: PolicyRuleCreate, user: CurrentUser) -> PolicyRuleOut:
    _validate_config(body.rule_type, body.config)
    db = get_database()
    now = datetime.now(timezone.utc)
    doc = {
        "name": body.name.strip(),
        "description": (body.description or "").strip(),
        "rule_type": body.rule_type,
        "config": dict(body.config),
        "is_active": body.is_active,
        "created_by": ObjectId(user.id),
        "created_at": now,
        "updated_at": now,
    }
    res = await db.policy_rules.insert_one(doc)
    doc["_id"] = res.inserted_id
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="policy.rule_created",
        target_type="policy_rule",
        target_id=str(res.inserted_id),
        decision="active" if body.is_active else "inactive",
        details={"rule_type": body.rule_type, "name": body.name, "config": dict(body.config)},
    )
    return _doc_out(doc)


async def update_rule(rule_id: str, body: PolicyRuleUpdate, user: CurrentUser) -> PolicyRuleOut:
    db = get_database()
    oid = _oid(rule_id)
    doc = await db.policy_rules.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Rule not found")

    merged_type: PolicyRuleType = (
        body.rule_type if body.rule_type is not None else doc["rule_type"]
    )
    merged_config = dict(doc.get("config") or {})
    if body.config is not None:
        merged_config = dict(body.config)
    _validate_config(merged_type, merged_config)

    now = datetime.now(timezone.utc)
    updates: dict[str, Any] = {"updated_at": now}
    if body.name is not None:
        updates["name"] = body.name.strip()
    if body.description is not None:
        updates["description"] = body.description.strip()
    if body.rule_type is not None:
        updates["rule_type"] = merged_type
    if body.config is not None:
        updates["config"] = merged_config
    if body.is_active is not None:
        updates["is_active"] = body.is_active

    await db.policy_rules.update_one({"_id": oid}, {"$set": updates})
    doc = await db.policy_rules.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Rule not found")
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="policy.rule_updated",
        target_type="policy_rule",
        target_id=rule_id,
        details={"changed_keys": [k for k in updates if k != "updated_at"]},
    )
    return _doc_out(doc)


async def delete_rule(rule_id: str) -> None:
    db = get_database()
    oid = _oid(rule_id)
    res = await db.policy_rules.delete_one({"_id": oid})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Rule not found")
    await record_event(
        db,
        actor_type="user",
        actor_id=None,
        actor_label=None,
        action="policy.rule_deleted",
        target_type="policy_rule",
        target_id=rule_id,
    )


async def toggle_rule(rule_id: str, is_active: bool | None) -> PolicyRuleOut:
    db = get_database()
    oid = _oid(rule_id)
    doc = await db.policy_rules.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Rule not found")
    new_val = not doc.get("is_active", True) if is_active is None else is_active
    now = datetime.now(timezone.utc)
    await db.policy_rules.update_one(
        {"_id": oid},
        {"$set": {"is_active": new_val, "updated_at": now}},
    )
    doc = await db.policy_rules.find_one({"_id": oid})
    if not doc:
        raise HTTPException(status_code=404, detail="Rule not found")
    await record_event(
        db,
        actor_type="user",
        actor_id=None,
        actor_label=None,
        action="policy.rule_toggled",
        target_type="policy_rule",
        target_id=rule_id,
        decision="active" if new_val else "inactive",
    )
    return _doc_out(doc)

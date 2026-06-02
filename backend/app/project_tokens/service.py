"""Project tokens — mint, verify, list, revoke.

Tokens look like ``pt_<token_id_hex>_<random_secret>``. Only the SHA-256
of the random part is stored. Verification is constant-time
(`hmac.compare_digest`) so an attacker can't time-side-channel the
secret.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets as _secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.audit.service import record_event
from app.auth.models import CurrentUser
from app.database import get_database
from app.project_tokens.models import (
    ProjectTokenCreate,
    ProjectTokenMintResponse,
    ProjectTokenOut,
)

_SECRET_BYTES = 24
_TOKEN_PREFIX = "pt_"


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _project_oid(project_id: str) -> ObjectId:
    try:
        return ObjectId(project_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Project not found") from exc


def _doc_to_out(doc: dict[str, Any]) -> ProjectTokenOut:
    return ProjectTokenOut(
        id=str(doc["_id"]),
        project_id=str(doc["project_id"]),
        name=str(doc.get("name") or ""),
        created_by=str(doc.get("created_by") or ""),
        created_at=doc["created_at"],
        expires_at=doc.get("expires_at"),
        last_used_at=doc.get("last_used_at"),
        revoked=bool(doc.get("revoked", False)),
    )


async def mint_project_token(
    project_id: str,
    body: ProjectTokenCreate,
    user: CurrentUser,
) -> ProjectTokenMintResponse:
    db = get_database()
    poid = _project_oid(project_id)
    proj = await db.projects.find_one({"_id": poid})
    if not proj:
        raise HTTPException(status_code=404, detail="Project not found")

    now = datetime.now(timezone.utc)
    expires_at: datetime | None = None
    if body.expires_in_days is not None:
        expires_at = now + timedelta(days=int(body.expires_in_days))

    random_part = _secrets.token_urlsafe(_SECRET_BYTES)
    doc = {
        "project_id": poid,
        "name": body.name.strip()[:120],
        "secret_hash": _hash_secret(random_part),
        "created_by": ObjectId(user.id),
        "created_at": now,
        "expires_at": expires_at,
        "last_used_at": None,
        "revoked": False,
    }
    res = await db.project_tokens.insert_one(doc)
    tid = res.inserted_id
    secret = f"{_TOKEN_PREFIX}{tid}_{random_part}"

    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="project_token.minted",
        target_type="project",
        target_id=project_id,
        details={"token_id": str(tid), "name": doc["name"]},
    )

    doc["_id"] = tid
    return ProjectTokenMintResponse(token=_doc_to_out(doc), secret=secret)


async def list_project_tokens(project_id: str) -> list[ProjectTokenOut]:
    db = get_database()
    poid = _project_oid(project_id)
    out: list[ProjectTokenOut] = []
    async for d in db.project_tokens.find({"project_id": poid}).sort("created_at", -1):
        out.append(_doc_to_out(d))
    return out


async def revoke_project_token(
    project_id: str, token_id: str, user: CurrentUser
) -> None:
    db = get_database()
    poid = _project_oid(project_id)
    try:
        toid = ObjectId(token_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Token not found") from exc
    res = await db.project_tokens.update_one(
        {"_id": toid, "project_id": poid},
        {"$set": {"revoked": True, "revoked_at": datetime.now(timezone.utc)}},
    )
    if not res.matched_count:
        raise HTTPException(status_code=404, detail="Token not found")
    await record_event(
        db,
        actor_type="user",
        actor_id=user.id,
        actor_label=user.email,
        action="project_token.revoked",
        target_type="project",
        target_id=project_id,
        details={"token_id": token_id},
    )


async def verify_project_token_async(secret: str) -> dict[str, Any] | None:
    """Returns the token document if valid (not revoked, not expired,
    secret matches); else None.

    Touches `last_used_at` as a side effect so the UI can show
    'last used N minutes ago'. Verification itself is constant-time."""
    if not secret or not secret.startswith(_TOKEN_PREFIX):
        return None
    rest = secret[len(_TOKEN_PREFIX):]
    parts = rest.split("_", 1)
    if len(parts) != 2:
        return None
    tid_str, random_part = parts
    try:
        toid = ObjectId(tid_str)
    except InvalidId:
        return None
    db = get_database()
    doc = await db.project_tokens.find_one({"_id": toid})
    if not doc:
        return None
    if doc.get("revoked"):
        return None
    expires = doc.get("expires_at")
    now = datetime.now(timezone.utc)
    if isinstance(expires, datetime):
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=timezone.utc)
        if expires < now:
            return None
    expected = doc.get("secret_hash") or ""
    if not hmac.compare_digest(_hash_secret(random_part), expected):
        return None
    # Best-effort last_used update — never fail auth if this races.
    try:
        await db.project_tokens.update_one(
            {"_id": toid}, {"$set": {"last_used_at": now}}
        )
    except Exception:  # noqa: BLE001
        pass
    return doc

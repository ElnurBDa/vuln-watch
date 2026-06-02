import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt
from bson import ObjectId
from fastapi import HTTPException
from motor.motor_asyncio import AsyncIOMotorDatabase

from pymongo.errors import DuplicateKeyError

from app.auth.models import Role
from app.config import settings
from app.redis_client import get_redis


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        return False


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def create_access_token(*, user_id: ObjectId, email: str, role: Role) -> tuple[str, int]:
    expire = _utcnow() + timedelta(minutes=settings.access_token_expire_minutes)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "email": email,
        "role": role.value,
        "typ": "access",
        "exp": expire,
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    ttl = int(settings.access_token_expire_minutes * 60)
    return token, ttl


def create_refresh_token(*, user_id: ObjectId) -> str:
    expire = _utcnow() + timedelta(days=settings.refresh_token_expire_days)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "typ": "refresh",
        "jti": str(uuid.uuid4()),
        "exp": expire,
    }
    token = jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)
    if isinstance(token, bytes):
        token = token.decode("utf-8")
    return token


def decode_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=401, detail="Token expired") from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail="Invalid token") from exc


async def assert_refresh_not_revoked(jti: str) -> None:
    r = await get_redis()
    if await r.get(f"revoked_refresh:{jti}"):
        raise HTTPException(status_code=401, detail="Token revoked")


async def revoke_refresh_token(payload: dict[str, Any]) -> None:
    jti = payload.get("jti")
    exp = payload.get("exp")
    if not jti or not exp:
        return
    if isinstance(exp, datetime):
        exp_ts = int(exp.timestamp())
    else:
        exp_ts = int(exp)
    remaining = max(1, exp_ts - int(time.time()))
    r = await get_redis()
    await r.setex(f"revoked_refresh:{jti}", remaining, "1")


def user_doc_to_public(doc: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(doc["_id"]),
        "email": doc["email"],
        "full_name": doc["full_name"],
        "role": Role(doc["role"]),
        "created_at": doc["created_at"],
        "last_login": doc.get("last_login"),
        "is_active": doc.get("is_active", True),
    }


async def create_user(
    db: AsyncIOMotorDatabase,
    *,
    email: str,
    password: str,
    full_name: str,
    role: Role,
) -> ObjectId:
    hashed = hash_password(password)
    now = _utcnow()
    doc = {
        "email": email.lower().strip(),
        "hashed_password": hashed,
        "full_name": full_name.strip(),
        "role": role.value,
        "created_at": now,
        "last_login": None,
        "is_active": True,
    }
    try:
        result = await db.users.insert_one(doc)
    except DuplicateKeyError as exc:
        raise HTTPException(status_code=409, detail="Email already registered") from exc
    return result.inserted_id

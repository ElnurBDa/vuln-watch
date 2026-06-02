from datetime import datetime, timezone
from typing import Annotated

import jwt
from bson import ObjectId
from fastapi import APIRouter, Body, Cookie, Depends, HTTPException, Response

from app.auth.dependencies import get_current_user, require_roles
from app.auth.models import (
    CurrentUser,
    RefreshRequest,
    Role,
    TokenResponse,
    UserLoginRequest,
    UserProfileUpdateRequest,
    UserPublic,
    UserRegisterRequest,
)
from app.auth.service import (
    assert_refresh_not_revoked,
    create_access_token,
    create_refresh_token,
    create_user,
    decode_token,
    hash_password,
    revoke_refresh_token,
    user_doc_to_public,
    verify_password,
)
from app.config import settings
from app.database import get_database

router = APIRouter()


@router.post("/login", response_model=TokenResponse)
async def login(response: Response, body: UserLoginRequest) -> TokenResponse:
    db = get_database()
    user = await db.users.find_one({"email": body.email.lower().strip()})
    if not user or not verify_password(body.password, user["hashed_password"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if not user.get("is_active", True):
        raise HTTPException(status_code=401, detail="User inactive")

    refresh = create_refresh_token(user_id=user["_id"])
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=refresh,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        max_age=settings.refresh_token_expire_days * 86400,
        path="/",
    )

    access_token, expires_in = create_access_token(
        user_id=user["_id"],
        email=user["email"],
        role=Role(user["role"]),
    )
    await db.users.update_one(
        {"_id": user["_id"]},
        {"$set": {"last_login": datetime.now(timezone.utc)}},
    )

    return TokenResponse(access_token=access_token, expires_in=expires_in)


@router.post("/refresh", response_model=TokenResponse)
async def refresh_session(
    refresh_cookie: Annotated[str | None, Cookie(alias=settings.refresh_cookie_name)] = None,
    body: Annotated[RefreshRequest | None, Body()] = None,
) -> TokenResponse:
    raw = refresh_cookie or (body.refresh_token if body else None)
    if not raw:
        raise HTTPException(status_code=401, detail="Missing refresh token")

    payload = decode_token(raw)
    if payload.get("typ") != "refresh":
        raise HTTPException(status_code=401, detail="Invalid token type")

    await assert_refresh_not_revoked(str(payload["jti"]))

    db = get_database()
    try:
        oid = ObjectId(payload["sub"])
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid subject") from exc

    user = await db.users.find_one({"_id": oid})
    if not user or not user.get("is_active", True):
        raise HTTPException(status_code=401, detail="User inactive or not found")

    access_token, expires_in = create_access_token(
        user_id=user["_id"],
        email=user["email"],
        role=Role(user["role"]),
    )
    return TokenResponse(access_token=access_token, expires_in=expires_in)


@router.post("/logout", status_code=204)
async def logout(
    response: Response,
    refresh_cookie: Annotated[str | None, Cookie(alias=settings.refresh_cookie_name)] = None,
) -> Response:
    if refresh_cookie:
        try:
            payload = jwt.decode(
                refresh_cookie,
                settings.jwt_secret,
                algorithms=[settings.jwt_algorithm],
            )
            if payload.get("typ") == "refresh" and payload.get("jti"):
                await revoke_refresh_token(payload)
        except jwt.PyJWTError:
            pass

    response.delete_cookie(
        key=settings.refresh_cookie_name,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )
    return Response(status_code=204)


@router.post("/register", response_model=UserPublic, status_code=201)
async def register(
    body: UserRegisterRequest,
    _admin: Annotated[CurrentUser, Depends(require_roles(Role.admin))],
) -> UserPublic:
    db = get_database()
    uid = await create_user(
        db,
        email=body.email,
        password=body.password,
        full_name=body.full_name,
        role=body.role,
    )
    doc = await db.users.find_one({"_id": uid})
    if not doc:
        raise HTTPException(status_code=500, detail="User creation failed")
    return UserPublic.model_validate(user_doc_to_public(doc))


@router.get("/me", response_model=UserPublic)
async def read_me(user: Annotated[CurrentUser, Depends(get_current_user)]) -> UserPublic:
    db = get_database()
    doc = await db.users.find_one({"_id": ObjectId(user.id)})
    if not doc:
        raise HTTPException(status_code=404, detail="User not found")
    return UserPublic.model_validate(user_doc_to_public(doc))


@router.put("/me", response_model=UserPublic)
async def update_me(
    body: UserProfileUpdateRequest,
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> UserPublic:
    db = get_database()
    updates: dict = {}
    if body.full_name is not None:
        updates["full_name"] = body.full_name.strip()
    if body.password is not None:
        updates["hashed_password"] = hash_password(body.password)
    if updates:
        await db.users.update_one({"_id": ObjectId(user.id)}, {"$set": updates})

    doc = await db.users.find_one({"_id": ObjectId(user.id)})
    if not doc:
        raise HTTPException(status_code=404, detail="User not found")
    return UserPublic.model_validate(user_doc_to_public(doc))

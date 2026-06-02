from typing import Annotated

from bson import ObjectId
from fastapi import Depends, Header, HTTPException, Query

from app.auth.models import CurrentUser, Role
from app.auth.service import decode_token
from app.database import get_database


async def get_user_from_access_token(token: str) -> CurrentUser:
    payload = decode_token(token)
    if payload.get("typ") != "access":
        raise HTTPException(status_code=401, detail="Invalid token type")
    try:
        oid = ObjectId(payload["sub"])
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid subject") from exc

    db = get_database()
    doc = await db.users.find_one({"_id": oid})
    if not doc or not doc.get("is_active", True):
        raise HTTPException(status_code=401, detail="User inactive or not found")

    return CurrentUser(
        id=str(doc["_id"]),
        email=doc["email"],
        full_name=doc["full_name"],
        role=Role(doc["role"]),
        is_active=bool(doc.get("is_active", True)),
    )


async def get_current_user(
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> CurrentUser:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = authorization.split(" ", 1)[1].strip()
    return await get_user_from_access_token(token)


async def get_current_user_sse(
    access_token: Annotated[str | None, Query(alias="access_token")] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> CurrentUser:
    """For EventSource: browsers cannot set Authorization; allow token query param."""
    tok: str | None = None
    if authorization and authorization.lower().startswith("bearer "):
        tok = authorization.split(" ", 1)[1].strip()
    elif access_token:
        tok = access_token
    if not tok:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return await get_user_from_access_token(tok)


def require_roles(*roles: Role):
    async def _checker(user: Annotated[CurrentUser, Depends(get_current_user)]) -> CurrentUser:
        if user.role not in roles:
            raise HTTPException(status_code=403, detail="Insufficient permissions")
        return user

    return _checker


# ─── Combined auth: JWT user OR project token (Tier 2 #5) ─────────────────


class ProjectTokenPrincipal:
    """Auth principal returned when the request was authenticated with a
    project token rather than a JWT. Limits the request to the token's
    project scope.

    Mirrors the shape callers use for `CurrentUser` (id / role / email)
    so existing audit-log / scoping code keeps working without
    branching everywhere."""

    def __init__(self, *, project_id: str, token_id: str, name: str) -> None:
        self.id = f"project_token:{token_id}"
        self.email = f"project-token://{name}@{project_id}"
        self.full_name = f"CI token: {name}"
        self.role = Role.analyst
        self.is_active = True
        self.project_id = project_id
        self.token_id = token_id


async def get_user_or_project_token(
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> "CurrentUser | ProjectTokenPrincipal":
    """Accepts either a JWT user token or a `pt_…` project token.

    Routes using this dependency MUST also call ``enforce_project_scope``
    against the resolved scan/finding's project_id when the principal is
    a ``ProjectTokenPrincipal`` — otherwise a token minted for project A
    could read project B."""
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Not authenticated")
    token = authorization.split(" ", 1)[1].strip()
    if token.startswith("pt_"):
        # Local import keeps the auth module from depending on
        # project_tokens at import time (avoids a cycle).
        from app.project_tokens.service import verify_project_token_async

        doc = await verify_project_token_async(token)
        if not doc:
            raise HTTPException(status_code=401, detail="Invalid project token")
        return ProjectTokenPrincipal(
            project_id=str(doc["project_id"]),
            token_id=str(doc["_id"]),
            name=str(doc.get("name") or "ci"),
        )
    return await get_user_from_access_token(token)


def enforce_project_scope(
    principal: "CurrentUser | ProjectTokenPrincipal",
    project_id: str,
) -> None:
    """Project tokens are scoped to one project — calling code must
    invoke this against the resolved project_id of the target resource
    (scan, finding) before returning data. JWT users pass through
    unconditionally (their ``require_roles`` guard already filtered)."""
    if isinstance(principal, ProjectTokenPrincipal):
        if str(principal.project_id) != str(project_id):
            raise HTTPException(
                status_code=403,
                detail="Project token is not scoped to this project",
            )

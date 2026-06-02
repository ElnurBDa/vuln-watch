from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException

from app.auth.models import CurrentUser
from app.auth.models import Role, UserPublic
from app.auth.service import hash_password, user_doc_to_public
from app.database import get_database
from app.users.models import UserAdminPatchRequest, UserListResponse


def _oid(user_id: str) -> ObjectId:
    try:
        return ObjectId(user_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="User not found") from exc


async def list_users(skip: int, limit: int) -> UserListResponse:
    db = get_database()
    total = await db.users.count_documents({})
    cursor = db.users.find({}).sort("created_at", -1).skip(skip).limit(limit)
    items: list[UserPublic] = []
    async for doc in cursor:
        items.append(UserPublic.model_validate(user_doc_to_public(doc)))
    return UserListResponse(items=items, total=total, skip=skip, limit=limit)


async def admin_patch_user(actor: CurrentUser, user_id: str, body: UserAdminPatchRequest) -> UserPublic:
    patch = body.model_dump(exclude_unset=True)
    if not patch:
        raise HTTPException(status_code=400, detail="No fields to update")

    uid = _oid(user_id)
    db = get_database()
    doc = await db.users.find_one({"_id": uid})
    if not doc:
        raise HTTPException(status_code=404, detail="User not found")

    if str(doc["_id"]) == actor.id:
        if body.is_active is False:
            raise HTTPException(status_code=400, detail="You cannot deactivate your own account")
        if body.role is not None and body.role != Role.admin:
            raise HTTPException(status_code=400, detail="You cannot remove your own admin role")

    is_admin = doc.get("role") == Role.admin.value
    if body.is_active is False and is_admin:
        n_admins = await db.users.count_documents({"role": Role.admin.value, "is_active": True})
        if n_admins <= 1:
            raise HTTPException(status_code=400, detail="Cannot deactivate the last active admin")

    if (
        body.role is not None
        and is_admin
        and body.role != Role.admin
    ):
        n_admins = await db.users.count_documents({"role": Role.admin.value, "is_active": True})
        if n_admins <= 1:
            raise HTTPException(status_code=400, detail="Cannot change role of the last active admin")

    updates: dict[str, Any] = {}
    if body.full_name is not None:
        updates["full_name"] = body.full_name.strip()
    if body.role is not None:
        updates["role"] = body.role.value
    if body.is_active is not None:
        updates["is_active"] = body.is_active
    if body.password is not None:
        updates["hashed_password"] = hash_password(body.password)

    if updates:
        await db.users.update_one({"_id": uid}, {"$set": updates})

    out = await db.users.find_one({"_id": uid})
    if not out:
        raise HTTPException(status_code=404, detail="User not found")
    return UserPublic.model_validate(user_doc_to_public(out))

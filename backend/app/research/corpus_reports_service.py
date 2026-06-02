"""Mongo CRUD for the ``corpus_reports`` collection.

A report doc holds embedded base64-PNG figures (~1 MB total per report — well
under the 16 MB Mongo doc limit). The list endpoint strips the figures so the
overview stays small.
"""

from __future__ import annotations

from typing import Any

from bson import ObjectId
from bson.errors import InvalidId

from app.database import get_database

COLLECTION = "corpus_reports"


def _public(doc: dict[str, Any], *, include_figures: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": str(doc["_id"]),
        "name": doc.get("name") or "",
        "slug": doc.get("slug") or "",
        "description": doc.get("description"),
        "created_at": doc.get("created_at"),
        "created_by": doc.get("created_by"),
        "stats": doc.get("stats") or {},
    }
    if include_figures:
        out["figures"] = doc.get("figures") or []
        out["narrative_md"] = doc.get("narrative_md") or ""
    return out


async def list_reports(limit: int = 100) -> list[dict[str, Any]]:
    db = get_database()
    cursor = db[COLLECTION].find(
        {}, {"figures": 0, "narrative_md": 0}
    ).sort("created_at", -1).limit(limit)
    return [_public(doc) async for doc in cursor]


async def get_report(report_id: str) -> dict[str, Any] | None:
    try:
        oid = ObjectId(report_id)
    except InvalidId:
        return None
    db = get_database()
    doc = await db[COLLECTION].find_one({"_id": oid})
    if not doc:
        return None
    return _public(doc, include_figures=True)


async def save_report(doc: dict[str, Any]) -> str:
    db = get_database()
    res = await db[COLLECTION].insert_one(doc)
    return str(res.inserted_id)


async def delete_report(report_id: str) -> bool:
    try:
        oid = ObjectId(report_id)
    except InvalidId:
        return False
    db = get_database()
    res = await db[COLLECTION].delete_one({"_id": oid})
    return res.deleted_count == 1

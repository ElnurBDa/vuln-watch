"""SBOM diff between two scans of the same project (Tier 4 #16).

Surfaces three buckets — added / removed / upgraded components — so an
operator can answer "why did this finding suddenly appear?" without
opening the raw CycloneDX. Identity is by PURL where present; falls
back to (name, version) when a component lacks a PURL (e.g. some Trivy
backfill rows).

The diff is computed on demand from the `sbom_components` collection;
no new write paths.
"""
from __future__ import annotations

from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from fastapi import HTTPException
from pydantic import BaseModel

from app.database import get_database


class ComponentRef(BaseModel):
    name: str
    version: str | None
    purl: str | None
    language: str | None = None


class UpgradedComponent(BaseModel):
    name: str
    purl: str | None
    from_version: str | None
    to_version: str | None
    language: str | None = None


class SbomDiffOut(BaseModel):
    base_scan_id: str
    head_scan_id: str
    project_id: str
    base_total: int
    head_total: int
    added: list[ComponentRef]
    removed: list[ComponentRef]
    upgraded: list[UpgradedComponent]
    unchanged: int
    """Count of (name + version) pairs identical across both scans —
    surfaced as a number rather than a list to keep the payload bounded
    on big SBOMs."""


def _scan_oid(scan_id: str) -> ObjectId:
    try:
        return ObjectId(scan_id)
    except InvalidId as exc:
        raise HTTPException(status_code=404, detail="Scan not found") from exc


async def _scan_components_by_identity(
    db: Any, scan_id: ObjectId
) -> dict[str, dict[str, Any]]:
    """Map identity → component doc.

    Identity preference: PURL (when set), else `name@version`. PURL is
    the canonical CycloneDX identity, so two components with the same
    PURL are the same logical artefact even if name capitalisation
    differs."""
    out: dict[str, dict[str, Any]] = {}
    cursor = db.sbom_components.find(
        {"scan_id": scan_id},
        {
            "name": 1,
            "version": 1,
            "purl": 1,
            "language": 1,
        },
    )
    async for c in cursor:
        purl = (c.get("purl") or "").strip()
        if purl:
            ident = f"purl::{purl}"
        else:
            name = (c.get("name") or "").strip().lower()
            version = (c.get("version") or "").strip()
            ident = f"nv::{name}@{version}"
        # If the same PURL appears twice (rare; happens with Syft duplicates
        # the SBOM importer didn't catch), keep the first.
        out.setdefault(ident, c)
    return out


def _ref(c: dict[str, Any]) -> ComponentRef:
    return ComponentRef(
        name=str(c.get("name") or ""),
        version=str(c["version"]) if c.get("version") is not None else None,
        purl=str(c["purl"]) if c.get("purl") else None,
        language=str(c["language"]) if c.get("language") else None,
    )


def _purl_name(purl: str) -> str:
    """Strip the version off a PURL so `purl::pkg:npm/lodash@4.0.0` and
    `purl::pkg:npm/lodash@4.17.21` map to the same logical package and
    we can call them an upgrade rather than add+remove."""
    if "@" not in purl:
        return purl
    return purl.rsplit("@", 1)[0]


async def build_sbom_diff(base_scan_id: str, head_scan_id: str) -> SbomDiffOut:
    db = get_database()
    base_oid = _scan_oid(base_scan_id)
    head_oid = _scan_oid(head_scan_id)
    base_scan = await db.scans.find_one({"_id": base_oid}, {"project_id": 1})
    head_scan = await db.scans.find_one({"_id": head_oid}, {"project_id": 1})
    if not base_scan or not head_scan:
        raise HTTPException(status_code=404, detail="One or both scans not found")
    if base_scan.get("project_id") != head_scan.get("project_id"):
        raise HTTPException(
            status_code=400,
            detail="Cannot diff scans from different projects",
        )

    base_map = await _scan_components_by_identity(db, base_oid)
    head_map = await _scan_components_by_identity(db, head_oid)

    base_keys = set(base_map.keys())
    head_keys = set(head_map.keys())

    raw_added_keys = head_keys - base_keys
    raw_removed_keys = base_keys - head_keys
    common_keys = base_keys & head_keys

    # Detect upgrades: a name with the same PURL prefix in both raw_added
    # (head) and raw_removed (base) is an upgrade, not an add+remove.
    by_pkg_added: dict[str, str] = {}
    by_pkg_removed: dict[str, str] = {}
    for k in raw_added_keys:
        if k.startswith("purl::"):
            pkg = _purl_name(k.removeprefix("purl::"))
            by_pkg_added.setdefault(pkg, k)
    for k in raw_removed_keys:
        if k.startswith("purl::"):
            pkg = _purl_name(k.removeprefix("purl::"))
            by_pkg_removed.setdefault(pkg, k)

    upgraded_pkgs = set(by_pkg_added.keys()) & set(by_pkg_removed.keys())
    upgraded: list[UpgradedComponent] = []
    consumed_added: set[str] = set()
    consumed_removed: set[str] = set()
    for pkg in sorted(upgraded_pkgs):
        added_key = by_pkg_added[pkg]
        removed_key = by_pkg_removed[pkg]
        head_doc = head_map[added_key]
        base_doc = base_map[removed_key]
        upgraded.append(
            UpgradedComponent(
                name=str(head_doc.get("name") or base_doc.get("name") or ""),
                purl=pkg,
                from_version=str(base_doc["version"]) if base_doc.get("version") else None,
                to_version=str(head_doc["version"]) if head_doc.get("version") else None,
                language=str(head_doc["language"]) if head_doc.get("language") else None,
            )
        )
        consumed_added.add(added_key)
        consumed_removed.add(removed_key)

    added_keys = sorted(raw_added_keys - consumed_added)
    removed_keys = sorted(raw_removed_keys - consumed_removed)

    added = [_ref(head_map[k]) for k in added_keys]
    removed = [_ref(base_map[k]) for k in removed_keys]

    # `unchanged` = count of common keys whose version is identical.
    unchanged = sum(
        1
        for k in common_keys
        if (base_map[k].get("version") or "") == (head_map[k].get("version") or "")
    )

    return SbomDiffOut(
        base_scan_id=base_scan_id,
        head_scan_id=head_scan_id,
        project_id=str(base_scan.get("project_id") or ""),
        base_total=len(base_map),
        head_total=len(head_map),
        added=added,
        removed=removed,
        upgraded=upgraded,
        unchanged=unchanged,
    )

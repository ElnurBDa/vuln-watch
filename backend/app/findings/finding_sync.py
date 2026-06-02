"""Project-scoped finding deduplication: one master row per (project, vuln identity); rescan marks missing as remediated."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId


def _normalize_installed_version_for_dedupe(v: str | None) -> str:
    """Reduce Trivy noise (v1.2.3 vs 1.2.3) so rescans match the same logical finding."""
    if v is None:
        return ""
    s = str(v).strip().lower()
    if len(s) > 1 and s[0] == "v" and (s[1].isdigit() or s[1] == "."):
        s = s[1:]
    return s


def finding_dedupe_key(
    cve_id: str,
    package_name: str | None,
    affected_versions: str | None,
    component_id: ObjectId | None,
    *,
    analysis_scope: str = "trivy_fs",
    path_signature: str = "",
    kind: str = "vulnerability",
    rule_id: str | None = None,
) -> str:
    """Stable per-project identity. Legacy Trivy rows use scope trivy_fs and empty path (4-part key).

    Non-CVE kinds (Tier 1 #2 — misconfig / secret) have no `cve_id` /
    `package_name` / `affected_versions`, so their identity is
    `(kind, rule_id, path_signature)` instead. The same Terraform file
    flagged for the same Trivy rule on every rescan must collapse to one
    master finding so triage state survives.
    """
    k = (kind or "vulnerability").strip().lower() or "vulnerability"
    if k != "vulnerability":
        rid = (rule_id or "").strip()
        path = (path_signature or "").strip()[:240]
        return f"{k}\x1f{rid}\x1f{path}"[:512]
    cve = str(cve_id or "").strip()
    pkg = (package_name or "").strip().lower()
    ver = _normalize_installed_version_for_dedupe(affected_versions)
    cid = str(component_id) if component_id else ""
    base = f"{cve}\x1f{pkg}\x1f{ver}\x1f{cid}"
    scope = (analysis_scope or "trivy_fs").strip() or "trivy_fs"
    path = (path_signature or "").strip()[:240]
    if scope == "trivy_fs" and not path:
        return base[:512]
    return f"{base}\x1f{scope}\x1f{path}"[:512]


_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _sev_rank(s: str | None) -> int:
    return _SEVERITY_RANK.get(str(s or "").strip().lower(), -1)


_VER_SPLIT_RE = re.compile(r"[,\s]+")


def _numeric_version_key(v: str) -> tuple[int, ...]:
    """Crude semver-ish sort key. Returns a tuple of ints from digit runs.
    Non-numeric suffixes (-alpha, etc.) sort before numeric (pre-release < release)."""
    parts: list[int] = []
    for chunk in re.findall(r"\d+", v):
        try:
            parts.append(int(chunk))
        except ValueError:
            parts.append(0)
    # Pad to 6 so e.g. '1.2' < '1.2.0' doesn't matter; treat shorter as equal-stems.
    return tuple(parts[:6])


def _pick_max_fixed_version(candidates: list[str]) -> str | None:
    """From a set of comma-separated `fixed_version` strings, pick the SINGLE
    highest version. 'fixed_version' for a Trivy row can look like
    '3.1.1, 2.1.4, 1.16.6' (multiple patch branches); we pick the highest since
    that's the one that satisfies *every* CVE — bumping to a lower branch still
    leaves the other CVEs open. Returns None if no usable version found."""
    pool: list[str] = []
    for raw in candidates:
        if not raw:
            continue
        for tok in _VER_SPLIT_RE.split(str(raw).strip()):
            tok = tok.strip().strip(",")
            if tok and re.match(r"^[\^~>=<]*\d", tok):
                pool.append(tok.lstrip("^~>=<"))
    if not pool:
        return None
    pool.sort(key=_numeric_version_key)
    return pool[-1]


async def _compute_package_target_versions(
    db: Any, *, project_id: ObjectId, keys_this_scan: set[str]
) -> None:
    """For every package_name appearing in this scan's open findings, compute
    the MAX fixed_version across all CVEs on that package and write it back to
    each participating finding as `package_target_version` + `pr_lead_for_package`
    (True on exactly one finding per package — the highest-severity or
    lexicographically-first CVE). The PR tool and agent brief read these to
    collapse N same-package PRs into one that satisfies every CVE.
    """
    if not keys_this_scan:
        return
    cursor = db.findings.find(
        {
            "project_id": project_id,
            "dedupe_key": {"$in": list(keys_this_scan)},
            "status": "open",
        },
        {
            "cve_id": 1,
            "package_name": 1,
            "severity": 1,
            "fixed_version": 1,
        },
    )
    groups: dict[str, list[dict[str, Any]]] = {}
    async for d in cursor:
        pkg = (d.get("package_name") or "").strip().lower()
        if not pkg:
            continue
        groups.setdefault(pkg, []).append(d)

    for pkg, docs in groups.items():
        target = _pick_max_fixed_version([d.get("fixed_version") for d in docs])
        if target is None:
            # Nothing to compute; clear any stale fields.
            await db.findings.update_many(
                {"_id": {"$in": [d["_id"] for d in docs]}},
                {
                    "$unset": {
                        "package_target_version": "",
                        "pr_lead_for_package": "",
                        "package_covered_cves": "",
                    }
                },
            )
            continue
        # Lead = worst severity, tiebreak alphabetical CVE id.
        docs_sorted = sorted(
            docs,
            key=lambda d: (
                -_sev_rank(d.get("severity")),
                str(d.get("cve_id") or ""),
            ),
        )
        lead_id = docs_sorted[0]["_id"]
        covered = [str(d.get("cve_id") or "") for d in docs_sorted]
        for d in docs_sorted:
            await db.findings.update_one(
                {"_id": d["_id"]},
                {
                    "$set": {
                        "package_target_version": target,
                        "pr_lead_for_package": d["_id"] == lead_id,
                        "package_covered_cves": covered,
                    }
                },
            )


def _status_after_rescan(prev: dict[str, Any] | None) -> str:
    if not prev:
        return "open"
    st = str(prev.get("status", "open"))
    # If a PR has actually been merged for this finding, keep it remediated —
    # even if the scanner still reads old lockfiles (yarn.lock / bun.lockb) and
    # re-reports the CVE. Trivy's stale-lockfile detection shouldn't override
    # a real merge. If the vuln genuinely persists because the merge didn't
    # fully fix it, the user can re-trigger via the Re-open action.
    if prev.get("pr_merged") is True or prev.get("pr_auto_merged_at") is not None:
        return "remediated"
    if st == "remediated":
        return "open"
    # Preserve human triage on rescans while the vuln is still reported.
    if st in ("accepted", "false_positive", "resolved"):
        return st
    return "open"


async def _find_existing_finding_for_row(
    db: Any,
    *,
    project_id: ObjectId,
    dedupe_key: str,
    row: dict[str, Any],
) -> dict[str, Any] | None:
    """
    Prefer exact dedupe_key. If missing (e.g. older rows or Trivy drift), match same CVE + package
    in this project so we update the same document instead of creating duplicates.
    """
    prev = await db.findings.find_one({"project_id": project_id, "dedupe_key": dedupe_key})
    if prev:
        return prev
    cve = str(row.get("cve_id") or "").strip()
    pkg = (row.get("package_name") or "").strip()
    if not cve or not pkg:
        return None
    esc = re.escape(pkg)
    return await db.findings.find_one(
        {
            "project_id": project_id,
            "cve_id": cve,
            "package_name": {"$regex": f"^{esc}$", "$options": "i"},
        },
        sort=[("last_seen_at", -1)],
    )


def _normalize_pkg_for_consolidation(name: str | None) -> str:
    """Aggressive: lowercase + strip everything non-alphanumeric so
    'React-DOM', 'react_dom' and 'reactdom' all collapse."""
    s = (name or "").strip().lower()
    return "".join(ch for ch in s if ch.isalnum())


async def _consolidate_duplicate_findings(
    db: Any,
    *,
    project_id: ObjectId,
    now: datetime,
) -> int:
    """Collapse master findings that share (project, cve, package) into one
    canonical row. Catches legacy drift where component_id differed across scans.

    Picks the oldest `first_seen_at` as the keeper, merges triage fields
    (notes, PR, remediation, agent_summary) onto it, updates any `scan_findings`
    rows pointing at the losers so the UI still resolves them, and deletes losers.
    Returns the number of duplicate rows removed."""
    cursor = db.findings.find(
        {"project_id": project_id},
        {
            "_id": 1,
            "cve_id": 1,
            "package_name": 1,
            "kind": 1,
            "first_seen_at": 1,
            "status": 1,
            "notes": 1,
            "pr_url": 1,
            "pr_number": 1,
            "pr_head_sha": 1,
            "pr_ci_status": 1,
            "pr_auto_merged_at": 1,
            "pr_merge_commit_sha": 1,
            "agent_summary": 1,
            "remediation_suggestion": 1,
            "assigned_to": 1,
            "reachability": 1,
            "severity": 1,
            "cvss_score": 1,
        },
    )
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    async for d in cursor:
        # Tier 1 #2: only collapse vulnerability findings here. Misconfigs
        # and secrets dedupe via (kind, rule_id, file_path, start_line) at
        # write time — running them through the (cve, package) heuristic
        # would silently merge unrelated rules.
        if (d.get("kind") or "vulnerability") != "vulnerability":
            continue
        cve = (d.get("cve_id") or "").strip()
        if not cve:
            continue
        key = (cve, _normalize_pkg_for_consolidation(d.get("package_name")))
        if not key[1]:
            continue
        groups.setdefault(key, []).append(d)

    removed = 0
    for (_cve, _pkg), docs in groups.items():
        if len(docs) < 2:
            continue

        def _sort_key(d: dict[str, Any]) -> tuple[int, Any]:
            fs = d.get("first_seen_at")
            return (0 if isinstance(fs, datetime) else 1, fs or d["_id"])

        docs.sort(key=_sort_key)
        keeper = docs[0]
        losers = docs[1:]

        set_doc: dict[str, Any] = {"updated_at": now}
        if not keeper.get("agent_summary"):
            for cand in losers:
                if cand.get("agent_summary"):
                    set_doc["agent_summary"] = cand["agent_summary"]
                    break
        if not keeper.get("remediation_suggestion"):
            for cand in losers:
                if cand.get("remediation_suggestion"):
                    set_doc["remediation_suggestion"] = cand["remediation_suggestion"]
                    break
        if not keeper.get("pr_url"):
            for cand in losers:
                if cand.get("pr_url"):
                    for fld in (
                        "pr_url",
                        "pr_number",
                        "pr_head_sha",
                        "pr_ci_status",
                        "pr_auto_merged_at",
                        "pr_merge_commit_sha",
                    ):
                        if cand.get(fld) is not None:
                            set_doc[fld] = cand[fld]
                    break
        if not keeper.get("assigned_to"):
            for cand in losers:
                if cand.get("assigned_to") is not None:
                    set_doc["assigned_to"] = cand["assigned_to"]
                    break
        if (keeper.get("reachability") in (None, "", "unknown")):
            for cand in losers:
                r = cand.get("reachability")
                if r in ("reachable", "unreachable"):
                    set_doc["reachability"] = r
                    break
        # Worst severity wins across the collision set.
        rank_keeper = _sev_rank(keeper.get("severity"))
        for cand in losers:
            rk = _sev_rank(cand.get("severity"))
            if rk > rank_keeper:
                set_doc["severity"] = cand.get("severity")
                if cand.get("cvss_score") is not None:
                    set_doc["cvss_score"] = cand["cvss_score"]
                rank_keeper = rk
        # Union of notes (dedup by (author_id, created_at, text)).
        combined_notes: list[dict[str, Any]] = list(keeper.get("notes") or [])
        for cand in losers:
            for n in cand.get("notes") or []:
                if isinstance(n, dict) and n not in combined_notes:
                    combined_notes.append(n)
        if combined_notes != (keeper.get("notes") or []):
            set_doc["notes"] = combined_notes

        if len(set_doc) > 1:
            await db.findings.update_one({"_id": keeper["_id"]}, {"$set": set_doc})
        loser_ids = [d["_id"] for d in losers]
        if loser_ids:
            await db.scan_findings.update_many(
                {"master_finding_id": {"$in": loser_ids}},
                {"$set": {"master_finding_id": keeper["_id"]}},
            )
            # Re-pointing creates duplicates where (scan_id, keeper) now has
            # multiple rows — one from the original keeper and one per loser.
            # Collapse to a single row per (scan_id, master_finding_id) so the
            # per-scan findings list stops double-counting.
            dup_pipeline = [
                {"$match": {"master_finding_id": keeper["_id"]}},
                {
                    "$group": {
                        "_id": {"scan_id": "$scan_id", "master_finding_id": "$master_finding_id"},
                        "ids": {"$push": "$_id"},
                        "count": {"$sum": 1},
                    }
                },
                {"$match": {"count": {"$gt": 1}}},
            ]
            dup_ids_to_drop: list[Any] = []
            async for g in db.scan_findings.aggregate(dup_pipeline):
                ids = g.get("ids") or []
                # keep the first, drop the rest
                dup_ids_to_drop.extend(ids[1:])
            if dup_ids_to_drop:
                await db.scan_findings.delete_many({"_id": {"$in": dup_ids_to_drop}})
            res = await db.findings.delete_many({"_id": {"$in": loser_ids}})
            removed += int(getattr(res, "deleted_count", 0) or 0)

    return removed


async def sync_findings_for_scan(
    db: Any,
    *,
    project_id: ObjectId,
    scan_id: ObjectId,
    trivy_rows: list[dict[str, Any]],
    now: datetime | None = None,
) -> int:
    """
    Upsert master `findings` by (project_id, dedupe_key), append per-scan rows to `scan_findings`,
    mark open findings missing from this Trivy output as `remediated`.
    Preserves triage fields (agent_summary, notes, PR, assignment) on existing docs.

    Each project has its own dedupe namespace (`project_id` in the query). The same CVE can exist
    independently on multiple projects — there is no cross-project shared finding row.
    """
    now = now or datetime.now(timezone.utc)
    await db.scan_findings.delete_many({"scan_id": scan_id})

    keys_this_scan: set[str] = set()

    for row in trivy_rows:
        dk = finding_dedupe_key(
            str(row.get("cve_id") or ""),
            row.get("package_name"),
            row.get("affected_versions"),
            row.get("component_id"),
            analysis_scope=str(row.get("analysis_scope") or "trivy_fs"),
            path_signature=str(row.get("path_signature") or ""),
            kind=str(row.get("kind") or "vulnerability"),
            rule_id=row.get("rule_id"),
        )
        prev = await _find_existing_finding_for_row(
            db, project_id=project_id, dedupe_key=dk, row=row
        )
        new_status = _status_after_rescan(prev)

        # Reachability precedence (FR-06):
        #   1. fresh analyzer result on this scan, if not "unknown" (authoritative)
        #   2. previously stored value (preserves agent annotations on rescans
        #      where the analyzer happened to be skipped or returned "unknown")
        #   3. "unknown" otherwise
        row_reach = (row.get("reachability") or "").strip().lower() or "unknown"
        if row_reach != "unknown":
            reach = row_reach
        elif prev and prev.get("reachability") not in (None, "", "unknown"):
            reach = prev.get("reachability")
        else:
            reach = "unknown"

        set_doc: dict[str, Any] = {
            "project_id": project_id,
            "dedupe_key": dk,
            "scan_id": scan_id,
            "last_seen_scan_id": scan_id,
            "last_seen_at": now,
            "updated_at": now,
            "cve_id": row.get("cve_id"),
            "package_name": row.get("package_name"),
            "severity": row.get("severity"),
            "cvss_score": row.get("cvss_score"),
            "description": row.get("description"),
            "affected_versions": row.get("affected_versions"),
            "fixed_version": row.get("fixed_version"),
            "component_id": row.get("component_id"),
            "status": new_status,
            "reachability": reach,
            "analysis_scope": row.get("analysis_scope") or "trivy_fs",
            "dependency_depth": row.get("dependency_depth"),
            "dependency_chain": row.get("dependency_chain"),
            "finding_source": row.get("finding_source") or "trivy_fs",
            # Tier 1 #2: misconfig / secret findings have no CVE / package
            # — these fields carry their identity instead.
            "kind": row.get("kind") or "vulnerability",
            "rule_id": row.get("rule_id"),
            "title": row.get("title"),
            "resolution": row.get("resolution"),
            "file_path": row.get("file_path"),
            "start_line": row.get("start_line"),
            "end_line": row.get("end_line"),
            # FR-04 vendor advisory cross-reference (set only if enrichment ran).
            "ghsa_id": row.get("ghsa_id"),
            "vendor_advisory_url": row.get("vendor_advisory_url"),
            # Tier 1 #1: EPSS + CISA KEV + composite risk score. Written by
            # `scan_tools.risk.enrich_with_risk_score` upstream; left absent
            # if that stage was skipped (caches empty / errors out).
            "epss_score": row.get("epss_score"),
            "epss_percentile": row.get("epss_percentile"),
            "kev": bool(row.get("kev")) if row.get("kev") is not None else None,
            "kev_date_added": row.get("kev_date_added"),
            "risk_score": row.get("risk_score"),
            "risk_score_breakdown": row.get("risk_score_breakdown"),
            "risk_scored_at": row.get("risk_scored_at"),
        }

        if new_status == "open" and prev and prev.get("status") == "remediated":
            set_doc["remediated_at"] = None

        if prev:
            if prev.get("pr_url"):
                set_doc["pr_url"] = prev.get("pr_url")
                set_doc["pr_number"] = prev.get("pr_number")
            # preserve triage unless we're re-opening from remediated (still keep text)
            for k in (
                "notes",
                "agent_summary",
                "remediation_suggestion",
                "assigned_to",
                "exploit_maturity",
            ):
                if k in prev and prev[k] is not None:
                    set_doc[k] = prev[k]
            # When multiple nested-OSV rows share the same (CVE, package) but differ in
            # dependency depth, the fallback dedupe match collapses them to one master
            # finding. Without this guard the *last* iterated row's severity wins,
            # which silently downgrades critical/high to medium. Always prefer the
            # worst severity (and the matching CVSS) across collisions.
            if _sev_rank(prev.get("severity")) > _sev_rank(set_doc.get("severity")):
                set_doc["severity"] = prev["severity"]
                if prev.get("cvss_score") is not None:
                    set_doc["cvss_score"] = prev["cvss_score"]
                # The risk_score / breakdown were computed upstream from
                # the now-overridden lower severity — they no longer
                # match. Prefer the prev row's risk_score (which was
                # consistent with the higher severity) so the user-
                # facing score doesn't silently drift downward.
                if prev.get("risk_score") is not None:
                    set_doc["risk_score"] = prev["risk_score"]
                if prev.get("risk_score_breakdown") is not None:
                    set_doc["risk_score_breakdown"] = prev["risk_score_breakdown"]
                if prev.get("risk_scored_at") is not None:
                    set_doc["risk_scored_at"] = prev["risk_scored_at"]
        else:
            set_doc.setdefault("reachability", "unknown")

        # Pipeline upsert avoids MongoDB path conflicts: `$set` + `$setOnInsert` must not
        # touch the same field (e.g. `notes`) when inserting — preserved triage can put `notes`
        # in `$set` while defaults also lived in `$setOnInsert`.
        update_pipeline: list[dict[str, Any]] = [
            {"$set": set_doc},
            {
                "$set": {
                    "first_seen_at": {"$ifNull": ["$first_seen_at", now]},
                    "introduced_in_scan_id": {
                        "$ifNull": ["$introduced_in_scan_id", scan_id]
                    },
                    "created_at": {"$ifNull": ["$created_at", now]},
                    "notes": {"$ifNull": ["$notes", []]},
                    "pr_url": {"$ifNull": ["$pr_url", None]},
                    "pr_number": {"$ifNull": ["$pr_number", None]},
                    "assigned_to": {"$ifNull": ["$assigned_to", None]},
                    "agent_summary": {"$ifNull": ["$agent_summary", None]},
                    "remediation_suggestion": {
                        "$ifNull": ["$remediation_suggestion", None]
                    },
                    "exploit_maturity": {"$ifNull": ["$exploit_maturity", None]},
                    "remediated_at": {"$ifNull": ["$remediated_at", None]},
                }
            },
        ]

        filt: dict[str, Any] = (
            {"_id": prev["_id"]} if prev is not None else {"project_id": project_id, "dedupe_key": dk}
        )
        await db.findings.update_one(
            filt,
            update_pipeline,
            upsert=prev is None,
        )

        master = await db.findings.find_one({"project_id": project_id, "dedupe_key": dk})
        if not master:
            continue
        keys_this_scan.add(dk)
        # Idempotent per (scan_id, master_finding_id): when the fallback match
        # collapses multiple Trivy rows (same CVE+package with drift in
        # component_id / path_signature) onto one master, we only want one
        # scan_findings row per master — otherwise the per-scan findings list
        # double-counts.
        await db.scan_findings.update_one(
            {"scan_id": scan_id, "master_finding_id": master["_id"]},
            {
                "$set": {
                    "scan_id": scan_id,
                    "project_id": project_id,
                    "dedupe_key": dk,
                    "master_finding_id": master["_id"],
                    "cve_id": row.get("cve_id"),
                    "severity": row.get("severity"),
                    "cvss_score": row.get("cvss_score"),
                    "package_name": row.get("package_name"),
                    "status_at_scan": str(master.get("status", "open")),
                }
            },
            upsert=True,
        )

    key_list = list(keys_this_scan)
    remediated_filter: dict[str, Any] = {
        "project_id": project_id,
        "status": "open",
        "dedupe_key": {"$exists": True},
    }
    if key_list:
        remediated_filter["dedupe_key"] = {"$nin": key_list}

    await db.findings.update_many(
        remediated_filter,
        {"$set": {"status": "remediated", "remediated_at": now, "updated_at": now}},
    )

    # Hardening pass: collapse same (project, cve, normalized-package) into one master.
    # Catches duplicates produced when component_id drifts across scans or when
    # Trivy emits the same logical vuln with slightly different affected_versions.
    await _consolidate_duplicate_findings(db, project_id=project_id, now=now)

    # Same-package PR consolidation: when multiple CVEs hit one package, compute
    # the max fixed_version once and mark a single lead so the remediation agent
    # opens ONE PR covering every CVE — instead of N competing PRs on the same
    # package.json line.
    await _compute_package_target_versions(
        db, project_id=project_id, keys_this_scan=keys_this_scan
    )

    return len(keys_this_scan)

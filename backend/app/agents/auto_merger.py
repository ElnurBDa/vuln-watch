"""Auto-merge agent cron — sweeps every project with `auto_merge_agent_enabled=true`
and attempts to merge each open VulnWatch remediation PR.

Distinct from the three-flag CI-gate auto-merge in `ci_gate.pr_ci_wait_job`:

  - CI-gate auto-merge requires the per-scan pipeline flag + project.auto_merge_enabled
    + the infra kill-switch, and only fires once when CI goes green for that scan's PRs.
  - This agent runs on a cron, toggled per-project, and retries until every
    outstanding VulnWatch PR is merged (or closed externally). It still respects
    the infra kill-switch (`PR_AUTO_MERGE_GLOBALLY_ENABLED`) and only merges when
    GitHub reports the PR mergeable.

Semantics:

  - Ignores findings whose PR is already merged or closed (handled by pr_state_sweep).
  - Skips a PR whose `pr_ci_status` is `failure` — never merge a red PR.
  - Treats CI `unknown` / no CI as mergeable (same as CI-gate does for empty checks).
  - Records audit events `finding.auto_merge_agent_merged` / `_skipped` / `_failed`.

Disables itself for a project when no open VulnWatch PRs remain (cosmetic log only;
the toggle stays on so future scans' PRs still get merged automatically)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any

from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorClient  # noqa: F401 — re-exported for tests

from app.agents.ci_gate import (
    _apply_pr_state_update,
    _attempt_merge_with_guards,
    _decrypt_project_token_sync,
    _fetch_ci_state_sync,
    _fetch_pr_state_sync,
    _merge_pr_sync,  # noqa: F401 — re-exported / used by tests
    _parse_owner_repo,
    _record_audit,
    _append_github_note_async,
)
from app.config import get_settings
from app.db_per_actor import get_motor_db


def _close_pr_sync(
    token: str, owner: str, repo_name: str, pr_number: int, note: str
) -> tuple[bool, str]:
    """Close a PR with a comment. Used for self-healing when main has moved
    beyond the PR's base and a real 3-way conflict exists — closing lets the
    next scan re-open a fresh PR against current main."""
    try:
        from github import Github, GithubException
    except Exception as exc:  # noqa: BLE001
        return False, f"PyGithub unavailable: {exc!s}"
    try:
        g = Github(token, timeout=int(get_settings().github_pygithub_timeout))
        repo = g.get_repo(f"{owner}/{repo_name}")
        pr = repo.get_pull(int(pr_number))
        if pr.state != "open":
            return False, f"PR already {pr.state}"
        try:
            pr.create_issue_comment(note)
        except Exception:
            pass  # comment is best-effort; still close
        pr.edit(state="closed")
        return True, "closed"
    except GithubException as exc:  # type: ignore[attr-defined]
        data = getattr(exc, "data", None) or {}
        msg = str(data.get("message") or exc)
        return False, f"close failed: {msg}"[:400]
    except Exception as exc:  # noqa: BLE001
        return False, f"close error: {exc!s}"[:400]


def _update_branch_sync(
    token: str, owner: str, repo_name: str, pr_number: int
) -> tuple[bool, str]:
    """PUT /repos/:o/:r/pulls/:n/update-branch — merges base into the PR branch.

    GitHub often marks a PR `mergeable_state=dirty` immediately after a peer PR
    on the same file merges, because GitHub hasn't re-run its mergeability
    check yet. Update-branch forces a rebase-like merge of main INTO the PR
    branch, which both (a) proves no real conflict exists and (b) makes the PR
    mergeable again on the next API call. Returns (ok, message)."""
    try:
        from github import Github, GithubException
    except Exception as exc:  # noqa: BLE001
        return False, f"PyGithub unavailable: {exc!s}"
    try:
        g = Github(token, timeout=int(get_settings().github_pygithub_timeout))
        repo = g.get_repo(f"{owner}/{repo_name}")
        pr = repo.get_pull(int(pr_number))
        if pr.merged or pr.state != "open":
            return False, f"PR not in open state ({pr.state})"
        ok = pr.update_branch()
        return bool(ok), "update-branch requested" if ok else "update-branch returned False"
    except GithubException as exc:  # type: ignore[attr-defined]
        data = getattr(exc, "data", None) or {}
        msg = str(data.get("message") or exc)
        return False, f"update-branch failed: {msg}"[:400]
    except Exception as exc:  # noqa: BLE001
        return False, f"update-branch error: {exc!s}"[:400]


async def _merge_one(
    db: Any,
    *,
    finding: dict[str, Any],
    owner: str,
    repo_name: str,
    token: str,
    merge_method: str,
    timeout: int,
    require_ci_success: bool = False,
    enable_update_branch_fallback: bool = True,
) -> str:
    """Returns one of: merged | skipped_red | skipped_closed | skipped_merged |
    skipped_no_ci | merge_failed | updated_state_only."""
    fid: ObjectId = finding["_id"]
    pr_url = finding.get("pr_url")
    pr_number = finding.get("pr_number")
    head_sha = (finding.get("pr_head_sha") or "").strip()
    if not pr_number or not pr_url:
        return "skipped_closed"

    # Refresh authoritative state first — if the PR is already merged / closed
    # just persist that and bail.
    state_info = await asyncio.to_thread(
        _fetch_pr_state_sync, token, owner, repo_name, int(pr_number)
    )
    if state_info is not None:
        outcome = await _apply_pr_state_update(
            db, fid=fid, state_info=state_info, pr_url=pr_url
        )
        if state_info.get("merged"):
            return "skipped_merged"
        if (state_info.get("state") or "").lower() == "closed":
            return "skipped_closed"
        del outcome  # only care about early-exit above

    # CI gate: never merge a red PR. Unknown / neutral / empty → allow (GitHub
    # still enforces branch protection if configured).
    if head_sha:
        ci_state, _checks = await asyncio.to_thread(
            _fetch_ci_state_sync, token, owner, repo_name, head_sha, timeout=timeout
        )
        if ci_state == "failure":
            await _append_github_note_async(
                db,
                fid,
                f"Auto-merge agent skipped — CI failure on {pr_url}. Fix the build first.",
            )
            await _record_audit(
                db,
                action="finding.auto_merge_agent_skipped",
                finding_id=str(fid),
                decision="ci_failure",
                details={"pr_url": pr_url},
            )
            return "skipped_red"
        # Stricter policy: require an explicit CI success, not just non-failure.
        if require_ci_success and ci_state != "success":
            await _append_github_note_async(
                db,
                fid,
                f"Auto-merge agent skipped — require_ci_success is on and CI state is '{ci_state}'. "
                f"Merge will wait until CI reports success on {pr_url}.",
            )
            await _record_audit(
                db,
                action="finding.auto_merge_agent_skipped",
                finding_id=str(fid),
                decision="ci_not_success",
                details={"pr_url": pr_url, "ci_state": ci_state},
            )
            return "skipped_no_ci"

    status, msg, merge_sha = await asyncio.to_thread(
        _attempt_merge_with_guards,
        token,
        owner,
        repo_name,
        int(pr_number),
        merge_method,
    )

    # Dry-run / blocked exit early — same audit story as the CI-gate path.
    if status == "dry_run":
        await _append_github_note_async(db, fid, msg)
        await _record_audit(
            db,
            action="finding.auto_merge_agent_dry_run",
            finding_id=str(fid),
            decision="dry_run",
            details={"pr_url": pr_url, "would_merge_msg": msg},
        )
        return "dry_run"
    if status == "blocked":
        await _append_github_note_async(
            db, fid, f"Auto-merge agent blocked by safety rail: {msg}"
        )
        await _record_audit(
            db,
            action="finding.auto_merge_agent_blocked",
            finding_id=str(fid),
            decision="blocked_by_guard",
            details={"pr_url": pr_url, "reason": msg},
        )
        return "blocked_by_guard"

    ok = status == "merged"
    conflict_recovered = False
    closed_for_conflict = False
    is_dirty = "dirty" in msg.lower() or "behind" in msg.lower() or "not mergeable" in msg.lower()
    if not ok and is_dirty and enable_update_branch_fallback:
        # Step 1: try update-branch (merges main INTO PR branch). Succeeds if
        # the dirty flag was just GitHub's eventual-consistency lag.
        ub_ok, ub_msg = await asyncio.to_thread(
            _update_branch_sync, token, owner, repo_name, int(pr_number)
        )
        if ub_ok:
            await _append_github_note_async(
                db, fid, f"Auto-merge agent: update-branch ok on PR #{pr_number} ({ub_msg}).",
            )
            await asyncio.sleep(5)
            # Retry through the guards too — a stale dirty flag mustn't be a
            # back door past branch protection.
            status, msg, merge_sha = await asyncio.to_thread(
                _attempt_merge_with_guards,
                token,
                owner,
                repo_name,
                int(pr_number),
                merge_method,
            )
            ok = status == "merged"
            conflict_recovered = ok
        else:
            # Step 2: real 3-way conflict. Close the stale PR with a note and
            # clear PR fields on the finding so the NEXT scan's crew opens a
            # fresh PR against current main. Self-healing without spam loops.
            c_ok, c_msg = await asyncio.to_thread(
                _close_pr_sync,
                token,
                owner,
                repo_name,
                int(pr_number),
                (
                    f"Closed by VulnWatch auto-merger. Main moved past this PR's base and "
                    f"GitHub's update-branch returned `{ub_msg}`, indicating a real merge "
                    "conflict. A fresh PR against current main will open on the next scan."
                ),
            )
            if c_ok:
                now = datetime.now(timezone.utc)
                await db.findings.update_one(
                    {"_id": fid},
                    {
                        "$set": {
                            "pr_state": "closed",
                            "pr_closed_at": now,
                            "pr_closed_without_merge": True,
                            "pr_state_checked_at": now,
                            "updated_at": now,
                            # Clear so the next crew run will reopen.
                            "pr_url": None,
                            "pr_number": None,
                            "pr_head_sha": None,
                            "pr_ci_status": None,
                            "pr_ci_status_at": None,
                        }
                    },
                )
                await _append_github_note_async(
                    db,
                    fid,
                    f"Auto-merge agent closed PR #{pr_number} (real conflict with current main). "
                    "Next scan will regenerate the PR.",
                )
                await _record_audit(
                    db,
                    action="finding.auto_merge_agent_closed_conflict",
                    finding_id=str(fid),
                    decision="closed_for_conflict",
                    details={"pr_url": pr_url, "update_branch_result": ub_msg},
                )
                closed_for_conflict = True
    now = datetime.now(timezone.utc)
    if ok:
        await db.findings.update_one(
            {"_id": fid},
            {
                "$set": {
                    "pr_merge_commit_sha": merge_sha,
                    "pr_auto_merged_at": now,
                    "pr_merged": True,
                    "pr_merged_at": now,
                    "pr_state": "closed",
                    "pr_state_checked_at": now,
                    "status": "remediated",
                    "updated_at": now,
                }
            },
        )
        # Consolidation follow-through: when the lead PR merges, every co-located
        # CVE on the same package is also fixed by that single bump. Flip those
        # siblings to remediated so triage mirrors reality, and drop a note
        # pointing at the consolidated PR.
        sibling_count = 0
        if finding.get("pr_lead_for_package") and finding.get("package_name"):
            sibling_cursor = db.findings.find(
                {
                    "project_id": finding.get("project_id"),
                    "package_name": finding.get("package_name"),
                    "_id": {"$ne": fid},
                    "status": {"$ne": "remediated"},
                }
            )
            async for sib in sibling_cursor:
                sid = sib["_id"]
                await db.findings.update_one(
                    {"_id": sid},
                    {
                        "$set": {
                            "status": "remediated",
                            "remediated_at": now,
                            "updated_at": now,
                        }
                    },
                )
                await _append_github_note_async(
                    db,
                    sid,
                    f"Marked remediated — covered by consolidated PR #{pr_number} "
                    f"(package {finding.get('package_name')} bumped to "
                    f"{finding.get('package_target_version') or 'fixed version'}).",
                )
                sibling_count += 1
        suffix = " [after update-branch]" if conflict_recovered else ""
        sib_suffix = (
            f" + {sibling_count} sibling CVE(s) auto-remediated"
            if sibling_count
            else ""
        )
        await _append_github_note_async(
            db,
            fid,
            f"Auto-merge agent merged PR #{pr_number} ({msg}){suffix}{sib_suffix}.",
        )
        await _record_audit(
            db,
            action="finding.auto_merge_agent_merged",
            finding_id=str(fid),
            decision="merged",
            details={
                "pr_url": pr_url,
                "merge_sha": merge_sha,
                "conflict_recovered": conflict_recovered,
                "siblings_remediated": sibling_count,
            },
        )
        return "merged"
    if closed_for_conflict:
        return "conflict_closed"
    await _append_github_note_async(
        db, fid, f"Auto-merge agent attempt failed: {msg}"
    )
    await _record_audit(
        db,
        action="finding.auto_merge_agent_failed",
        finding_id=str(fid),
        decision="failed",
        details={"pr_url": pr_url, "reason": msg},
    )
    return "merge_failed"


async def auto_merge_agent_sweep(ctx: object) -> None:
    """Cron entry point. Iterates projects with the toggle on and merges what it can.

    Refuses to run when the infra kill-switch `PR_AUTO_MERGE_GLOBALLY_ENABLED` is
    off — even with every project flag set, no destructive GitHub action happens.
    Runtime knobs (merge method, max PRs, require_ci_success, update-branch
    fallback) come from the `automation_settings` Mongo doc."""
    del ctx
    s = get_settings()
    if not s.pr_auto_merge_globally_enabled:
        return

    db = get_motor_db("ci_gate")
    summary: dict[str, int] = {}
    try:
        # Load runtime automation config (falls back to defaults).
        from app.automation_settings.service import AUTOMATION_DOC_ID
        from app.automation_settings.models import AutomationConfig

        auto_doc = await db.automation_settings.find_one({"_id": AUTOMATION_DOC_ID})
        auto_cfg = AutomationConfig(
            **(((auto_doc or {}).get("data") or {}))
        )
        cutoff = datetime.now(timezone.utc) - timedelta(days=60)
        async for project in db.projects.find({"auto_merge_agent_enabled": True}):
            slug = _parse_owner_repo(project)
            if not slug:
                continue
            owner, repo_name = slug
            token = _decrypt_project_token_sync(
                project.get("github_token_enc"), s.fernet_key
            ) or (s.github_app_token or "").strip()
            if not token:
                continue

            cursor = db.findings.find(
                {
                    "project_id": project["_id"],
                    "pr_url": {"$ne": None, "$exists": True},
                    "pr_number": {"$ne": None, "$exists": True},
                    "pr_merged": {"$ne": True},
                    "pr_auto_merged_at": None,
                    "$or": [
                        {"pr_state": {"$ne": "closed"}},
                        {"pr_state": {"$exists": False}},
                    ],
                    "$and": [
                        {
                            "$or": [
                                {"updated_at": {"$gte": cutoff}},
                                {"pr_triggered_at": {"$gte": cutoff}},
                            ]
                        }
                    ],
                }
            ).limit(auto_cfg.max_prs_per_sweep)

            count = 0
            async for finding in cursor:
                outcome = await _merge_one(
                    db,
                    finding=finding,
                    owner=owner,
                    repo_name=repo_name,
                    token=token,
                    merge_method=auto_cfg.merge_method,
                    timeout=int(s.github_pygithub_timeout),
                    require_ci_success=auto_cfg.require_ci_success,
                    enable_update_branch_fallback=auto_cfg.enable_update_branch_fallback,
                )
                summary[outcome] = summary.get(outcome, 0) + 1
                count += 1
            if count:
                print(
                    f"[auto-merge-agent] project={project.get('name') or project['_id']} "
                    f"processed {count} PR(s)"
                )
        if summary:
            print(f"[auto-merge-agent] sweep summary: {summary}")
    finally:
        # Connection cached in db_per_actor; no per-tick close.
        pass


__all__ = ["auto_merge_agent_sweep"]

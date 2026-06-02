"""PR CI validation + opt-in auto-merge (FR-09).

Lifecycle for a single remediation PR:

  1. `_open_remediation_pr` creates the PR, writes `pr_head_sha` on the finding,
     sets `pr_ci_status='pending'`.
  2. If the scan's pipeline has `crew_pr_wait_for_ci=True`, `_enqueue_ci_wait`
     (in `agents/tools/github_tool.py`) queues the first tick of `pr_ci_wait_job`.
  3. Each tick:
       - calls GitHub `get_combined_status` + `get_check_runs` for `pr_head_sha`
       - reduces to one of: pending / success / failure / neutral
       - records the reduced state + per-check list on the finding
       - if terminal (success / failure / neutral): audit + stop OR merge
       - if still pending and deadline not hit: re-enqueue with exponential backoff
       - if deadline hit: mark `timeout`, audit, stop
  4. Auto-merge gate (all three must be true):
       - `settings.pr_auto_merge_globally_enabled`  (infra-level opt-in)
       - `project.auto_merge_enabled`               (per-project opt-in)
       - `pipeline.crew_pr_auto_merge_when_green`   (per-scan opt-in)
     Plus: CI terminal state is `success` *and* GitHub allows the merge
     (branch protection enforces reviewer-count separately on GitHub's side).

If any precondition fails, we never call `.merge()` — we just record the CI
result. Audit events are emitted for `ci_success`, `ci_failure`, `ci_timeout`,
`auto_merged`, and `auto_merge_blocked` (with a reason).
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from motor.motor_asyncio import AsyncIOMotorClient  # noqa: F401 — re-exported for tests
from pymongo import MongoClient

from app.db_per_actor import get_motor_db

from app.config import Settings, get_settings

# Reduction order matters — `failure` beats `pending` beats `success` for a
# combined verdict across all checks/statuses.
_CONCLUSION_MAP = {
    "success": "success",
    "neutral": "neutral",
    "skipped": "neutral",
    "failure": "failure",
    "timed_out": "failure",
    "cancelled": "failure",
    "action_required": "failure",
    "stale": "pending",
}


def _fold_state(states: list[str]) -> str:
    """Reduce a list of per-check states to a single overall state."""
    if not states:
        return "pending"
    if any(s == "failure" for s in states):
        return "failure"
    if any(s == "pending" for s in states):
        return "pending"
    if all(s == "neutral" for s in states):
        return "neutral"
    return "success"


def _fetch_ci_state_sync(
    token: str, owner: str, repo_name: str, head_sha: str, *, timeout: int
) -> tuple[str, list[dict[str, Any]]]:
    """Returns (overall_state, per_check_rows). Best-effort — on API error returns
    ('unknown', [])."""
    try:
        from github import Github
    except Exception:
        return "unknown", []

    try:
        g = Github(token, timeout=timeout)
        repo = g.get_repo(f"{owner}/{repo_name}")
        commit = repo.get_commit(head_sha)
    except Exception:
        return "unknown", []

    per_checks: list[dict[str, Any]] = []
    states: list[str] = []

    try:
        combined = commit.get_combined_status()
        cstate = (combined.state or "").lower()
        if cstate == "pending":
            states.append("pending")
        elif cstate == "success":
            states.append("success")
        elif cstate == "failure" or cstate == "error":
            states.append("failure")
        for st in combined.statuses or []:
            per_checks.append(
                {
                    "name": st.context or "status",
                    "status": "completed",
                    "conclusion": (st.state or "").lower(),
                    "url": st.target_url or None,
                    "type": "status",
                }
            )
    except Exception:
        pass

    try:
        runs = commit.get_check_runs()
        for r in runs:
            status = (r.status or "").lower()  # queued | in_progress | completed
            conclusion = (r.conclusion or "").lower() if r.conclusion else ""
            if status != "completed":
                states.append("pending")
            else:
                mapped = _CONCLUSION_MAP.get(conclusion, "pending")
                states.append(mapped)
            per_checks.append(
                {
                    "name": r.name,
                    "status": status,
                    "conclusion": conclusion or None,
                    "url": r.html_url,
                    "type": "check_run",
                }
            )
    except Exception:
        pass

    if not per_checks:
        # No CI configured on the repo — treat as neutral so the flow can still
        # complete (without an auto-merge since the gate requires success).
        return "neutral", []

    return _fold_state(states), per_checks


def _merge_pr_sync(
    token: str, owner: str, repo_name: str, pr_number: int, method: str
) -> tuple[bool, str, str | None]:
    """Call `pr.merge(...)`. Returns (ok, message, merge_commit_sha).

    This is the LOW-LEVEL merge call — it does NOT enforce safety policy.
    Callers should go through ``_attempt_merge_with_guards`` so branch
    protection, commit signing and dry-run mode are honoured uniformly.
    """
    try:
        from github import Github, GithubException
    except Exception as exc:  # noqa: BLE001
        return False, f"PyGithub unavailable: {exc!s}", None

    try:
        g = Github(token, timeout=int(get_settings().github_pygithub_timeout))
        repo = g.get_repo(f"{owner}/{repo_name}")
        pr = repo.get_pull(int(pr_number))
        if pr.merged:
            return True, "already merged", pr.merge_commit_sha
        if not pr.mergeable:
            return False, f"not mergeable (state={pr.mergeable_state})", None
        result = pr.merge(merge_method=method)
        return True, "merged", getattr(result, "sha", None)
    except GithubException as exc:  # type: ignore[attr-defined]
        data = getattr(exc, "data", None) or {}
        msg = str(data.get("message") or exc)
        return False, f"GitHub rejected merge: {msg}"[:400], None
    except Exception as exc:  # noqa: BLE001
        return False, f"merge failed: {exc!s}"[:400], None


# ── NFR S-04 — auto-merge safety rails (branch-protection / signed-commits / dry-run) ──


def _branch_protection_check_sync(
    token: str, owner: str, repo_name: str, base_branch: str
) -> tuple[bool, str]:
    """Verify the PR's base branch has protection with ≥1 required reviewer.

    Returns (ok, reason). ok=False ⇒ refuse merge. We don't trust GitHub to
    silently enforce this — if the protection rules aren't present we don't
    auto-merge, period.
    """
    try:
        from github import Github, GithubException
    except Exception as exc:  # noqa: BLE001
        return False, f"PyGithub unavailable: {exc!s}"

    try:
        g = Github(token, timeout=int(get_settings().github_pygithub_timeout))
        repo = g.get_repo(f"{owner}/{repo_name}")
        branch = repo.get_branch(base_branch)
        if not branch.protected:
            return False, f"base branch '{base_branch}' is not protected"
        protection = branch.get_protection()
        rpr = getattr(protection, "required_pull_request_reviews", None)
        required_count = 0
        if rpr is not None:
            required_count = int(getattr(rpr, "required_approving_review_count", 0) or 0)
        if required_count < 1:
            return False, (
                f"base branch '{base_branch}' protection has "
                f"{required_count} required reviewers (need ≥1)"
            )
        return True, f"protected, {required_count} reviewer(s) required"
    except GithubException as exc:  # type: ignore[attr-defined]
        data = getattr(exc, "data", None) or {}
        msg = str(data.get("message") or exc)
        # 404 on get_protection means "no protection configured" → refuse.
        return False, f"branch-protection lookup failed: {msg}"[:200]
    except Exception as exc:  # noqa: BLE001
        return False, f"branch-protection lookup failed: {exc!s}"[:200]


def _signed_commits_check_sync(
    token: str, owner: str, repo_name: str, pr_number: int
) -> tuple[bool, str]:
    """Verify every commit on the PR is signed AND verified by GitHub.

    GitHub's verification status comes back on each commit object; an
    unsigned commit gets ``verified=False, reason='unsigned'``. We refuse
    to merge if any commit on the PR fails verification.
    """
    try:
        from github import Github, GithubException
    except Exception as exc:  # noqa: BLE001
        return False, f"PyGithub unavailable: {exc!s}"

    try:
        g = Github(token, timeout=int(get_settings().github_pygithub_timeout))
        repo = g.get_repo(f"{owner}/{repo_name}")
        pr = repo.get_pull(int(pr_number))
        unsigned = []
        seen = 0
        for commit in pr.get_commits():
            seen += 1
            verif = getattr(commit, "commit", None)
            verif = getattr(verif, "verification", None) if verif is not None else None
            if verif is None or not getattr(verif, "verified", False):
                reason = getattr(verif, "reason", "unknown") if verif else "missing"
                unsigned.append(f"{commit.sha[:7]}({reason})")
        if seen == 0:
            return False, "PR has no commits — refusing"
        if unsigned:
            return False, "unsigned/unverified commits: " + ", ".join(unsigned[:5])
        return True, f"all {seen} commit(s) signed + verified"
    except GithubException as exc:  # type: ignore[attr-defined]
        data = getattr(exc, "data", None) or {}
        return False, f"signed-commits lookup failed: {data.get('message') or exc}"[:200]
    except Exception as exc:  # noqa: BLE001
        return False, f"signed-commits lookup failed: {exc!s}"[:200]


def _require_branch_protection_effective() -> bool:
    """Resolve the DB-backed AutomationConfig's ``require_branch_protection``.

    Falls back to the model default (``True``) on any lookup failure — the
    safe default. Cached pool reads are sub-ms inside ``to_thread`` callers.
    """
    try:
        from app.automation_settings.models import AutomationConfig
        from app.automation_settings.service import AUTOMATION_DOC_ID
        from app.db_per_actor import get_sync_db

        db = get_sync_db("broker")
        doc = db.automation_settings.find_one({"_id": AUTOMATION_DOC_ID})
        cfg = AutomationConfig(**(((doc or {}).get("data") or {})))
        return bool(cfg.require_branch_protection)
    except Exception:
        return True  # safe-default — bias toward refusing to merge


def _attempt_merge_with_guards(
    token: str,
    owner: str,
    repo_name: str,
    pr_number: int,
    method: str,
    *,
    base_branch: str | None = None,
) -> tuple[str, str, str | None]:
    """Run the safety prechecks, then either merge, dry-run, or block.

    Returns ``(status, message, merge_commit_sha)`` where ``status`` is one of:

    - ``"merged"`` — successful real merge; ``message`` is GitHub's reply.
    - ``"dry_run"`` — would have merged, but ``PR_AUTO_MERGE_DRY_RUN=true``.
      ``message`` summarises what would have happened. ``merge_commit_sha``
      is None.
    - ``"blocked"`` — a precheck refused (branch protection or unsigned
      commits). ``message`` carries the reason.
    - ``"failed"`` — merge attempt was made and GitHub rejected it.
    """
    s = get_settings()

    # Resolve base branch lazily — auto_merger doesn't always have it on hand.
    if base_branch is None:
        try:
            from github import Github
            g = Github(token, timeout=int(s.github_pygithub_timeout))
            repo = g.get_repo(f"{owner}/{repo_name}")
            base_branch = repo.get_pull(int(pr_number)).base.ref
        except Exception:
            base_branch = "main"

    if _require_branch_protection_effective():
        ok, why = _branch_protection_check_sync(token, owner, repo_name, base_branch)
        if not ok:
            return "blocked", f"branch-protection: {why}", None

    if s.pr_auto_merge_require_signed_commits:
        ok, why = _signed_commits_check_sync(token, owner, repo_name, pr_number)
        if not ok:
            return "blocked", f"signed-commits: {why}", None

    if s.pr_auto_merge_dry_run:
        return (
            "dry_run",
            f"DRY-RUN: would have merged PR #{pr_number} into {base_branch} via {method}",
            None,
        )

    ok, msg, sha = _merge_pr_sync(token, owner, repo_name, pr_number, method)
    return ("merged" if ok else "failed", msg, sha)


def _fetch_pr_state_sync(
    token: str, owner: str, repo_name: str, pr_number: int
) -> dict[str, Any] | None:
    """Fetch the PR's GitHub state for closure / external-merge tracking.

    Returns {'state': open|closed, 'merged': bool, 'merge_commit_sha': str|None,
    'merged_at': datetime|None, 'closed_at': datetime|None, 'merged_by': str|None}
    or None on API error."""
    try:
        from github import Github
    except Exception:
        return None
    try:
        g = Github(token, timeout=int(get_settings().github_pygithub_timeout))
        repo = g.get_repo(f"{owner}/{repo_name}")
        pr = repo.get_pull(int(pr_number))
        merged_by = None
        try:
            if pr.merged_by is not None:
                merged_by = pr.merged_by.login
        except Exception:
            merged_by = None
        return {
            "state": (pr.state or "").lower() or "unknown",
            "merged": bool(pr.merged),
            "merge_commit_sha": pr.merge_commit_sha,
            "merged_at": pr.merged_at,
            "closed_at": pr.closed_at,
            "merged_by": merged_by,
        }
    except Exception:
        return None


async def _append_github_note_async(db: Any, fid: ObjectId, message: str) -> None:
    now = datetime.now(timezone.utc)
    cur = await db.findings.find_one({"_id": fid})
    prev = (cur.get("agent_summary") or "").strip() if cur else ""
    merged = f"{prev}\n\n[GitHub] {message}".strip()[:8000]
    await db.findings.update_one(
        {"_id": fid},
        {"$set": {"agent_summary": merged, "updated_at": now}},
    )


async def _record_audit(
    db: Any,
    *,
    action: str,
    finding_id: str,
    decision: str | None,
    details: dict[str, Any],
) -> None:
    from app.audit.service import record_event

    await record_event(
        db,
        actor_type="system",
        actor_id="ci_gate",
        actor_label="CI gate",
        action=action,
        target_type="finding",
        target_id=finding_id,
        decision=decision,
        details=details,
    )


def _parse_owner_repo(doc: dict[str, Any]) -> tuple[str, str] | None:
    from app.agents.tools.github_tool import parse_github_owner_repo

    return parse_github_owner_repo(doc.get("repo_url") or "")


def _decrypt_project_token_sync(enc: str | None, fernet_key: str | None) -> str | None:
    from app.agents.tools.github_tool import _decrypt_project_token

    return _decrypt_project_token(enc, fernet_key)


async def _next_delay_sec(tick: int) -> int:
    # Read from automation_settings (DB-overridable). Falls back to model
    # defaults on any DB lookup error.
    from app.automation_settings.service import (
        AUTOMATION_DOC_ID,
        _effective_from_doc,
    )
    from app.db_per_actor import get_motor_db

    try:
        db = get_motor_db("broker")
        doc = await db.automation_settings.find_one({"_id": AUTOMATION_DOC_ID})
        cfg = _effective_from_doc(doc)
        base = int(cfg.pr_ci_poll_min_sec)
        cap = int(cfg.pr_ci_poll_max_sec)
    except Exception:
        from app.automation_settings.models import AutomationConfig

        defaults = AutomationConfig()
        base = int(defaults.pr_ci_poll_min_sec)
        cap = int(defaults.pr_ci_poll_max_sec)
    # Exponential backoff: 30 → 60 → 120 → 240 → 300 (cap)
    return min(cap, base * (2**tick))


async def pr_ci_wait_job(ctx: object, finding_id_hex: str, tick: int = 0) -> None:
    """ARQ-callable. One poll of GitHub + reschedule or merge."""
    s: Settings = get_settings()  # noqa: F841 — used downstream by helpers
    try:
        fid = ObjectId(finding_id_hex)
    except InvalidId:
        return

    db = get_motor_db("ci_gate")
    try:
        doc = await db.findings.find_one({"_id": fid})
        if not doc:
            return
        if doc.get("pr_auto_merged_at") is not None:
            return
        current_state = (doc.get("pr_ci_status") or "").lower()
        if current_state in ("success", "failure", "neutral", "timeout"):
            return

        head_sha = (doc.get("pr_head_sha") or "").strip()
        pr_url = doc.get("pr_url")
        pr_number = doc.get("pr_number")
        if not head_sha or not pr_url or not pr_number:
            return

        pid = doc.get("project_id")
        project = await db.projects.find_one({"_id": pid}) if pid else None
        if not project:
            return
        slug = _parse_owner_repo(project)
        if not slug:
            return
        owner, repo_name = slug
        token = _decrypt_project_token_sync(
            project.get("github_token_enc"), s.fernet_key
        ) or (s.github_app_token or "").strip()
        if not token:
            return

        deadline_iso = doc.get("pr_ci_deadline_at")
        now = datetime.now(timezone.utc)
        if deadline_iso is None:
            from app.automation_settings.service import (
                AUTOMATION_DOC_ID,
                _effective_from_doc,
            )

            try:
                cfg = _effective_from_doc(
                    await db.automation_settings.find_one({"_id": AUTOMATION_DOC_ID})
                )
                wait_deadline_sec = int(cfg.pr_ci_wait_deadline_sec)
            except Exception:
                from app.automation_settings.models import AutomationConfig

                wait_deadline_sec = int(AutomationConfig().pr_ci_wait_deadline_sec)
            deadline = now + timedelta(seconds=wait_deadline_sec)
            await db.findings.update_one(
                {"_id": fid}, {"$set": {"pr_ci_deadline_at": deadline}}
            )
        else:
            deadline = deadline_iso
            if deadline.tzinfo is None:
                deadline = deadline.replace(tzinfo=timezone.utc)

        state, checks = await asyncio.to_thread(
            _fetch_ci_state_sync,
            token,
            owner,
            repo_name,
            head_sha,
            timeout=int(s.github_pygithub_timeout),
        )
        await db.findings.update_one(
            {"_id": fid},
            {
                "$set": {
                    "pr_ci_status": state,
                    "pr_ci_status_at": now,
                    "pr_ci_checks": checks[:50],
                    "updated_at": now,
                }
            },
        )

        if state in ("success", "failure", "neutral"):
            await _append_github_note_async(
                db, fid, f"CI {state} (checks={len(checks)}). See {pr_url}"
            )
            await _record_audit(
                db,
                action=f"finding.ci_{state}",
                finding_id=str(fid),
                decision=state,
                details={"pr_url": pr_url, "checks": len(checks)},
            )

            # Auto-merge gate (success only).
            if state == "success":
                scan_doc = await db.scans.find_one(
                    {"_id": doc.get("scan_id") or doc.get("last_seen_scan_id")}
                )
                from app.pipeline.models import parse_pipeline

                pl = parse_pipeline((scan_doc or {}).get("pipeline"))
                reasons: list[str] = []
                if not s.pr_auto_merge_globally_enabled:
                    reasons.append("infra flag off")
                if not project.get("auto_merge_enabled"):
                    reasons.append("project flag off")
                if not pl.crew_pr_auto_merge_when_green:
                    reasons.append("pipeline flag off")

                if reasons:
                    await _record_audit(
                        db,
                        action="finding.auto_merge_blocked",
                        finding_id=str(fid),
                        decision="blocked",
                        details={"reasons": reasons, "pr_url": pr_url},
                    )
                    await _append_github_note_async(
                        db,
                        fid,
                        "Auto-merge blocked — opt-in missing ("
                        + ", ".join(reasons)
                        + "). PR left open for human review.",
                    )
                    return

                status, msg, merge_sha = await asyncio.to_thread(
                    _attempt_merge_with_guards,
                    token,
                    owner,
                    repo_name,
                    int(pr_number),
                    s.pr_auto_merge_method,
                )
                if status == "merged":
                    await db.findings.update_one(
                        {"_id": fid},
                        {
                            "$set": {
                                "pr_merge_commit_sha": merge_sha,
                                "pr_auto_merged_at": datetime.now(timezone.utc),
                                "status": "remediated",
                                "updated_at": datetime.now(timezone.utc),
                            }
                        },
                    )
                    await _append_github_note_async(
                        db, fid, f"Auto-merged PR #{pr_number} ({msg})."
                    )
                    await _record_audit(
                        db,
                        action="finding.auto_merged",
                        finding_id=str(fid),
                        decision="merged",
                        details={"pr_url": pr_url, "merge_sha": merge_sha},
                    )
                elif status == "dry_run":
                    await _append_github_note_async(db, fid, msg)
                    await _record_audit(
                        db,
                        action="finding.auto_merge_dry_run",
                        finding_id=str(fid),
                        decision="dry_run",
                        details={"pr_url": pr_url, "would_merge_msg": msg},
                    )
                elif status == "blocked":
                    await _append_github_note_async(
                        db, fid, f"Auto-merge blocked by safety rail: {msg}"
                    )
                    await _record_audit(
                        db,
                        action="finding.auto_merge_blocked",
                        finding_id=str(fid),
                        decision="blocked_by_guard",
                        details={"pr_url": pr_url, "reason": msg},
                    )
                else:  # "failed"
                    await _append_github_note_async(
                        db, fid, f"Auto-merge attempt failed: {msg}"
                    )
                    await _record_audit(
                        db,
                        action="finding.auto_merge_failed",
                        finding_id=str(fid),
                        decision="failed",
                        details={"pr_url": pr_url, "reason": msg},
                    )
            return

        # Still pending. Check deadline.
        if now >= deadline:
            await db.findings.update_one(
                {"_id": fid},
                {
                    "$set": {
                        "pr_ci_status": "timeout",
                        "pr_ci_status_at": now,
                        "updated_at": now,
                    }
                },
            )
            await _append_github_note_async(
                db,
                fid,
                "CI did not reach terminal state before its deadline. PR left open.",
            )
            await _record_audit(
                db,
                action="finding.ci_timeout",
                finding_id=str(fid),
                decision="timeout",
                details={"pr_url": pr_url, "checks": len(checks)},
            )
            return

        # Re-enqueue with backoff.
        from app.arq_pool import get_arq_pool

        defer = await _next_delay_sec(int(tick))
        pool = await get_arq_pool()
        await pool.enqueue_job(
            "pr_ci_wait_job",
            finding_id_hex,
            int(tick) + 1,
            _defer_by=defer,
        )
    finally:
        # Connection cached in db_per_actor; no per-tick close.
        pass


# Helper for sync PyGithub contexts (the agent tool path, user-triggered PR path).
def enqueue_ci_wait_sync(finding_id_hex: str) -> None:
    """Push the first tick from a sync Python context (no asyncio loop required)."""
    from arq import create_pool

    from app.redis_config import arq_redis_settings

    # Initial poll-delay from automation_settings (DB-overridable).
    from app.automation_settings.service import load_automation_config_sync
    from app.db_per_actor import get_sync_db

    try:
        defer_initial = int(load_automation_config_sync(get_sync_db("broker")).pr_ci_poll_min_sec)
    except Exception:
        from app.automation_settings.models import AutomationConfig

        defer_initial = int(AutomationConfig().pr_ci_poll_min_sec)

    async def _enq() -> None:
        pool = await create_pool(arq_redis_settings())
        try:
            await pool.enqueue_job(
                "pr_ci_wait_job", finding_id_hex, 0, _defer_by=defer_initial
            )
        finally:
            try:
                await pool.close(close_connection_pool=True)
            except TypeError:
                await pool.close()

    try:
        asyncio.run(_enq())
    except Exception:
        pass


# Sync view of CI state — used by unit-testable paths. Exposed for completeness.
def fetch_ci_state_sync_public(
    token: str, owner: str, repo_name: str, head_sha: str
) -> tuple[str, list[dict[str, Any]]]:
    return _fetch_ci_state_sync(
        token,
        owner,
        repo_name,
        head_sha,
        timeout=int(get_settings().github_pygithub_timeout),
    )


async def _apply_pr_state_update(
    db: Any,
    *,
    fid: ObjectId,
    state_info: dict[str, Any],
    pr_url: str | None,
) -> str:
    """Persist pr.state / pr.merged on the finding and emit audit events.

    Returns one of: 'merged_externally' | 'closed_without_merge' | 'open' | 'noop'.
    'noop' means the state was already terminal and we didn't rewrite it."""
    now = datetime.now(timezone.utc)
    cur = await db.findings.find_one({"_id": fid})
    if not cur:
        return "noop"
    prev_state = (cur.get("pr_state") or "").lower()
    prev_merged = bool(cur.get("pr_merged"))

    state = str(state_info.get("state") or "").lower()
    merged = bool(state_info.get("merged"))

    set_doc: dict[str, Any] = {
        "pr_state": state,
        "pr_merged": merged,
        "pr_state_checked_at": now,
        "updated_at": now,
    }
    if state_info.get("merged_at"):
        set_doc["pr_merged_at"] = state_info["merged_at"]
    if state_info.get("closed_at"):
        set_doc["pr_closed_at"] = state_info["closed_at"]
    if state_info.get("merged_by"):
        set_doc["pr_merged_by"] = state_info["merged_by"]
    if state_info.get("merge_commit_sha") and not cur.get("pr_merge_commit_sha"):
        set_doc["pr_merge_commit_sha"] = state_info["merge_commit_sha"]

    # Stop surfacing a stale "CI: pending" badge when the PR is already
    # terminal on GitHub. If CI was still pending at merge/close time, the
    # pollution was irrelevant — record a terminal proxy so the UI doesn't
    # keep showing an in-flight check.
    prev_ci = (cur.get("pr_ci_status") or "").lower()
    if state == "closed" and prev_ci not in ("success", "failure", "neutral", "timeout"):
        set_doc["pr_ci_status"] = "success" if merged else "neutral"
        set_doc["pr_ci_status_at"] = now

    # If GitHub says merged and we hadn't recorded our own auto-merge, attribute to user.
    outcome = "open"
    if merged and not prev_merged:
        set_doc["status"] = "remediated"
        if cur.get("pr_auto_merged_at") is None:
            set_doc["pr_merged_externally"] = True
            outcome = "merged_externally"
        else:
            outcome = "merged_via_auto_merge"
    elif state == "closed" and not merged:
        set_doc["pr_closed_without_merge"] = True
        outcome = "closed_without_merge"

    await db.findings.update_one({"_id": fid}, {"$set": set_doc})

    if outcome != prev_state and outcome in (
        "merged_externally",
        "closed_without_merge",
        "merged_via_auto_merge",
    ):
        action_name = {
            "merged_externally": "finding.pr_merged_externally",
            "closed_without_merge": "finding.pr_closed_without_merge",
            "merged_via_auto_merge": "finding.pr_merged",
        }[outcome]
        await _append_github_note_async(
            db,
            fid,
            {
                "merged_externally": f"PR was merged on GitHub (outside VulnWatch auto-merge). {pr_url or ''}".strip(),
                "closed_without_merge": f"PR was closed on GitHub without merging. {pr_url or ''}".strip(),
                "merged_via_auto_merge": f"PR merge confirmed. {pr_url or ''}".strip(),
            }[outcome],
        )
        await _record_audit(
            db,
            action=action_name,
            finding_id=str(fid),
            decision=outcome,
            details={
                "pr_url": pr_url,
                "merged_by": state_info.get("merged_by"),
                "merge_commit_sha": state_info.get("merge_commit_sha"),
            },
        )
    return outcome


async def pr_state_sweep_job(ctx: object) -> None:
    """Cron: pick up external merges / closures for every open VulnWatch PR.

    Catches cases where a user merged the PR on GitHub directly, closed it
    without merging, or where CI polling already finished but the PR was later
    acted on. Bounded to recent findings (< 30 days) to avoid rescanning history.
    """
    del ctx
    s = get_settings()  # noqa: F841 — keeps surrounding API stable for tests
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=30)
    db = get_motor_db("ci_gate")
    touched = 0
    try:
        query: dict[str, Any] = {
            "pr_url": {"$ne": None, "$exists": True},
            "pr_number": {"$ne": None, "$exists": True},
            "$and": [
                {"$or": [{"pr_state": {"$ne": "closed"}}, {"pr_state": {"$exists": False}}]},
                {"$or": [{"pr_merged": {"$ne": True}}, {"pr_merged": {"$exists": False}}]},
                {
                    "$or": [
                        {"updated_at": {"$gte": cutoff}},
                        {"pr_triggered_at": {"$gte": cutoff}},
                    ]
                },
            ],
        }
        async for doc in db.findings.find(query).limit(200):
            fid = doc["_id"]
            pr_number = doc.get("pr_number")
            pr_url = doc.get("pr_url")
            pid = doc.get("project_id")
            project = await db.projects.find_one({"_id": pid}) if pid else None
            if not project:
                continue
            slug = _parse_owner_repo(project)
            if not slug:
                continue
            owner, repo_name = slug
            token = _decrypt_project_token_sync(
                project.get("github_token_enc"), s.fernet_key
            ) or (s.github_app_token or "").strip()
            if not token:
                continue
            info = await asyncio.to_thread(
                _fetch_pr_state_sync, token, owner, repo_name, int(pr_number)
            )
            if info is None:
                continue
            await _apply_pr_state_update(db, fid=fid, state_info=info, pr_url=pr_url)
            touched += 1
        if touched:
            print(f"[pr-state-sweep] updated {touched} finding(s)")
    finally:
        # Connection cached in db_per_actor; no per-sweep close.
        pass


# MongoClient re-export used elsewhere.
__all__ = [
    "pr_ci_wait_job",
    "pr_state_sweep_job",
    "enqueue_ci_wait_sync",
    "fetch_ci_state_sync_public",
    "MongoClient",  # re-export to avoid circular deps in tests
]

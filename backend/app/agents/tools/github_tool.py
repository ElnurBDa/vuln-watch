"""GitHub — remediation PR via PyGithub (dependency file patches + audit note)."""

from __future__ import annotations

import base64
import json
import posixpath
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from bson import ObjectId
from bson.errors import InvalidId
from crewai.tools import tool
from github import GithubException
from pymongo.database import Database

from app.config import Settings, get_settings
from app.pipeline.models import parse_pipeline

GITHUB_BRANCH_RE = re.compile(r"[^a-zA-Z0-9._-]+")

_SEV_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def _severity_meets_threshold(sev: str | None, minimum: str) -> bool:
    s = (sev or "").strip().lower()
    m = (minimum or "high").strip().lower()
    return _SEV_RANK.get(s, -1) >= _SEV_RANK.get(m, _SEV_RANK["high"])


def parse_github_owner_repo(repo_url: str) -> tuple[str, str] | None:
    """Return (owner, repo) for github.com https or git@ URLs."""
    u = (repo_url or "").strip().rstrip("/")
    if not u:
        return None
    u = re.sub(r"\.git$", "", u, flags=re.IGNORECASE)
    if "github.com" in u.lower():
        tail = u.lower().split("github.com", 1)[-1].lstrip("/:")
        parts = [p for p in tail.split("/") if p]
        if len(parts) >= 2 and parts[0] not in ("", "git"):
            return parts[0], parts[1].split("/")[0]
    if u.lower().startswith("git@github.com:"):
        tail = u.split(":", 1)[-1]
        parts = [p for p in tail.split("/") if p]
        if len(parts) >= 2:
            return parts[0], parts[1]
    return None


def _decrypt_project_token(enc: str | None, fernet_key: str | None) -> str | None:
    if not enc or not fernet_key:
        return None
    try:
        from cryptography.fernet import Fernet, InvalidToken

        return Fernet(fernet_key.encode()).decrypt(enc.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError, OSError):
        return None


def _safe_branch_name(finding_id: ObjectId, cve_hint: str | None) -> str:
    raw = (cve_hint or "finding").upper().replace("CVE-", "cve-")
    slug = GITHUB_BRANCH_RE.sub("-", raw).strip("-")[:24] or "finding"
    short = str(finding_id)[:8]
    suffix = uuid.uuid4().hex[:6]
    return f"vulnwatch/{slug}-{short}-{suffix}".replace("//", "/")


def _norm_pkg(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _dep_key_matches_manifest_key(dep_key: str, package_name: str) -> bool:
    """Match npm dependency key to Trivy PkgName (avoid @types/foo when fixing foo)."""
    pk = dep_key.strip()
    pn = package_name.strip()
    if not pn:
        return False
    if pk == pn:
        return True
    if pk.lower() == pn.lower():
        return True
    if "/" not in pn and "/" in pk:
        if pk.lower().startswith("@types/"):
            return False
        return pk.split("/")[-1].lower() == pn.lower()
    return _norm_pkg(pk) == _norm_pkg(pn)


def _bump_package_json(content: str, package_name: str, new_ver: str) -> str | None:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return None
    bumped = False
    ver = new_ver.strip()
    if not ver.startswith(("^", "~", ">=", "<=", ">", "=", "*")):
        ver = f"^{ver}"
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for key in list(deps.keys()):
            if _dep_key_matches_manifest_key(key, package_name):
                deps[key] = ver
                bumped = True
                break
        if bumped:
            break
    if not bumped:
        return None
    return json.dumps(data, indent=2) + "\n"


_REQ_LINE = re.compile(
    r"^([a-zA-Z0-9_.\-]+)\s*(==|>=|<=|~=|!=|>|<)\s*([^\s;#]+)",
)


def _bump_requirements_txt(content: str, package_name: str, new_ver: str) -> str | None:
    want = _norm_pkg(package_name)
    lines = content.splitlines()
    out: list[str] = []
    changed = False
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            out.append(line)
            continue
        m = _REQ_LINE.match(stripped)
        if m:
            name = _norm_pkg(m.group(1).split("[", 1)[0])
            if name == want or name.replace("-", "_") == want.replace("-", "_"):
                out.append(f"{m.group(1)}=={new_ver.strip()}")
                changed = True
                continue
        out.append(line)
    if not changed:
        return None
    joined = "\n".join(out)
    if content.endswith("\n"):
        joined += "\n"
    return joined


def _semver_range_from_fixed(fixed: str) -> str:
    v = fixed.strip()
    if not v:
        return v
    if v.startswith(("^", "~", ">=", "<=", ">", "=", "*")):
        return v
    return f"^{v}"


def _apply_transitive_override_to_package_json(raw: str, package_name: str, fixed: str) -> str | None:
    """Force a version via top-level npm `overrides` when the package is not a direct dependency."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    range_ver = _semver_range_from_fixed(fixed)
    if not range_ver:
        return None

    ovr = data.get("overrides")
    if not isinstance(ovr, dict):
        ovr = {}
        data["overrides"] = ovr
    changed = False
    matched = False
    for k in list(ovr.keys()):
        if _dep_key_matches_manifest_key(str(k), package_name):
            if ovr.get(k) != range_ver:
                ovr[k] = range_ver
                changed = True
            matched = True
            break
    if not matched:
        ovr[package_name] = range_ver
        changed = True

    if not changed:
        return None
    return json.dumps(data, indent=2) + "\n"


def _github_get_file_text(repo: object, ref: str, path: str) -> str | None:
    try:
        c = repo.get_contents(path, ref=ref)
        if isinstance(c, list):
            return None
        return base64.b64decode(c.content).decode("utf-8")
    except GithubException:
        return None


class NoManifestPatchError(RuntimeError):
    """No manifest/lock change possible; do not open a documentation-only PR."""


def _collect_remediation_mutations(
    repo: object,
    default_branch: str,
    *,
    pkg: str | None,
    fixed: str | None,
    cve: str,
) -> list[tuple[str, str, str]]:
    """Return (path, new_content, commit_message) for each file to commit."""
    mut: list[tuple[str, str, str]] = []
    if not pkg or not fixed:
        return mut

    for rel in _list_package_json_paths(repo, default_branch):
        raw = _github_get_file_text(repo, default_branch, rel)
        if raw is None:
            continue
        new_text = _bump_package_json(raw, pkg, fixed)
        if new_text and new_text != raw:
            mut.append((rel, new_text, f"fix(deps): bump {pkg} for {cve} ({rel})"))
            for lock_rel in _lockfile_paths_next_to(rel):
                lraw = _github_get_file_text(repo, default_branch, lock_rel)
                if lraw is None:
                    continue
                if lock_rel.endswith("bun.lock"):
                    lnew = _bump_bun_lock(lraw, pkg, fixed)
                else:
                    lnew = _bump_package_lock_json(lraw, pkg, fixed)
                if lnew and lnew != lraw:
                    mut.append(
                        (
                            lock_rel,
                            lnew,
                            f"fix(deps): sync {lock_rel} for {cve}",
                        )
                    )

    if mut:
        return mut

    for rel in ("requirements.txt", "requirements/base.txt"):
        raw = _github_get_file_text(repo, default_branch, rel)
        if raw is None:
            continue
        new_text = _bump_requirements_txt(raw, pkg, fixed)
        if new_text and new_text != raw:
            mut.append((rel, new_text, f"fix(deps): bump {pkg} to address {cve}"))

    if mut:
        return mut

    for rel in _list_package_json_paths(repo, default_branch):
        raw = _github_get_file_text(repo, default_branch, rel)
        if raw is None:
            continue
        new_text = _apply_transitive_override_to_package_json(raw, pkg, fixed)
        if new_text and new_text != raw:
            mut.append(
                (
                    rel,
                    new_text,
                    f"fix(deps): add npm overrides for {pkg} ({cve}) ({rel})",
                )
            )
            for lock_rel in _lockfile_paths_next_to(rel):
                lraw = _github_get_file_text(repo, default_branch, lock_rel)
                if lraw is None:
                    continue
                if lock_rel.endswith("bun.lock"):
                    lnew = _bump_bun_lock(lraw, pkg, fixed)
                else:
                    lnew = _bump_package_lock_json(lraw, pkg, fixed)
                if lnew and lnew != lraw:
                    mut.append(
                        (
                            lock_rel,
                            lnew,
                            f"fix(deps): sync {lock_rel} after overrides for {cve}",
                        )
                    )
            return mut

    return mut


def _list_package_json_paths(repo: object, default_branch: str, max_files: int = 50) -> list[str]:
    from github.Repository import Repository

    r: Repository = repo  # type: ignore[assignment]
    try:
        ref = r.get_git_ref(f"heads/{default_branch}")
        commit = r.get_commit(ref.object.sha)
        tree_sha = commit.commit.tree.sha
        tree = r.get_git_tree(tree_sha, recursive=True)
    except GithubException:
        return ["package.json"]
    out: list[str] = []
    for el in tree.tree:
        if getattr(el, "type", None) != "blob":
            continue
        p = el.path
        if not p.endswith("package.json"):
            continue
        parts = p.split("/")
        if "node_modules" in parts:
            continue
        out.append(p)
    out.sort(key=lambda x: (x.count("/"), len(x), x))
    return out[:max_files]


def _lockfile_paths_next_to(package_json_path: str) -> list[str]:
    parent = posixpath.dirname(package_json_path)
    locks = ("package-lock.json", "npm-shrinkwrap.json", "bun.lock")
    return [posixpath.join(parent, n) if parent else n for n in locks]


def _parse_npm_pkg_at_spec(spec: str) -> tuple[str, str] | None:
    """Split registry-style `pkg@version` (supports scoped names). Returns (name, version)."""
    s = spec.strip()
    if not s or "@" not in s:
        return None
    if s.startswith("@"):
        rest = s[1:]
        idx = rest.rfind("@")
        if idx < 0:
            return None
        return "@" + rest[:idx], rest[idx + 1 :]
    idx = s.rfind("@")
    return s[:idx], s[idx + 1 :]


def _registry_semver_tail(ver: str) -> bool:
    """True if version looks like a normal registry semver (not github:/file:/link:)."""
    v = ver.strip()
    if not v or any(x in v for x in ("github:", "git+", "file:", "link:", "workspace:", "npm:")):
        return False
    return bool(re.match(r"^[\^~>=<]*\d", v))


def _bump_bun_lock(content: str, package_name: str, fixed_version: str) -> str | None:
    """Bump resolved package entries in text bun.lock (JSON). Returns None if unchanged or not JSON."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return None
    nv = fixed_version.strip()
    bumped = False

    def with_range_prefix(old_ver: str, new_base: str) -> str:
        for pfx in ("^", "~", ">=", "<=", ">", "="):
            if old_ver.startswith(pfx):
                return f"{pfx}{new_base}"
        return new_base

    def bump_workspace_dep(pkg_key: str, val: str) -> str | None:
        """Workspace dependency value: semver range, full pkg@ver, npm: alias, or URL."""
        if not _dep_key_matches_manifest_key(pkg_key, package_name):
            return None
        v = val.strip()
        if v.startswith(("file:", "link:", "workspace:", "git+", "github:", "http://", "https://")):
            return None
        if v.startswith("npm:"):
            rest = v[4:]
            parsed = _parse_npm_pkg_at_spec(rest)
            if not parsed:
                return None
            alias_name, alias_ver = parsed
            if not _dep_key_matches_manifest_key(alias_name, package_name):
                return None
            if not _registry_semver_tail(alias_ver):
                return None
            return f"npm:{alias_name}@{with_range_prefix(alias_ver, nv)}"
        if "@" in v:
            parsed = _parse_npm_pkg_at_spec(v)
            if not parsed:
                return None
            pkg_n, ver = parsed
            if not _dep_key_matches_manifest_key(pkg_n, package_name):
                return None
            if not _registry_semver_tail(ver):
                return None
            return f"{pkg_n}@{with_range_prefix(ver, nv)}"
        if not _registry_semver_tail(v):
            return None
        return with_range_prefix(v, nv)

    def walk_workspaces(node: object) -> None:
        nonlocal bumped
        if isinstance(node, dict):
            for k, v in node.items():
                if k in (
                    "dependencies",
                    "devDependencies",
                    "optionalDependencies",
                    "peerDependencies",
                ) and isinstance(v, dict):
                    for dk, dv in list(v.items()):
                        if isinstance(dv, str):
                            nu = bump_workspace_dep(dk, dv)
                            if nu and nu != dv:
                                v[dk] = nu
                                bumped = True
                else:
                    walk_workspaces(v)
        elif isinstance(node, list):
            for x in node:
                walk_workspaces(x)

    walk_workspaces(data.get("workspaces"))

    packages = data.get("packages")
    if isinstance(packages, dict):
        for _k, v in list(packages.items()):
            if isinstance(v, list) and v and isinstance(v[0], str):
                parsed = _parse_npm_pkg_at_spec(v[0])
                if not parsed:
                    continue
                pkg_n, ver = parsed
                if not _dep_key_matches_manifest_key(pkg_n, package_name):
                    continue
                if not _registry_semver_tail(ver):
                    continue
                v[0] = f"{pkg_n}@{nv}"
                bumped = True

    if not bumped:
        return None
    return json.dumps(data, indent=2) + "\n"


def _bump_package_lock_json(content: str, package_name: str, fixed_version: str) -> str | None:
    """P-11: in addition to the version field, strip `resolved` / `integrity` on
    every affected `node_modules/...` entry so npm cannot satisfy the install
    from the stale tarball. Without this, npm's lockfile-first resolver keeps
    downloading the old vulnerable version even after a caret-range bump."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return None
    nv = fixed_version.strip()
    bumped = False
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return None
    root = packages.get("")
    if isinstance(root, dict):
        for dep_key in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = root.get(dep_key)
            if not isinstance(deps, dict):
                continue
            for dk, dv in list(deps.items()):
                if not _dep_key_matches_manifest_key(str(dk), package_name):
                    continue
                if isinstance(dv, str) and not dv.startswith(("file:", "link:", "workspace:")):
                    deps[dk] = f"^{nv}" if not nv.startswith(("^", "~", ">=", "file:", "link:")) else nv
                    bumped = True
    nm_prefix = "node_modules/"
    for key, meta in packages.items():
        if not isinstance(meta, dict) or not key.startswith(nm_prefix):
            continue
        rel = key[len(nm_prefix) :]
        if rel.startswith("@types/"):
            continue
        # Support nested locations like `node_modules/react-router-dom/node_modules/@remix-run/router`
        nested_tail = rel.rsplit("node_modules/", 1)[-1]
        if not (
            _dep_key_matches_manifest_key(rel, package_name)
            or _dep_key_matches_manifest_key(nested_tail, package_name)
        ):
            continue
        if "version" in meta:
            meta["version"] = nv
            # Force npm to re-resolve on next install.
            meta.pop("resolved", None)
            meta.pop("integrity", None)
            bumped = True
    # Also bump peer/sibling packages that list the vulnerable package in their
    # own `dependencies` — those constraints are what npm actually resolves against.
    for key, meta in packages.items():
        if not isinstance(meta, dict):
            continue
        if key and not key.startswith(nm_prefix):
            continue
        for dep_key in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = meta.get(dep_key)
            if not isinstance(deps, dict):
                continue
            for dk, dv in list(deps.items()):
                if not _dep_key_matches_manifest_key(str(dk), package_name):
                    continue
                if isinstance(dv, str) and not dv.startswith(("file:", "link:", "workspace:")):
                    new_range = f"^{nv}" if not nv.startswith(("^", "~", ">=", "file:", "link:")) else nv
                    if deps[dk] != new_range:
                        deps[dk] = new_range
                        bumped = True
    if not bumped:
        return None
    return json.dumps(data, indent=2) + "\n"


def _put_file(
    repo: object,
    path: str,
    new_content: str,
    message: str,
    branch: str,
    default_branch: str,
) -> None:
    from github.Repository import Repository

    r: Repository = repo  # type: ignore[assignment]
    try:
        c = r.get_contents(path, ref=branch)
        r.update_file(path, message, new_content, c.sha, branch=branch)  # type: ignore[union-attr]
        return
    except GithubException:
        pass
    try:
        c = r.get_contents(path, ref=default_branch)
        r.update_file(path, message, new_content, c.sha, branch=branch)  # type: ignore[union-attr]
        return
    except GithubException:
        r.create_file(path, message, new_content, branch=branch)


def _open_remediation_pr(
    *,
    token: str,
    owner: str,
    repo_name: str,
    branch: str,
    default: str,
    finding: dict,
    finding_id: ObjectId,
) -> tuple[str, int, str]:
    from github import Github

    g = Github(token, timeout=int(get_settings().github_pygithub_timeout))
    repo = g.get_repo(f"{owner}/{repo_name}")

    cve = str(finding.get("cve_id") or "dependency")
    pkg = (finding.get("package_name") or "").strip() or None
    # Prefer the pre-computed package-wide max target so a single PR closes every
    # CVE on this package. Falls back to this CVE's own fixed_version only if
    # the consolidation pass didn't compute one.
    pkg_target = (finding.get("package_target_version") or "").strip() or None
    own_fixed = (finding.get("fixed_version") or "").strip() or None
    fixed = pkg_target or own_fixed
    remediation = (finding.get("remediation_suggestion") or "").strip() or "_No remediation text yet._"

    mutations = _collect_remediation_mutations(
        repo, default, pkg=pkg, fixed=fixed, cve=cve
    )
    if not mutations:
        raise NoManifestPatchError(
            "Could not update any dependency manifest (direct dependency bump, requirements.txt, "
            "or npm overrides). Add a direct dependency, ensure package.json is in the repo, "
            "or pin the package via overrides manually."
        )

    base_ref = repo.get_git_ref(f"heads/{default}")
    repo.create_git_ref(ref=f"refs/heads/{branch}", sha=base_ref.object.sha)

    for path, content, msg in mutations:
        _put_file(repo, path, content, msg, branch, default)

    code_touched = [p for p, _, _ in mutations]

    note_path = f".vulnwatch/remediations/{finding_id!s}.md"
    note_body = f"""# VulnWatch remediation

**CVE / ID:** `{cve}`
**Package:** `{pkg or "—"}`
**Suggested fixed version:** `{fixed or "—"}`
**Finding id:** `{finding_id!s}`

## Automated suggestion

{remediation}

## Code changes

- Patched: {", ".join(f"`{p}`" for p in code_touched)}

---
*Opened by [VulnWatch](https://github.com/). Review, test, and adjust versions before merge.*
"""
    _put_file(
        repo,
        note_path,
        note_body,
        f"docs: VulnWatch remediation note for {cve}",
        branch,
        default,
    )

    title = f"fix(deps): address {cve} ({pkg})"
    has_lockfile_patch = any(
        p.endswith(("package-lock.json", "npm-shrinkwrap.json", "bun.lock"))
        for p in code_touched
    )
    lock_note = (
        "\n> **P-11:** the lockfile edits strip `resolved`/`integrity` on the bumped "
        "entries so npm must re-resolve the package from the registry. If your CI "
        "runs `npm ci` (strict), run `npm install` locally first to regenerate the "
        "lockfile fully, commit the result, and re-push before merging.\n"
        if has_lockfile_patch
        else ""
    )
    pr_body = (
        f"VulnWatch opened this PR with **dependency updates** for `{cve}`.\n\n"
        f"- **Package:** `{pkg or '—'}`\n"
        f"- **Target version (from scanner):** `{fixed or '—'}`\n"
        f"- **Finding id:** `{finding_id!s}`\n\n"
        "Please review CI, run tests, and confirm the upgraded version resolves the advisory.\n"
        f"- Audit note: `{note_path}`\n"
        f"{lock_note}\n"
        "**Changed files:** " + ", ".join(f"`{p}`" for p in code_touched + [note_path]) + "\n"
    )

    pr = repo.create_pull(title=title, body=pr_body, head=branch, base=default)
    head_sha = ""
    try:
        head_sha = str(pr.head.sha or "")
    except Exception:
        head_sha = ""
    return pr.html_url, int(pr.number), head_sha


def create_remediation_pr(
    *,
    repo_full_name: str,
    head_branch: str,
    base_branch: str,
    title: str,
    body: str,
) -> str | None:
    del repo_full_name, head_branch, base_branch, title, body
    return None


def try_remediation_pr_for_finding(
    db: Database,
    finding_id_hex: str,
    settings: Settings | None = None,
) -> str:
    """Open a GitHub PR when a PAT is available (project token or GITHUB_APP_TOKEN)."""
    s = settings or get_settings()
    try:
        fid = ObjectId(finding_id_hex.strip())
    except InvalidId:
        return "invalid finding id"

    doc = db.findings.find_one({"_id": fid})
    if not doc:
        return "finding not found"

    if doc.get("pr_url"):
        return f"PR already linked for this finding: {doc.get('pr_url')}"

    pid = doc.get("project_id")
    if not pid:
        return "finding missing project_id (run a new scan to attach project scope)"

    now = datetime.now(timezone.utc)
    project = db.projects.find_one({"_id": pid})
    if not project:
        return "project not found"

    # Severity gate: pipeline.crew_pr_min_severity (default 'high'), overridable
    # by project.min_pr_severity. Below-threshold findings get remediation text
    # only, no PR. Keeps the floor configurable without hardcoding 'high+'.
    scan_ref_for_pl = doc.get("last_seen_scan_id") or doc.get("scan_id")
    scan_for_pl = db.scans.find_one({"_id": scan_ref_for_pl}) if scan_ref_for_pl else None
    pl_threshold = parse_pipeline((scan_for_pl or {}).get("pipeline")).crew_pr_min_severity
    project_threshold = project.get("min_pr_severity")
    min_sev = (project_threshold or pl_threshold or "high").strip().lower()
    if not _severity_meets_threshold(doc.get("severity"), min_sev):
        msg = (
            f"PR skipped: finding severity '{doc.get('severity') or 'unknown'}' is "
            f"below the project's minimum PR severity ('{min_sev}'). "
            "Raise the threshold via project settings or pipeline to allow PRs for this severity."
        )
        _append_github_note(db, fid, msg, now)
        return msg

    # Same-package PR consolidation. When multiple CVEs hit one package, only
    # the "lead" finding opens the PR — its fixed_version is the MAX across all
    # CVEs on that package, so the single PR closes every co-located CVE on
    # the next scan. Non-leads save remediation text but skip the PR call.
    pkg_name_norm = (doc.get("package_name") or "").strip().lower()
    if pkg_name_norm and "pr_lead_for_package" in doc:
        if not doc.get("pr_lead_for_package"):
            # Point to the lead finding so the user / UI can navigate to the
            # consolidated PR instead of chasing a second one.
            lead = db.findings.find_one(
                {
                    "project_id": pid,
                    "package_name": doc.get("package_name"),
                    "pr_lead_for_package": True,
                    "status": "open",
                }
            )
            lead_ref = ""
            if lead:
                if lead.get("pr_url"):
                    lead_ref = f" See consolidated PR: {lead.get('pr_url')}."
                else:
                    lead_ref = f" Consolidated under finding {lead.get('_id')}."
            msg = (
                f"PR skipped: a sibling CVE on package '{doc.get('package_name')}' is the "
                f"package lead for this scan and will open a single PR that covers every "
                f"co-located CVE.{lead_ref}"
            )
            _append_github_note(db, fid, msg, now)
            return msg

    slug = parse_github_owner_repo(project.get("repo_url") or "")
    if not slug:
        msg = (
            "Could not parse GitHub owner/repo from project repo_url "
            "(use https://github.com/org/repo or git@github.com:org/repo.git)."
        )
        _append_github_note(db, fid, msg, now)
        return msg

    owner, repo_name = slug
    token = _decrypt_project_token(project.get("github_token_enc"), s.fernet_key) or (
        s.github_app_token or ""
    ).strip()
    if not token:
        msg = (
            "No GitHub token: add a PAT to the project (create/edit project with GitHub token) "
            "or set GITHUB_APP_TOKEN with repo scope."
        )
        _append_github_note(db, fid, msg, now)
        return msg

    branch = _safe_branch_name(fid, doc.get("cve_id"))
    try:
        from github import Github

        gh = Github(token, timeout=int(get_settings().github_pygithub_timeout))
        repo_head = gh.get_repo(f"{owner}/{repo_name}")
        default = repo_head.default_branch
        url, num, head_sha = _open_remediation_pr(
            token=token,
            owner=owner,
            repo_name=repo_name,
            branch=branch,
            default=default,
            finding=doc,
            finding_id=fid,
        )
    except NoManifestPatchError as exc:
        msg = str(exc)
        _append_github_note(db, fid, msg, now)
        return msg
    except Exception as exc:  # noqa: BLE001
        err = str(exc)[:2000]
        msg = f"GitHub PR failed: {err}"
        _append_github_note(db, fid, msg, now)
        return msg

    set_fields: dict[str, Any] = {
        "pr_url": url,
        "pr_number": num,
        "updated_at": now,
    }
    if head_sha:
        set_fields["pr_head_sha"] = head_sha
        set_fields["pr_ci_status"] = "pending"
        set_fields["pr_ci_status_at"] = now
    # Clear terminal PR-state fields from any prior PR cycle so the auto-merger
    # and pr_state_sweep treat this as a brand-new PR instead of a closed/merged
    # zombie. Without this, a re-opened PR after self-heal (pr_state=closed,
    # pr_closed_without_merge=true) stays invisible to the sweep query.
    unset_fields = {
        "pr_state": "",
        "pr_merged": "",
        "pr_merged_at": "",
        "pr_merged_by": "",
        "pr_merged_externally": "",
        "pr_closed_at": "",
        "pr_closed_without_merge": "",
        "pr_auto_merged_at": "",
        "pr_merge_commit_sha": "",
        "pr_state_checked_at": "",
        "pr_ci_checks": "",
    }
    db.findings.update_one(
        {"_id": fid},
        {"$set": set_fields, "$unset": unset_fields},
    )

    # FR-09 tier 2: if this finding's most recent scan asked to wait for CI,
    # enqueue the poll job. Project and global opt-in are re-checked inside the
    # wait job. Prefer `last_seen_scan_id` (newest) over `scan_id` (may be old).
    scan_ref = doc.get("last_seen_scan_id") or doc.get("scan_id")
    scan_doc = db.scans.find_one({"_id": scan_ref}) if scan_ref else None
    from app.pipeline.models import parse_pipeline as _parse_pl

    pl = _parse_pl((scan_doc or {}).get("pipeline"))
    if head_sha and pl.crew_pr_wait_for_ci:
        _enqueue_ci_wait(str(fid))

    ok = f"Opened pull request #{num}: {url}"
    _append_github_note(db, fid, ok, now)
    return ok


def _enqueue_ci_wait(finding_id_hex: str) -> None:
    """Enqueue the first `pr_ci_wait_job` tick. Runs synchronously since PyGithub
    is called from threads that don't own an asyncio loop."""
    import asyncio as _asyncio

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
                "pr_ci_wait_job",
                finding_id_hex,
                _defer_by=defer_initial,
            )
        finally:
            try:
                await pool.close(close_connection_pool=True)
            except TypeError:
                await pool.close()

    try:
        _asyncio.run(_enq())
    except Exception:
        pass


def _append_github_note(db: Database, fid: ObjectId, message: str, now: datetime) -> None:
    cur = db.findings.find_one({"_id": fid})
    prev = (cur.get("agent_summary") or "").strip() if cur else ""
    merged = f"{prev}\n\n[GitHub] {message}".strip()[:8000]
    db.findings.update_one(
        {"_id": fid},
        {"$set": {"agent_summary": merged, "updated_at": now}},
    )


def build_github_remediation_tool(scan_id: str, db: Database) -> object:
    """When scan pipeline has crew_pr_enabled=False, PR tool becomes a no-op with a clear message."""
    pr_allowed = True
    try:
        sdoc = db.scans.find_one({"_id": ObjectId(scan_id.strip())})
        pl = parse_pipeline((sdoc or {}).get("pipeline"))
        pr_allowed = pl.crew_pr_enabled
    except Exception:
        pr_allowed = True

    if not pr_allowed:

        @tool
        def github_try_remediation_pr(finding_id: str) -> str:
            """Open a branch + PR on the linked GitHub repo (disabled for this scan)."""
            del finding_id
            return (
                "PR automation is disabled for this scan (pipeline: crew_pr_enabled=false). "
                "Save remediation text with mongo_save_remediation_suggestion only."
            )

        return github_try_remediation_pr

    @tool
    def github_try_remediation_pr(finding_id: str) -> str:
        """Open a branch + PR on the linked GitHub repo: bump manifests (package.json, lockfiles, bun.lock, requirements.txt) when possible and attach a remediation note. Arguments: finding_id = 24-hex Mongo id from mongo_list_findings_brief. Returns JSON status / PR URL; project must have a valid repo URL and token."""
        return try_remediation_pr_for_finding(db, finding_id)

    return github_try_remediation_pr

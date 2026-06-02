"""Parse CSV rows into ProjectCreate-compatible dicts for bulk import."""

from __future__ import annotations

import csv
import io
import re
from typing import Any

from app.projects.models import ProjectCreate

# Header aliases (lowercase) -> canonical field
_COL = {
    "name": {"name", "project", "project_name", "title"},
    "repo_url": {
        "repo_url",
        "url",
        "repository",
        "repository_url",
        "git_url",
        "repo",
        "repo_path",
        "repository_path",
    },
    "description": {"description", "desc", "summary", "notes"},
    "github_token": {"github_token", "token", "gh_token", "pat", "github_pat"},
}


def _norm_header(h: str) -> str:
    return re.sub(r"\s+", "_", h.strip().lower())


def _looks_like_url(s: str) -> bool:
    t = s.strip().lower()
    return t.startswith(("http://", "https://", "git@", "ssh://"))


def _repo_url_from_value(raw: str) -> str:
    s = raw.strip()
    if not s:
        return ""
    if _looks_like_url(s):
        return s
    # Bare org/repo or path — assume GitHub HTTPS
    s = s.removeprefix("/").removesuffix("/")
    if re.match(r"^[\w.-]+/[\w.-]+$", s):
        return f"https://github.com/{s}"
    if s.endswith(".git"):
        return f"https://github.com/{s}"
    return s if _looks_like_url(s) else f"https://github.com/{s}"


def _map_headers(headers: list[str]) -> dict[str, str]:
    """Return {canonical: original_header}."""
    out: dict[str, str] = {}
    lowered = {_norm_header(h): h for h in headers}
    for canon, aliases in _COL.items():
        for al in aliases:
            if al in lowered:
                out[canon] = lowered[al]
                break
    return out


def parse_projects_csv(text: str) -> list[ProjectCreate]:
    """Expect header row. Required: repo URL column (repo_url or alias). Name derived from repo if missing."""
    if not text or not text.strip():
        return []

    f = io.StringIO(text.strip())
    reader = csv.DictReader(f)
    if not reader.fieldnames:
        return []

    raw_headers = [h for h in reader.fieldnames if h is not None]
    canon_map = _map_headers(raw_headers)
    if "repo_url" not in canon_map:
        raise ValueError(
            "CSV must include a repository column (one of: repo_url, url, repo_path, repository, git_url, repo)."
        )

    rows: list[ProjectCreate] = []
    for i, row in enumerate(reader):
        if not row:
            continue
        def get(col: str) -> str:
            key = canon_map.get(col)
            if not key:
                return ""
            v = row.get(key)
            return (v or "").strip()

        repo_raw = get("repo_url")
        if not repo_raw:
            continue
        repo_url = _repo_url_from_value(repo_raw)
        name = get("name")
        if not name:
            tail = repo_url.rstrip("/").split("/")[-1].replace(".git", "")
            name = tail or f"import-{i + 1}"

        desc = get("description")
        token = get("github_token") or None
        if token == "":
            token = None

        rows.append(
            ProjectCreate(
                name=name[:200],
                description=desc,
                repo_url=repo_url,
                github_token=token,
            )
        )

    if not rows:
        raise ValueError("No data rows with a repository URL were found in the CSV.")
    return rows


def parse_projects_csv_to_dicts(text: str) -> list[dict[str, Any]]:
    return [p.model_dump() for p in parse_projects_csv(text)]

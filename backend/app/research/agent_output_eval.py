"""Track D1 — Agent-output evaluator.

Reads agent-generated text already persisted on findings
(``agent_summary``, ``remediation_suggestion``) and computes:

* **coverage** — fraction of findings that have agent output at all
* **hallucination heuristic** — count of CVE IDs and package names in
  the agent's text that don't appear anywhere in the input
  (cve_id / package_name / description / fixed_version). Strict
  syntactic check, not a semantic one — false-positive prone but
  well-defined and reproducible.
* **consistency proxy** — for findings that share a ``dedupe_key``
  across multiple scans, normalised edit distance between agent
  outputs as a proxy for run-to-run drift.

Endpoint: ``GET /api/research/agent-output-eval``.
"""

from __future__ import annotations

import re
from statistics import mean, median
from typing import Any

from bson import ObjectId

from app.database import get_database


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
# A "package-ish" token: lower-letters/digits with hyphens / underscores
# / dots / slashes, length 3-50. Captures most npm / pypi / maven shape
# without matching every English word.
_PKG_RE = re.compile(r"\b([a-z][a-z0-9._\-/@]{2,49})\b")


def _haystack(f: dict[str, Any]) -> str:
    """Concatenate the input fields the agent had access to. Lower-cased
    for case-insensitive containment checks."""
    parts: list[str] = []
    for k in (
        "cve_id",
        "package_name",
        "description",
        "title",
        "resolution",
        "rule_id",
        "fixed_version",
        "affected_versions",
    ):
        v = f.get(k)
        if v and isinstance(v, str):
            parts.append(v)
    return " ".join(parts).lower()


def _extract_cves(text: str) -> set[str]:
    return {m.group(0).upper() for m in _CVE_RE.finditer(text or "")}


def _extract_pkglike_tokens(text: str) -> set[str]:
    """Return lower-case package-ish tokens that look like real
    package names (must contain at least one separator or digit so
    we don't grab every English word)."""
    out: set[str] = set()
    for m in _PKG_RE.finditer((text or "").lower()):
        tok = m.group(1)
        if any(sep in tok for sep in ("-", "_", ".", "/")) or any(ch.isdigit() for ch in tok):
            if len(tok) >= 4:
                out.add(tok)
    return out


def _normalised_edit_distance(a: str, b: str) -> float:
    """Levenshtein normalised by max length. Capped iteration cost
    by truncating both strings to 4000 chars (agent output is rarely
    longer; protects against pathological cases)."""
    a = (a or "")[:4000]
    b = (b or "")[:4000]
    if not a and not b:
        return 0.0
    la, lb = len(a), len(b)
    prev = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    d = prev[lb]
    m = max(la, lb)
    return d / m if m else 0.0


def _evaluate_text(text: str, finding: dict[str, Any]) -> dict[str, Any]:
    if not text:
        return {
            "has_text": False,
            "len": 0,
            "cves_claimed": 0,
            "cves_unsupported": 0,
            "pkgs_claimed": 0,
            "pkgs_unsupported": 0,
        }
    hay = _haystack(finding)
    cves = _extract_cves(text)
    pkgs = _extract_pkglike_tokens(text)
    cves_unsupported = sum(1 for c in cves if c.lower() not in hay)
    pkgs_unsupported = sum(1 for p in pkgs if p not in hay)
    return {
        "has_text": True,
        "len": len(text),
        "cves_claimed": len(cves),
        "cves_unsupported": cves_unsupported,
        "pkgs_claimed": len(pkgs),
        "pkgs_unsupported": pkgs_unsupported,
    }


async def compute_agent_output_eval(
    project_id: str | None = None,
    limit: int | None = 5_000,
) -> dict[str, Any]:
    db = get_database()
    base: dict[str, Any] = {}
    if project_id:
        try:
            base["project_id"] = ObjectId(project_id)
        except Exception:  # noqa: BLE001
            return {"note": "invalid project_id"}

    proj = {
        "_id": 1,
        "project_id": 1,
        "cve_id": 1,
        "package_name": 1,
        "description": 1,
        "title": 1,
        "resolution": 1,
        "rule_id": 1,
        "fixed_version": 1,
        "affected_versions": 1,
        "agent_summary": 1,
        "remediation_suggestion": 1,
        "dedupe_key": 1,
        "kind": 1,
    }

    n_total = 0
    n_with_summary = 0
    n_with_remediation = 0
    summary_stats = {
        "len": [],
        "cves_claimed": [],
        "cves_unsupported": [],
        "pkgs_claimed": [],
        "pkgs_unsupported": [],
    }
    remediation_stats: dict[str, list[float]] = {k: [] for k in summary_stats}
    by_dedupe: dict[str, list[dict[str, Any]]] = {}

    cursor = db.findings.find(base, proj)
    if limit:
        cursor = cursor.limit(int(limit))
    async for f in cursor:
        n_total += 1
        s = (f.get("agent_summary") or "").strip()
        r = (f.get("remediation_suggestion") or "").strip()
        if s:
            n_with_summary += 1
            ev = _evaluate_text(s, f)
            for k in summary_stats:
                summary_stats[k].append(ev[k])
        if r:
            n_with_remediation += 1
            ev2 = _evaluate_text(r, f)
            for k in remediation_stats:
                remediation_stats[k].append(ev2[k])
        dk = f.get("dedupe_key")
        if dk and (s or r):
            by_dedupe.setdefault(str(dk), []).append(
                {"summary": s, "remediation": r}
            )

    def _agg(d: dict[str, list[float]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in d.items():
            if not v:
                out[k + "_mean"] = None
                out[k + "_median"] = None
            else:
                out[k + "_mean"] = round(mean(v), 4)
                out[k + "_median"] = round(median(v), 4)
        return out

    # Hallucination rate = fraction of finding-evaluations with at
    # least one unsupported CVE or package mention.
    s_unsupported = sum(
        1
        for c, p in zip(
            summary_stats["cves_unsupported"], summary_stats["pkgs_unsupported"]
        )
        if c > 0 or p > 0
    )
    r_unsupported = sum(
        1
        for c, p in zip(
            remediation_stats["cves_unsupported"],
            remediation_stats["pkgs_unsupported"],
        )
        if c > 0 or p > 0
    )

    # Consistency proxy: pairwise normalised edit distance within
    # dedupe groups that have ≥2 entries. We average the worst pair per
    # group to summarise drift.
    drifts: list[float] = []
    for entries in by_dedupe.values():
        if len(entries) < 2:
            continue
        # Compare consecutive pairs only (O(n)); good enough.
        worst = 0.0
        for a, b in zip(entries, entries[1:]):
            for key in ("summary", "remediation"):
                d = _normalised_edit_distance(a[key], b[key])
                if d > worst:
                    worst = d
        drifts.append(worst)

    return {
        "scope_project_id": project_id,
        "n_findings_examined": n_total,
        "coverage": {
            "with_agent_summary_rate": round(n_with_summary / n_total, 4)
            if n_total
            else 0.0,
            "with_remediation_rate": round(n_with_remediation / n_total, 4)
            if n_total
            else 0.0,
            "n_with_agent_summary": n_with_summary,
            "n_with_remediation": n_with_remediation,
        },
        "agent_summary": {
            "n": len(summary_stats["len"]),
            **_agg(summary_stats),
            "any_unsupported_rate": (
                round(s_unsupported / n_with_summary, 4)
                if n_with_summary
                else 0.0
            ),
        },
        "remediation_suggestion": {
            "n": len(remediation_stats["len"]),
            **_agg(remediation_stats),
            "any_unsupported_rate": (
                round(r_unsupported / n_with_remediation, 4)
                if n_with_remediation
                else 0.0
            ),
        },
        "consistency": {
            "n_dedupe_groups_with_multiple_outputs": len(drifts),
            "worst_pair_edit_distance_mean": (
                round(mean(drifts), 4) if drifts else None
            ),
            "worst_pair_edit_distance_median": (
                round(median(drifts), 4) if drifts else None
            ),
            "note": (
                "Lower edit distance = agent output stays stable across "
                "rescans of the same finding. >0.4 suggests significant "
                "run-to-run drift."
            ),
        },
        "interpretation": (
            "any_unsupported_rate is a hallucination *upper bound* — a "
            "syntactic check that flags any CVE id / package-shaped token "
            "in agent output that isn't in the input fields. Real "
            "hallucinations are a strict subset."
        ),
    }

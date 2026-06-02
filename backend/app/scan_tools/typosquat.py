"""Typo-squat / starjacking detection (Tier 5 #22).

Heuristic check that runs after SBOM components are persisted. For
each component, compute Damerau-Levenshtein distance against a baked-
in list of popular packages per ecosystem. A component name that's
1–2 edits away from a popular target — but **not** identical to it
— is suspicious.

False positives are inevitable; results land as findings with
`kind=typosquat` and severity capped at `high` (typically `medium`),
so triage queues don't get drowned. The popular-package list is
intentionally short and curated rather than auto-fetched: it
captures the names attackers actually shadow.

PURL ecosystem is the canonical key. Components without a PURL are
classed by the existing `language` field if present, else skipped.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from bson import ObjectId

from app.scan_tools.pkg_name import full_package_name


# Curated popular packages per ecosystem. Keep the lists short — they
# only need to cover the names *attackers actually mimic*. Auto-fetched
# top-1000 lists generate too much noise.
POPULAR: dict[str, set[str]] = {
    "npm": {
        "react", "react-dom", "lodash", "express", "axios", "vue",
        "next", "webpack", "babel-core", "typescript", "moment",
        "chalk", "request", "commander", "uuid", "yargs", "debug",
        "tslib", "rxjs", "jquery", "ws", "redux", "mocha", "jest",
        "eslint", "prettier", "node-fetch", "got", "underscore",
        "ramda", "minimist", "semver",
    },
    "pypi": {
        "requests", "urllib3", "django", "flask", "fastapi", "numpy",
        "pandas", "scipy", "scikit-learn", "tensorflow", "torch",
        "pytest", "boto3", "botocore", "pyyaml", "click", "rich",
        "httpx", "sqlalchemy", "pydantic", "celery", "redis",
        "matplotlib", "pillow", "beautifulsoup4", "lxml", "cryptography",
    },
    "maven": {
        "junit", "guava", "log4j-core", "slf4j-api", "jackson-databind",
        "spring-core", "spring-boot", "commons-lang3", "commons-io",
        "gson", "okhttp", "retrofit", "hibernate-core",
    },
    "rubygems": {
        "rails", "rake", "bundler", "rspec", "nokogiri", "rack",
        "activerecord", "sinatra", "puma", "json", "redis",
    },
    "go": {
        "gin", "echo", "cobra", "viper", "logrus", "zap",
        "testify", "gorm", "go-redis", "fiber",
    },
    "cargo": {
        "serde", "tokio", "reqwest", "clap", "rand", "anyhow",
        "thiserror", "regex", "futures", "chrono",
    },
}

# Soft tells of starjacking (recently-renamed / hijacked package
# patterns). Component name containing any of these tokens lifts the
# severity to `high` even if the distance is 0 (i.e. exact name).
SUSPICIOUS_TOKENS = ("-dev2", "-test", "-temp", "_pkg", "official-")


def _ecosystem(component: dict[str, Any]) -> str | None:
    """Pull the package ecosystem from PURL when present, fall back to
    the SBOM `language` hint, and normalise to our POPULAR keys."""
    purl = (component.get("purl") or "").strip()
    if purl.startswith("pkg:"):
        eco = purl[4:].split("/", 1)[0].lower()
    else:
        eco = (component.get("language") or "").strip().lower()
    if eco in {"py", "python"}:
        eco = "pypi"
    if eco in {"javascript", "js", "node"}:
        eco = "npm"
    if eco in {"java"}:
        eco = "maven"
    if eco in {"ruby"}:
        eco = "rubygems"
    if eco in {"golang"}:
        eco = "go"
    if eco in {"rust"}:
        eco = "cargo"
    return eco if eco in POPULAR else None


def _damerau_levenshtein(a: str, b: str, *, max_distance: int = 3) -> int:
    """Damerau-Levenshtein distance with an early-exit when the row's
    minimum already exceeds `max_distance`. We only care about ≤ 2
    edits, so the cutoff trims long-name comparisons cheaply.

    Uses three rolling rows because the transposition rule needs row
    `i-2`. Returns `max_distance + 1` if the true distance exceeds the
    cap (cheap signal for "not interesting")."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if abs(la - lb) > max_distance:
        return max_distance + 1
    if la == 0:
        return lb
    if lb == 0:
        return la

    # row_minus_2 is None on the first iteration, so transposition only
    # fires from i >= 2.
    row_minus_2: list[int] | None = None
    row_minus_1 = list(range(lb + 1))
    for i in range(1, la + 1):
        cur = [i] + [0] * lb
        row_min = cur[0]
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(
                row_minus_1[j] + 1,        # deletion
                cur[j - 1] + 1,            # insertion
                row_minus_1[j - 1] + cost, # substitution / match
            )
            if (
                row_minus_2 is not None
                and i > 1 and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                cur[j] = min(cur[j], row_minus_2[j - 2] + cost)
            if cur[j] < row_min:
                row_min = cur[j]
        if row_min > max_distance:
            return max_distance + 1
        row_minus_2 = row_minus_1
        row_minus_1 = cur
    return row_minus_1[lb]


def _normalised_name(name: str | None) -> str:
    return (name or "").strip().lower()


def detect_typosquat_findings(
    components: list[dict[str, Any]],
    scan_id: ObjectId,
    project_id: ObjectId,
) -> list[dict[str, Any]]:
    """Build typo-squat finding rows. Returns the list in the same
    shape `finding_sync.sync_findings_for_scan` consumes."""
    if not components:
        return []
    now = datetime.now(timezone.utc)
    rows: list[dict[str, Any]] = []
    for c in components:
        # Use the scoped form (e.g. `@astrojs/check`) so legitimate
        # scoped packages don't compare bare-basename against popular
        # unscoped names. A scoped name is at least 2 edits away from
        # any unscoped popular target, so the DL≤2 gate naturally
        # filters them out — which is the point.
        full_name = full_package_name(c)
        name = _normalised_name(full_name or c.get("name"))
        if not name:
            continue
        eco = _ecosystem(c)
        if not eco:
            continue
        targets = POPULAR.get(eco) or set()
        if name in targets:
            # Genuine popular package — never flag.
            continue
        suspicious_token = any(tok in name for tok in SUSPICIOUS_TOKENS)

        # Path 1 — DL ≤ 2 against a popular name (classic typosquat).
        best_target: str | None = None
        best_distance = 99
        for target in targets:
            d = _damerau_levenshtein(name, target, max_distance=2)
            if d < best_distance:
                best_distance = d
                best_target = target

        is_typosquat = best_target is not None and 0 < best_distance <= 2

        # Path 2 — starjacking: a popular name appears as a substring of
        # the component name AND a suspicious token is present. Catches
        # `official-react`, `react-dev2`, `_pkg`-suffixed clones.
        starjacking_target: str | None = None
        if suspicious_token:
            for target in sorted(targets, key=len, reverse=True):
                if len(target) >= 4 and target in name:
                    starjacking_target = target
                    break

        if not is_typosquat and starjacking_target is None:
            continue

        if starjacking_target is not None:
            best_target = starjacking_target
            best_distance = max(best_distance, 2)

        severity = "high" if (best_distance == 1 or suspicious_token) else "medium"

        ident = f"typosquat::{eco}::{name}"
        rule_id = f"VW-TYPOSQUAT-{eco.upper()}"
        rows.append(
            {
                "scan_id": scan_id,
                "project_id": project_id,
                "component_id": c.get("_id"),
                "cve_id": None,
                "kind": "typosquat",
                "rule_id": rule_id,
                "title": f"Possible typo-squat: {name} ↔ {best_target}",
                "description": (
                    f"Component `{name}` ({eco}) is {best_distance} edit(s) "
                    f"away from the popular package `{best_target}`. "
                    f"Verify the publisher / GitHub repo / download counts "
                    f"before trusting this dependency."
                ),
                "resolution": (
                    f"If you intended `{best_target}`, replace the dependency. "
                    f"If `{name}` is genuinely a separate project, mark this "
                    f"finding as false_positive to suppress future scans."
                ),
                "package_name": name,
                "severity": severity,
                "cvss_score": None,
                "affected_versions": c.get("version"),
                "fixed_version": None,
                "file_path": None,
                "start_line": None,
                "end_line": None,
                "analysis_scope": "typosquat",
                "finding_source": "typosquat",
                "dependency_depth": None,
                "path_signature": ident,
                "status": "open",
                "reachability": "unknown",
                "exploit_maturity": None,
                "pr_url": None,
                "pr_number": None,
                "agent_summary": None,
                "remediation_suggestion": None,
                "assigned_to": None,
                "notes": [],
                "created_at": now,
                "updated_at": now,
            }
        )
    return rows

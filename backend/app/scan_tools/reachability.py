"""Lightweight import-based reachability analysis (FR-06).

Goal: distinguish "package is in lockfile but never imported" (probably
unreachable) from "package is imported by application source" (reachable).
This is intentionally a *heuristic*, not a sound call-graph analysis — full
reachability would require per-language AST + dynamic dispatch resolution,
which is out of scope. The signal is good enough to push the Classifier off
"all CVSS, no context" prioritisation.

Outputs three values for each finding:
- "reachable"     — package name appears in an import-like statement under repo source
- "unreachable"   — package is present in dependency graph but never imported
- "unknown"       — could not infer (no recognised ecosystem; no source files
                    scanned for that ecosystem; or package name is too generic)

Per-ecosystem regexes:
- npm     : `from "pkg"`, `from 'pkg'`, `require("pkg")`, `import "pkg"`
- pypi    : `import pkg`, `from pkg import …`  (uses pkg→module heuristic)
- golang  : `"github.com/x/y"` import lines
- maven   : Java `import com.x.y.…`  (only top-level group fragment is checked)
- composer: PHP `use Vendor\\Name\\…`
- gem     : `require 'pkg'`, `require "pkg"`

For ecosystems not enumerated above we return "unknown" — better than
guessing "unreachable" and hiding a real risk.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

# Source files we'll bother scanning. Limits IO; anything else is binary/data/build.
_EXTENSIONS = {
    "npm": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"),
    "pypi": (".py",),
    "golang": (".go",),
    "maven": (".java", ".kt", ".scala"),
    "composer": (".php",),
    "gem": (".rb",),
}

# Skip these directories entirely — they explode IO and are not application source.
_IGNORE_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".gradle",
    ".idea",
    ".vscode",
    "site-packages",
    "bower_components",
}

# Per-file size cap. Reachability is a token grep; a 5MB minified bundle adds
# zero signal and a lot of cost.
_MAX_FILE_BYTES = 256 * 1024


def _max_files_per_ecosystem() -> int:
    """NFR P-05: cap the per-ecosystem walk so a 20k-file monorepo can't burn
    minutes of worker time scanning vendored test fixtures. Read lazily so the
    value can be tuned at runtime (test / dev)."""
    try:
        from app.system_tuning.service import get_effective_system_tuning_sync

        v = int(get_effective_system_tuning_sync().reachability_max_files_per_ecosystem)
        return max(500, v)
    except Exception:
        return 5000


def _purl_ecosystem(purl: str | None) -> str | None:
    """Map a PURL like `pkg:npm/lodash@4.17.21` to our internal ecosystem key."""
    if not purl or not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    rest = purl[4:]
    typ = rest.split("/")[0].split("@")[0].lower() if rest else ""
    mapping = {
        "npm": "npm",
        "pypi": "pypi",
        "golang": "golang",
        "go": "golang",
        "maven": "maven",
        "composer": "composer",
        "gem": "gem",
    }
    return mapping.get(typ)


def _ecosystem_from_finding(row: dict[str, Any]) -> str | None:
    """Best-effort: derive ecosystem from PURL on the row, then from analysis_scope."""
    eco = _purl_ecosystem(row.get("purl"))
    if eco:
        return eco
    # `language` field on SBOM components carries `npm` / `pypi` / etc.
    lang = (row.get("language") or "").strip().lower() or None
    if lang in {"npm", "pypi", "golang", "go", "maven", "composer", "gem"}:
        return "golang" if lang == "go" else lang
    return None


def _python_module_name(pkg: str) -> str:
    """PyPI `requests` → `requests`; `python-jose` → `jose` (best-effort)."""
    p = pkg.strip().lower()
    if not p:
        return p
    # Common rename: foo-bar → foo_bar; "python-foo" / "py-foo" → foo
    p = p.removeprefix("python-").removeprefix("py-")
    return p.replace("-", "_")


def _build_regexes(ecosystem: str, package_name: str) -> list[re.Pattern[str]]:
    pkg = package_name.strip()
    if not pkg:
        return []
    esc = re.escape(pkg)
    if ecosystem == "npm":
        # match: from 'pkg', from "pkg/sub", require('pkg'), import "pkg"
        return [
            re.compile(rf"""(?:from|require\s*\()\s*['"]{esc}(?:/[^'"\n]*)?['"]"""),
            re.compile(rf"""\bimport\s+(?:[^'"\n]+from\s+)?['"]{esc}(?:/[^'"\n]*)?['"]"""),
        ]
    if ecosystem == "pypi":
        mod = re.escape(_python_module_name(pkg))
        if not mod:
            return []
        return [
            re.compile(rf"^\s*import\s+{mod}(?:\.|\s|$)", re.MULTILINE),
            re.compile(rf"^\s*from\s+{mod}(?:\.|\s)", re.MULTILINE),
        ]
    if ecosystem == "golang":
        # Go imports use the full path; allow any subpackage suffix.
        return [re.compile(rf"""['"]{esc}(?:/[^'"\n]*)?['"]""")]
    if ecosystem == "maven":
        # Maven coords are group:artifact; if package_name is a coord, take group only.
        head = pkg.split(":", 1)[0]
        if not head:
            return []
        h = re.escape(head)
        return [re.compile(rf"^\s*import\s+{h}(?:\.|\s)", re.MULTILINE)]
    if ecosystem == "composer":
        # PHP "vendor/name" → namespace usually `Vendor\Name\…`
        head = pkg.split("/", 1)[0]
        if not head:
            return []
        h = re.escape(head)
        return [re.compile(rf"^\s*use\s+{h}\\\w+", re.MULTILINE | re.IGNORECASE)]
    if ecosystem == "gem":
        return [re.compile(rf"""require\s+['"]{esc}(?:/[^'"\n]*)?['"]""")]
    return []


def _iter_source_files(repo_root: Path, exts: tuple[str, ...]):
    """Yield Path objects for files under repo_root with one of `exts`, skipping
    noise dirs. Hard-capped by `reachability_max_files_per_ecosystem` (P-05)."""
    if not repo_root.is_dir():
        return
    cap = _max_files_per_ecosystem()
    emitted = 0
    stack: list[Path] = [repo_root]
    while stack:
        d = stack.pop()
        try:
            entries = list(d.iterdir())
        except (OSError, PermissionError):
            continue
        for p in entries:
            try:
                name = p.name
                if p.is_dir():
                    if name in _IGNORE_DIRS or name.startswith("."):
                        continue
                    stack.append(p)
                    continue
                if not name.lower().endswith(exts):
                    continue
                try:
                    if p.stat().st_size > _MAX_FILE_BYTES:
                        continue
                except OSError:
                    continue
                yield p
                emitted += 1
                if emitted >= cap:
                    return
            except OSError:
                continue


def _scan_for_patterns(files: list[Path], patterns: list[re.Pattern[str]]) -> bool:
    """True as soon as any pattern matches any file."""
    for fp in files:
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except (OSError, UnicodeError):
            continue
        for pat in patterns:
            if pat.search(text):
                return True
    return False


def classify_reachability(
    *,
    repo_root: Path,
    rows: list[dict[str, Any]],
    components: list[dict[str, Any]] | None = None,
) -> int:
    """Set `reachability` on each row in-place. Returns the number of rows touched.

    `components` (the SBOM rows) is optional — we use it to look up `purl`/`language`
    when the finding row doesn't carry that ecosystem hint itself.
    """
    if not rows or not repo_root.is_dir():
        return 0

    pkg_to_eco: dict[str, str] = {}
    if components:
        for c in components:
            name = (c.get("name") or "").strip().lower()
            if not name:
                continue
            eco = _purl_ecosystem(c.get("purl")) or (
                (c.get("language") or "").strip().lower() or None
            )
            if eco == "go":
                eco = "golang"
            if eco and name not in pkg_to_eco:
                pkg_to_eco[name] = eco

    # Bucket rows by (ecosystem, package_name) so we scan source once per package.
    bucket: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        pkg = (row.get("package_name") or "").strip().lower()
        if not pkg:
            row.setdefault("reachability", "unknown")
            continue
        eco = _ecosystem_from_finding(row) or pkg_to_eco.get(pkg)
        if not eco:
            row["reachability"] = "unknown"
            continue
        bucket.setdefault((eco, pkg), []).append(row)

    if not bucket:
        return 0

    # Cache file-list per ecosystem (one walk).
    files_by_eco: dict[str, list[Path]] = {}
    touched = 0

    for (eco, pkg), pkg_rows in bucket.items():
        if eco not in files_by_eco:
            exts = _EXTENSIONS.get(eco)
            if not exts:
                files_by_eco[eco] = []
            else:
                files_by_eco[eco] = list(_iter_source_files(repo_root, exts))

        files = files_by_eco[eco]
        if not files:
            for r in pkg_rows:
                r["reachability"] = "unknown"
            continue

        patterns = _build_regexes(eco, pkg_rows[0].get("package_name") or pkg)
        if not patterns:
            for r in pkg_rows:
                r["reachability"] = "unknown"
            continue

        result = "reachable" if _scan_for_patterns(files, patterns) else "unreachable"
        for r in pkg_rows:
            r["reachability"] = result
            touched += 1

    return touched

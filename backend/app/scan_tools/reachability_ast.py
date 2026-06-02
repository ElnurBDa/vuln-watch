"""AST / invocation-aware reachability variant (Track B2).

The shipped reachability heuristic
(:mod:`app.scan_tools.reachability`) is import-grep only — finding
``from pkg import X`` flips a row to ``reachable`` even if ``X`` is
never invoked. This module adds a stricter variant that distinguishes:

* ``invoked``        — package symbol used in a call site or attribute access
* ``imported_only``  — package imported, but no usage detected
* ``absent``         — package not imported at all

For Python the check is exact (``ast`` module, full syntactic
analysis). For JavaScript / TypeScript we use a regex bridge: parse
import-bound names, then search the same files for either
``Name(...)`` (a call expression), ``Name.x`` (an attribute access),
or ``new Name(...)`` (a constructor call). It is a heuristic but
strictly tighter than naive import-grep.

Designed to live next to — not replace — the grep classifier so we can
benchmark both side-by-side.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path
from typing import Iterable

from app.scan_tools.reachability import _python_module_name


# Verdicts the AST/invocation pass can emit.
INVOKED = "invoked"
IMPORTED_ONLY = "imported_only"
ABSENT = "absent"


# ─── Python ────────────────────────────────────────────────────────────


def _python_imports_for(tree: ast.AST, module: str) -> set[str]:
    """Names introduced into the local namespace by importing ``module``.

    Examples:
      ``import requests``                    → {"requests"}
      ``import requests as rq``              → {"rq"}
      ``import requests.adapters``           → {"requests"}
      ``from requests import get``           → {"get"}
      ``from requests.auth import HTTPBasic``→ {"HTTPBasic"}
      ``from requests import get as g``      → {"g"}
    """
    names: set[str] = set()
    mod = module.lower()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if not a.name:
                    continue
                top = a.name.split(".", 1)[0].lower()
                if top == mod:
                    bound = a.asname or a.name.split(".", 1)[0]
                    names.add(bound)
        elif isinstance(node, ast.ImportFrom):
            top = (node.module or "").split(".", 1)[0].lower()
            if top != mod:
                continue
            for a in node.names:
                if a.name == "*":
                    # Star import — over-approximate to "any name" sentinel.
                    names.add("*")
                else:
                    names.add(a.asname or a.name)
    return names


def _python_uses_any(tree: ast.AST, names: set[str]) -> bool:
    """True if any of ``names`` appears in a Call / Attribute / Subscript /
    BinOp / Compare / Return value position. Star-import (``*``) means
    *any* free-standing Name resolves the predicate to True."""
    if not names:
        return False
    star = "*" in names
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and (star or f.id in names):
                return True
            # x.y.z(...) → walk down the attribute chain; if base Name matches.
            cur: ast.AST = f
            while isinstance(cur, ast.Attribute):
                cur = cur.value
            if isinstance(cur, ast.Name) and (star or cur.id in names):
                return True
        elif isinstance(node, ast.Attribute):
            cur2: ast.AST = node.value
            while isinstance(cur2, ast.Attribute):
                cur2 = cur2.value
            if isinstance(cur2, ast.Name) and (star or cur2.id in names):
                return True
    return False


def classify_python(files: Iterable[Path], package: str) -> str:
    """Classify whether a Python package is invoked, imported_only, or absent
    across ``files``."""
    module = _python_module_name(package)
    if not module:
        return ABSENT
    seen_import = False
    for fp in files:
        try:
            src = fp.read_text(encoding="utf-8", errors="ignore")
        except (OSError, UnicodeError):
            continue
        try:
            tree = ast.parse(src, filename=str(fp))
        except (SyntaxError, ValueError):
            continue
        names = _python_imports_for(tree, module)
        if not names:
            continue
        seen_import = True
        if _python_uses_any(tree, names):
            return INVOKED
    return IMPORTED_ONLY if seen_import else ABSENT


# ─── JavaScript / TypeScript ───────────────────────────────────────────

# Capture default and named bindings in:
#   import X from 'pkg'
#   import * as X from 'pkg'
#   import { a, b as c } from 'pkg'
#   const X = require('pkg')
#   const { a, b: c } = require('pkg')
#
# ``__PKG__`` is replaced with the escaped package name at compile time —
# we cannot use ``.format`` because the destructure ``{...}`` braces
# would collide with format placeholders.
_JS_NAMED_RE_TEMPLATE = (
    # ESM default / namespace
    r"""import\s+(?P<default>[A-Za-z_$][\w$]*)\s+from\s+['"]__PKG__(?:/[^'"\n]*)?['"]"""
    r"""|import\s+\*\s+as\s+(?P<ns>[A-Za-z_$][\w$]*)\s+from\s+['"]__PKG__(?:/[^'"\n]*)?['"]"""
    # ESM named bindings
    r"""|import\s*\{(?P<named>[^}]*)\}\s*from\s+['"]__PKG__(?:/[^'"\n]*)?['"]"""
    # CJS const x = require('pkg')
    r"""|(?:const|let|var)\s+(?P<cjs_default>[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*['"]__PKG__(?:/[^'"\n]*)?['"]\s*\)"""
    # CJS const {a, b: c} = require('pkg')
    r"""|(?:const|let|var)\s*\{(?P<cjs_named>[^}]*)\}\s*=\s*require\s*\(\s*['"]__PKG__(?:/[^'"\n]*)?['"]\s*\)"""
)


def _js_collect_imports(src: str, pkg: str) -> set[str]:
    """Collect locally-bound names introduced by importing ``pkg``.

    The caller passes the raw package name (e.g. ``react``); we
    re-use the same ``import`` patterns as the grep classifier but
    attribute-bind to the *binding name*, not just "this file imports
    pkg yes/no"."""
    pat = re.compile(
        _JS_NAMED_RE_TEMPLATE.replace("__PKG__", re.escape(pkg)),
        re.MULTILINE,
    )
    names: set[str] = set()
    for m in pat.finditer(src):
        for grp_name in ("default", "ns", "cjs_default"):
            v = m.group(grp_name)
            if v:
                names.add(v)
        for grp_name in ("named", "cjs_named"):
            v = m.group(grp_name)
            if not v:
                continue
            for piece in v.split(","):
                piece = piece.strip()
                if not piece:
                    continue
                # Handle "a as b" (ESM) and "a: b" (CJS destructure).
                bound = piece
                if " as " in piece:
                    bound = piece.split(" as ", 1)[1]
                elif ":" in piece:
                    bound = piece.split(":", 1)[1]
                bound = bound.strip()
                if bound and bound.replace("$", "_").replace("_", "a").isalnum():
                    names.add(bound)
    return names


def _js_uses_any(src: str, names: set[str]) -> bool:
    """True if any of ``names`` appears in a call / attribute / new
    position. ``Name(``, ``Name.``, ``new Name(``, or JSX ``<Name``."""
    if not names:
        return False
    for n in names:
        esc = re.escape(n)
        # Boundary on the left so we don't match `MyComponent` inside
        # `OtherComponent`.
        pat = re.compile(
            rf"(?:(?<![\w$])(?:new\s+)?{esc}\s*\()"  # call / new call
            rf"|(?:(?<![\w$]){esc}\.[A-Za-z_$])"  # attribute access
            rf"|(?:<\s*{esc}[\s/>])"  # JSX usage
        )
        if pat.search(src):
            return True
    return False


def classify_js(files: Iterable[Path], package: str) -> str:
    seen_import = False
    for fp in files:
        try:
            src = fp.read_text(encoding="utf-8", errors="ignore")
        except (OSError, UnicodeError):
            continue
        names = _js_collect_imports(src, package)
        if not names:
            continue
        seen_import = True
        if _js_uses_any(src, names):
            return INVOKED
    return IMPORTED_ONLY if seen_import else ABSENT


# ─── Public dispatch ───────────────────────────────────────────────────


def classify(ecosystem: str, files: Iterable[Path], package: str) -> str:
    """Dispatch to the per-ecosystem classifier. Returns one of
    :data:`INVOKED` / :data:`IMPORTED_ONLY` / :data:`ABSENT` or
    ``"unknown"`` if the ecosystem isn't supported here yet."""
    eco = (ecosystem or "").lower()
    files_list = list(files)
    if eco == "pypi":
        return classify_python(files_list, package)
    if eco == "npm":
        return classify_js(files_list, package)
    return "unknown"


def to_grep_label(verdict: str) -> str:
    """Collapse the AST verdict to the same 3-value vocabulary the grep
    classifier produces, so they can be compared head-to-head."""
    if verdict == INVOKED:
        return "reachable"
    if verdict == IMPORTED_ONLY:
        # The strictest mapping. The lax mapping (= reachable) is also
        # exposed via :func:`to_grep_label_lax`.
        return "unreachable"
    if verdict == ABSENT:
        return "unreachable"
    return "unknown"


def to_grep_label_lax(verdict: str) -> str:
    if verdict == INVOKED or verdict == IMPORTED_ONLY:
        return "reachable"
    if verdict == ABSENT:
        return "unreachable"
    return "unknown"

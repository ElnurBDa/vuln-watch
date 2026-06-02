"""Labelled benchmark cases for reachability classifiers (Track B1).

Each case is a tuple ``(case_id, ecosystem, package, sources,
ground_truth)`` where:

* ``sources``: dict[str, str] — relative path → file contents.
  Synthetic mini-repos written inline so the benchmark is fully
  reproducible and lives in version control (no external fixtures).
* ``ground_truth``: ``"reachable"`` if the package's API is actually
  invoked / used somewhere in ``sources``, ``"unreachable"`` otherwise
  (imported-but-never-called counts as ``unreachable`` under the strict
  interpretation; ``"reachable"`` under the lax one).

The labels reflect the **strict** semantic — the question we want the
classifier to answer is "is this code path real, executable risk?",
not "is the package mentioned anywhere".
"""

from __future__ import annotations

from typing import NamedTuple


class BenchCase(NamedTuple):
    case_id: str
    ecosystem: str  # "pypi" | "npm"
    package: str
    sources: dict[str, str]
    ground_truth: str  # "reachable" | "unreachable"
    note: str


# ─── Python cases ──────────────────────────────────────────────────────

PYTHON_CASES: list[BenchCase] = [
    BenchCase(
        case_id="py-reachable-direct-call",
        ecosystem="pypi",
        package="requests",
        sources={
            "app.py": (
                "import requests\n"
                "def fetch(u):\n"
                "    return requests.get(u).text\n"
            ),
        },
        ground_truth="reachable",
        note="canonical reachable: import + direct call",
    ),
    BenchCase(
        case_id="py-reachable-aliased",
        ecosystem="pypi",
        package="requests",
        sources={
            "client.py": (
                "import requests as rq\n"
                "def fetch(u):\n"
                "    return rq.get(u).status_code\n"
            ),
        },
        ground_truth="reachable",
        note="aliased import — grep still resolves, AST resolves",
    ),
    BenchCase(
        case_id="py-reachable-from-import",
        ecosystem="pypi",
        package="requests",
        sources={
            "auth.py": (
                "from requests.auth import HTTPBasicAuth\n"
                "def make_auth(u, p): return HTTPBasicAuth(u, p)\n"
            ),
        },
        ground_truth="reachable",
        note="from-import + invocation",
    ),
    BenchCase(
        case_id="py-imported-but-never-called",
        ecosystem="pypi",
        package="requests",
        sources={
            "deadcode.py": (
                "# Stale import left over from a refactor.\n"
                "import requests  # noqa: F401\n"
                "def add(a, b):\n"
                "    return a + b\n"
            ),
        },
        ground_truth="unreachable",
        note="strict label: imported but never invoked",
    ),
    BenchCase(
        case_id="py-imported-only-from-form",
        ecosystem="pypi",
        package="requests",
        sources={
            "leftover.py": (
                "from requests import get  # noqa: F401\n"
                "VERSION = '1.0'\n"
            ),
        },
        ground_truth="unreachable",
        note="strict label: from-import bound but never used",
    ),
    BenchCase(
        case_id="py-absent",
        ecosystem="pypi",
        package="requests",
        sources={
            "math_only.py": (
                "import math\n"
                "def root(x): return math.sqrt(x)\n"
            ),
        },
        ground_truth="unreachable",
        note="package not present at all",
    ),
    BenchCase(
        case_id="py-reachable-rename-dash",
        ecosystem="pypi",
        package="python-jose",
        sources={
            "jwt.py": (
                "from jose import jwt\n"
                "def decode(t, k): return jwt.decode(t, k, algorithms=['HS256'])\n"
            ),
        },
        ground_truth="reachable",
        note="distribution name → module name rename (python-jose → jose)",
    ),
    BenchCase(
        case_id="py-reachable-attr-only",
        ecosystem="pypi",
        package="numpy",
        sources={
            "stats.py": (
                "import numpy as np\n"
                "PI = np.pi\n"
            ),
        },
        ground_truth="reachable",
        note="attribute access, no call — still real usage",
    ),
    BenchCase(
        case_id="py-reachable-star-import",
        ecosystem="pypi",
        package="math",
        sources={
            "compute.py": (
                "from math import *\n"
                "def hypot(a, b): return sqrt(a*a + b*b)\n"
            ),
        },
        ground_truth="reachable",
        note="star import — must over-approximate",
    ),
    BenchCase(
        case_id="py-noisy-comment-only",
        ecosystem="pypi",
        package="requests",
        sources={
            "docs.py": (
                "# We considered using `import requests` here but settled\n"
                "# on urllib3 instead.\n"
                "import urllib3\n"
                "def get(u): return urllib3.PoolManager().request('GET', u)\n"
            ),
        },
        ground_truth="unreachable",
        note=(
            "regression case — naive grep can match `import requests` in a "
            "comment; AST is exact"
        ),
    ),
]

# ─── JavaScript cases ──────────────────────────────────────────────────

JS_CASES: list[BenchCase] = [
    BenchCase(
        case_id="js-reachable-default",
        ecosystem="npm",
        package="lodash",
        sources={
            "src/index.js": (
                "import _ from 'lodash';\n"
                "export const flat = (a) => _.flatten(a);\n"
            ),
        },
        ground_truth="reachable",
        note="default import + invocation",
    ),
    BenchCase(
        case_id="js-reachable-named",
        ecosystem="npm",
        package="lodash",
        sources={
            "src/util.js": (
                "import { debounce } from 'lodash';\n"
                "export const slow = debounce(() => {}, 200);\n"
            ),
        },
        ground_truth="reachable",
        note="named import + call",
    ),
    BenchCase(
        case_id="js-reachable-cjs",
        ecosystem="npm",
        package="express",
        sources={
            "server.js": (
                "const express = require('express');\n"
                "const app = express();\n"
                "app.listen(3000);\n"
            ),
        },
        ground_truth="reachable",
        note="CommonJS require + invocation",
    ),
    BenchCase(
        case_id="js-reachable-jsx",
        ecosystem="npm",
        package="react",
        sources={
            "src/App.jsx": (
                "import React from 'react';\n"
                "export default function App() { return <div>hi</div>; }\n"
            ),
        },
        ground_truth="reachable",
        note="React: imported, no plain call but JSX is invocation",
    ),
    BenchCase(
        case_id="js-imported-but-never-used",
        ecosystem="npm",
        package="moment",
        sources={
            "src/legacy.js": (
                "import moment from 'moment';\n"
                "export const NAME = 'app';\n"
            ),
        },
        ground_truth="unreachable",
        note="dead import",
    ),
    BenchCase(
        case_id="js-absent",
        ecosystem="npm",
        package="moment",
        sources={
            "src/clean.js": (
                "import { useState } from 'react';\n"
                "export const X = useState;\n"
            ),
        },
        ground_truth="unreachable",
        note="package not present",
    ),
    BenchCase(
        case_id="js-reachable-namespace-import",
        ecosystem="npm",
        package="lodash",
        sources={
            "src/group.ts": (
                "import * as _ from 'lodash';\n"
                "export const sum = (a) => _.sum(a);\n"
            ),
        },
        ground_truth="reachable",
        note="namespace import + member call",
    ),
    BenchCase(
        case_id="js-reachable-cjs-destructure",
        ecosystem="npm",
        package="path",
        sources={
            "src/p.js": (
                "const { join } = require('path');\n"
                "module.exports = (a, b) => join(a, b);\n"
            ),
        },
        ground_truth="reachable",
        note="CJS destructured + call",
    ),
    BenchCase(
        case_id="js-noisy-only-string-mention",
        ecosystem="npm",
        package="moment",
        sources={
            "src/banner.js": (
                "// Migration note: 'moment' was removed in v2.\n"
                "export const TZ = 'UTC';\n"
            ),
        },
        ground_truth="unreachable",
        note="string mention only — naive grep over comments would mis-fire",
    ),
]


ALL_CASES: list[BenchCase] = PYTHON_CASES + JS_CASES

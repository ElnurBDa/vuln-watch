"""Labelled typo-squat benchmark cases (Track C1).

Each case is a tuple
``(case_id, ecosystem, candidate, target, label, note, meta?)``:

* ``candidate`` — the package name we want to classify.
* ``target`` — the legitimate popular package the candidate could be
  squatting (only used as the "expected match" label when the case is
  ``positive``; for negatives we pair with a *similar but legitimate*
  popular name).
* ``label`` — ``"squat"`` if this is a known / canonical typo-squat,
  ``"benign"`` if this is a real, distinct package that happens to
  share characters with a popular one (false-positive bait).
* ``meta`` — optional registry metadata stub used by the meta-aware
  signals (download_count, account_age_days,
  recent_ownership_transfer). Hand-encoded for the synthetic cases so
  the ensemble can be evaluated without real registry calls.

Sources for the ``squat`` set: GitHub Security advisories (``MAL-*``),
public Sonatype / Snyk write-ups, npm-removal logs, and historical
PyPI typo-squat post-mortems. Sources for the ``benign`` set: real
popular packages whose names look squat-y but were not, plus common
suffix-extension patterns (``-toolbelt``, ``-cache-adapter``, …).

Names are kept lower-case canonical. Case-id prefix indicates
ecosystem.
"""

from __future__ import annotations

from typing import NamedTuple


class TypoCase(NamedTuple):
    case_id: str
    ecosystem: str
    candidate: str
    target: str
    label: str  # "squat" | "benign"
    note: str
    meta: dict | None = None


# ─── Known disclosed typo-squats / starjacking incidents ───────────────

SQUAT_CASES: list[TypoCase] = [
    # npm
    TypoCase(
        "npm-crossenv",
        "npm",
        "crossenv",
        "cross-env",
        "squat",
        "2017 npm crossenv: missing hyphen, exfiltrated env vars",
        {"download_count": 50, "account_age_days": 5, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-jquery-cookie",
        "npm",
        "jquerycookie",
        "jquery",
        "squat",
        "missing hyphen + jquery substring; classic squat shape",
        {"download_count": 100, "account_age_days": 12, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-electorn",
        "npm",
        "electorn",
        "electron",
        "squat",
        "letter transposition; popular base",
        {"download_count": 40, "account_age_days": 3, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-officialreact",
        "npm",
        "official-react",
        "react",
        "squat",
        "starjacking via 'official-' prefix",
        {"download_count": 8, "account_age_days": 2, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-loadash",
        "npm",
        "loadash",
        "lodash",
        "squat",
        "single transposition of 'lodash'",
        {"download_count": 22, "account_age_days": 8, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-axious",
        "npm",
        "axious",
        "axios",
        "squat",
        "extra letter typosquat",
        {"download_count": 14, "account_age_days": 4, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-ws-dev2",
        "npm",
        "ws-dev2",
        "ws",
        "squat",
        "suspicious '-dev2' suffix on a 2-letter popular name",
        {"download_count": 5, "account_age_days": 1, "recent_ownership_transfer": True},
    ),
    TypoCase(
        "npm-react.dom",
        "npm",
        "react.dom",
        "react-dom",
        "squat",
        "separator collision: dot vs hyphen, normalised name identical",
        {"download_count": 0, "account_age_days": 0, "recent_ownership_transfer": False},
    ),
    # pypi
    TypoCase(
        "pypi-urllib",
        "pypi",
        "urllib",
        "urllib3",
        "squat",
        "well-known PyPI squat: 'urllib' (sans 3) shadowed urllib3 in 2017",
        {"download_count": 120, "account_age_days": 7, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-djanga",
        "pypi",
        "djanga",
        "django",
        "squat",
        "single letter swap",
        {"download_count": 30, "account_age_days": 5, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-reqests",
        "pypi",
        "reqests",
        "requests",
        "squat",
        "missing letter typo",
        {"download_count": 18, "account_age_days": 2, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-numpyy",
        "pypi",
        "numpyy",
        "numpy",
        "squat",
        "trailing-letter typo",
        {"download_count": 7, "account_age_days": 1, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-flask-util",
        "pypi",
        "flask_util",
        "flask",
        "squat",
        "underscore + descriptive suffix; squat brand pattern",
        {"download_count": 10, "account_age_days": 3, "recent_ownership_transfer": True},
    ),
    TypoCase(
        "pypi-pyyamll",
        "pypi",
        "pyyamll",
        "pyyaml",
        "squat",
        "double-letter typosquat",
        {"download_count": 3, "account_age_days": 0, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-tensorrflow",
        "pypi",
        "tensorrflow",
        "tensorflow",
        "squat",
        "double-r typosquat on a high-value brand",
        {"download_count": 4, "account_age_days": 1, "recent_ownership_transfer": False},
    ),
    # maven / gem / cargo / go (smaller)
    TypoCase(
        "maven-junitt",
        "maven",
        "junitt",
        "junit",
        "squat",
        "trailing-letter on test framework",
        {"download_count": 2, "account_age_days": 0, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "rubygems-railz",
        "rubygems",
        "railz",
        "rails",
        "squat",
        "letter swap on rails",
        {"download_count": 6, "account_age_days": 2, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "go-cobra-dev2",
        "go",
        "cobra-dev2",
        "cobra",
        "squat",
        "suspicious '-dev2' suffix",
        {"download_count": 1, "account_age_days": 0, "recent_ownership_transfer": True},
    ),
    TypoCase(
        "cargo-tokioo",
        "cargo",
        "tokioo",
        "tokio",
        "squat",
        "double-o typosquat on rust async runtime",
        {"download_count": 2, "account_age_days": 1, "recent_ownership_transfer": False},
    ),
]


# ─── Benign look-alikes (false-positive bait) ──────────────────────────

BENIGN_CASES: list[TypoCase] = [
    # npm — popular packages whose names look near-popular but are real.
    TypoCase(
        "npm-preact",
        "npm",
        "preact",
        "react",
        "benign",
        "preact is a real, well-known alternative — DL=2 from react",
        {"download_count": 8_000_000, "account_age_days": 3000, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-axios-cache-adapter",
        "npm",
        "axios-cache-adapter",
        "axios",
        "benign",
        "common ecosystem extension; substring is fine here",
        {"download_count": 4_500_000, "account_age_days": 2200, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-react-native",
        "npm",
        "react-native",
        "react",
        "benign",
        "official Facebook/Meta package — substring of react",
        {"download_count": 11_000_000, "account_age_days": 3500, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-redux-thunk",
        "npm",
        "redux-thunk",
        "redux",
        "benign",
        "substring extension; real and trusted",
        {"download_count": 9_000_000, "account_age_days": 3300, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-jest-environment",
        "npm",
        "jest-environment-jsdom",
        "jest",
        "benign",
        "official Jest sub-package — substring present, large downloads",
        {"download_count": 30_000_000, "account_age_days": 2800, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "npm-date-fns",
        "npm",
        "date-fns",
        "moment",
        "benign",
        "competitor package, no name overlap — pure FP bait",
        {"download_count": 25_000_000, "account_age_days": 2500, "recent_ownership_transfer": False},
    ),
    # pypi
    TypoCase(
        "pypi-requests-toolbelt",
        "pypi",
        "requests-toolbelt",
        "requests",
        "benign",
        "official `requests` extension — substring of popular target",
        {"download_count": 30_000_000, "account_age_days": 3500, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-django-rest",
        "pypi",
        "djangorestframework",
        "django",
        "benign",
        "well-known DRF — high downloads, substring present",
        {"download_count": 25_000_000, "account_age_days": 3500, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-numpy-financial",
        "pypi",
        "numpy-financial",
        "numpy",
        "benign",
        "real numpy spinout — substring + hyphen extension",
        {"download_count": 1_000_000, "account_age_days": 2200, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-pillow-simd",
        "pypi",
        "pillow-simd",
        "pillow",
        "benign",
        "performance-tuned drop-in for pillow",
        {"download_count": 800_000, "account_age_days": 2400, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-fastapi-users",
        "pypi",
        "fastapi-users",
        "fastapi",
        "benign",
        "real auth lib — extends fastapi name, large downloads",
        {"download_count": 2_500_000, "account_age_days": 1800, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "pypi-rich-click",
        "pypi",
        "rich-click",
        "click",
        "benign",
        "blends two popular names but is a real package",
        {"download_count": 3_000_000, "account_age_days": 1500, "recent_ownership_transfer": False},
    ),
    # maven / gem / go / cargo
    TypoCase(
        "maven-junit-jupiter",
        "maven",
        "junit-jupiter",
        "junit",
        "benign",
        "JUnit 5 — substring of junit by design",
        {"download_count": 50_000_000, "account_age_days": 2700, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "go-gin-cors",
        "go",
        "gin-cors",
        "gin",
        "benign",
        "Gin middleware extension; substring + hyphen",
        {"download_count": 2_000_000, "account_age_days": 2300, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "rubygems-rspec-mocks",
        "rubygems",
        "rspec-mocks",
        "rspec",
        "benign",
        "official rspec module — substring of rspec",
        {"download_count": 8_000_000, "account_age_days": 3200, "recent_ownership_transfer": False},
    ),
    TypoCase(
        "cargo-serde-json",
        "cargo",
        "serde_json",
        "serde",
        "benign",
        "official serde subcrate; substring + underscore",
        {"download_count": 70_000_000, "account_age_days": 3000, "recent_ownership_transfer": False},
    ),
]


ALL_CASES: list[TypoCase] = SQUAT_CASES + BENIGN_CASES

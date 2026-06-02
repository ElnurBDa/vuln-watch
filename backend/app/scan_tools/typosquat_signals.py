"""Multi-signal typo-squat scoring (Track C2).

The shipped detector
(:func:`app.scan_tools.typosquat.detect_typosquat_findings`) is
single-signal: Damerau-Levenshtein distance + a curated list of
suspicious tokens. This module factors out a richer per-pair feature
vector so the benchmark in
:mod:`app.research.typosquat_bench` can compare each signal in
isolation and as a learned ensemble.

Each signal is a `(candidate_name, target_name) -> float in [0, 1]`
where higher = more squat-like. Optional metadata
(`download_count`, `account_age_days`, `recent_ownership_transfer`)
can be passed through ``meta`` if the caller has it; signals that
require missing metadata return a neutral 0.5.

Pure-Python — no scikit-learn, no numpy. Names are normalised once
(lowercase, separators collapsed) before scoring.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable

from app.scan_tools.typosquat import (
    SUSPICIOUS_TOKENS,
    _damerau_levenshtein,
)


# ─── Normalisation ─────────────────────────────────────────────────────


def _norm(name: str | None) -> str:
    """Strip whitespace, lowercase, collapse separators (`-` / `_` / `.`)
    to a single canonical form. ``react-dom`` and ``react.dom`` and
    ``react_dom`` all map to ``reactdom``."""
    s = (name or "").strip().lower()
    return "".join(ch for ch in s if ch.isalnum())


def _raw(name: str | None) -> str:
    return (name or "").strip().lower()


# ─── Per-signal scorers ────────────────────────────────────────────────


def signal_dl_distance(cand: str, target: str) -> float:
    """Damerau-Levenshtein distance, normalised to [0,1] where 1.0 is
    a perfect typosquat candidate (1 edit away) and 0.0 is identical."""
    a, b = _raw(cand), _raw(target)
    if not a or not b:
        return 0.0
    if a == b:
        return 0.0
    d = _damerau_levenshtein(a, b, max_distance=5)
    if d == 0:
        return 0.0
    if d >= 5:
        return 0.0
    # Want 1.0 at d=1, 0.7 at d=2, 0.4 at d=3, 0.1 at d=4.
    return max(0.0, 1.3 - 0.3 * d)


def signal_normalised_dl(cand: str, target: str) -> float:
    """DL distance over the *normalised* form — `react.dom` vs `react-dom`
    appears as 0 distance here even though raw DL is 1."""
    a, b = _norm(cand), _norm(target)
    if not a or not b:
        return 0.0
    if a == b:
        # Normalised collision is itself a strong squat signal: same
        # canonical name, different separator → registry trick.
        return 1.0 if _raw(cand) != _raw(target) else 0.0
    d = _damerau_levenshtein(a, b, max_distance=5)
    if d == 0 or d >= 5:
        return 0.0
    return max(0.0, 1.3 - 0.3 * d)


def signal_char_ngram_jaccard(cand: str, target: str, n: int = 3) -> float:
    """Jaccard similarity of character n-grams. Robust to typos +
    insertions; complementary to DL on long names."""
    a, b = _norm(cand), _norm(target)
    if len(a) < n or len(b) < n:
        return 0.0
    sa = {a[i : i + n] for i in range(len(a) - n + 1)}
    sb = {b[i : i + n] for i in range(len(b) - n + 1)}
    if not sa or not sb:
        return 0.0
    inter = sa & sb
    union = sa | sb
    return len(inter) / len(union)


def signal_prefix_suffix_match(cand: str, target: str) -> float:
    """Length of the common prefix or suffix divided by max(len). High
    when the squat extends/decorates a popular target — e.g.
    ``react-x``, ``official-react``, ``react-dev2``."""
    a, b = _raw(cand), _raw(target)
    if not a or not b:
        return 0.0
    if a == b:
        return 0.0
    pre = 0
    for x, y in zip(a, b):
        if x == y:
            pre += 1
        else:
            break
    suf = 0
    for x, y in zip(reversed(a), reversed(b)):
        if x == y:
            suf += 1
        else:
            break
    longest = max(pre, suf)
    return longest / max(len(a), len(b))


def signal_suspicious_token(cand: str, _target: str) -> float:
    """Boolean-ish: candidate name contains one of the tokens
    attackers love (`-dev2`, `official-`, `_pkg`, …)."""
    n = _raw(cand)
    return 1.0 if any(tok in n for tok in SUSPICIOUS_TOKENS) else 0.0


def signal_substring_of_popular(cand: str, target: str) -> float:
    """The popular target name appears verbatim inside the candidate
    name — a starjacking pattern (`my-react`, `official-lodash`)."""
    a, b = _raw(cand), _raw(target)
    if not a or not b or a == b or len(b) < 4:
        return 0.0
    return 1.0 if b in a else 0.0


def signal_low_downloads(_cand: str, _target: str, *, meta: dict | None) -> float:
    """Signal: candidate has very few weekly downloads while target is
    popular. Returns neutral 0.5 if downloads are unknown."""
    if not meta or "download_count" not in meta:
        return 0.5
    n = meta.get("download_count")
    if not isinstance(n, (int, float)) or n < 0:
        return 0.5
    # log10 ramp: 0 dl → 1.0, 1k dl → ~0.6, 100k dl → ~0.2.
    if n <= 0:
        return 1.0
    return max(0.0, min(1.0, 1.0 - math.log10(n) / 6.0))


def signal_young_account(_cand: str, _target: str, *, meta: dict | None) -> float:
    """Signal: maintainer account is very recent. Neutral 0.5 if unknown."""
    if not meta or "account_age_days" not in meta:
        return 0.5
    age = meta.get("account_age_days")
    if not isinstance(age, (int, float)) or age < 0:
        return 0.5
    # Linear ramp: 0 days → 1.0, 30 days → 0.7, 365 days → 0.0.
    return max(0.0, min(1.0, 1.0 - age / 365.0))


def signal_recent_ownership_transfer(
    _cand: str, _target: str, *, meta: dict | None
) -> float:
    """Boolean from upstream registry. Neutral 0.5 if unknown."""
    if not meta or "recent_ownership_transfer" not in meta:
        return 0.5
    return 1.0 if meta.get("recent_ownership_transfer") else 0.0


# ─── Public scoring ────────────────────────────────────────────────────


@dataclass
class SignalScore:
    name: str
    value: float


# Signals that don't need extra metadata. The benchmark uses these as
# the "no-metadata" baseline.
NAME_SIGNALS = (
    "dl_distance",
    "normalised_dl",
    "char_ngram_jaccard",
    "prefix_suffix_match",
    "suspicious_token",
    "substring_of_popular",
)

META_SIGNALS = (
    "low_downloads",
    "young_account",
    "recent_ownership_transfer",
)

ALL_SIGNALS = NAME_SIGNALS + META_SIGNALS


def score_pair(
    candidate: str,
    target: str,
    *,
    meta: dict | None = None,
) -> dict[str, float]:
    """Compute every signal for a (candidate, target) pair. Returns a
    flat dict keyed by signal name. ``meta`` carries optional registry
    metadata (``download_count``, ``account_age_days``,
    ``recent_ownership_transfer``); signals with missing inputs return
    a neutral 0.5."""
    return {
        "dl_distance": signal_dl_distance(candidate, target),
        "normalised_dl": signal_normalised_dl(candidate, target),
        "char_ngram_jaccard": signal_char_ngram_jaccard(candidate, target),
        "prefix_suffix_match": signal_prefix_suffix_match(candidate, target),
        "suspicious_token": signal_suspicious_token(candidate, target),
        "substring_of_popular": signal_substring_of_popular(candidate, target),
        "low_downloads": signal_low_downloads(candidate, target, meta=meta),
        "young_account": signal_young_account(candidate, target, meta=meta),
        "recent_ownership_transfer": signal_recent_ownership_transfer(
            candidate, target, meta=meta
        ),
    }


# Default ensemble weights — hand-chosen, calibrated against the
# in-tree benchmark. Track-C research surface is *expected* to update
# these from a logistic fit once enough labelled production data exists.
DEFAULT_ENSEMBLE_WEIGHTS: dict[str, float] = {
    "dl_distance": 0.35,
    "normalised_dl": 0.25,
    "char_ngram_jaccard": 0.10,
    "prefix_suffix_match": 0.05,
    "suspicious_token": 0.10,
    "substring_of_popular": 0.05,
    "low_downloads": 0.04,
    "young_account": 0.03,
    "recent_ownership_transfer": 0.03,
}


def ensemble_score(
    candidate: str,
    target: str,
    *,
    meta: dict | None = None,
    weights: dict[str, float] | None = None,
) -> float:
    """Weighted combination of every signal. Returns a float in [0, 1].

    A simple linear-blend ensemble — interpretable and easy to fit
    learned weights against. The default weights skew toward
    name-distance signals because metadata is unavailable in the
    typical scan path."""
    w = weights or DEFAULT_ENSEMBLE_WEIGHTS
    parts = score_pair(candidate, target, meta=meta)
    total_w = 0.0
    s = 0.0
    for name, value in parts.items():
        wt = w.get(name, 0.0)
        if wt > 0:
            s += wt * value
            total_w += wt
    if total_w == 0.0:
        return 0.0
    return round(min(1.0, s / total_w), 4)


def best_target_score(
    candidate: str,
    targets: Iterable[str],
    *,
    meta: dict | None = None,
    weights: dict[str, float] | None = None,
) -> tuple[str | None, float, dict[str, float]]:
    """Score the candidate against every popular target; return the
    best-scoring target with its ensemble score and signal breakdown."""
    best_t: str | None = None
    best_s: float = 0.0
    best_breakdown: dict[str, float] = {}
    for t in targets:
        if not t or t == candidate:
            continue
        breakdown = score_pair(candidate, t, meta=meta)
        # ensemble locally so we don't re-score
        w = weights or DEFAULT_ENSEMBLE_WEIGHTS
        total_w = 0.0
        s = 0.0
        for n, v in breakdown.items():
            wt = w.get(n, 0.0)
            if wt > 0:
                s += wt * v
                total_w += wt
        score = round(min(1.0, s / total_w), 4) if total_w > 0 else 0.0
        if score > best_s:
            best_s = score
            best_t = t
            best_breakdown = breakdown
    return best_t, best_s, best_breakdown

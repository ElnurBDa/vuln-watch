"""Per-component sensitivity / ablation analysis (Track A2).

Given the rows produced by :mod:`app.research.risk_export`, recompute
``risk_score`` with each formula component held at neutral and report:

* Spearman rank correlation between the full-formula ranking and the
  ablated ranking — a low correlation means the component is doing real
  work in shaping the ordering.
* Top-K overlap: of the K highest-scored findings under the full
  formula, how many remain in the top K under the ablated formula.

Implemented in pure Python so the backend has no scipy / numpy
dependency. Ablation rebuilds scores by dividing the persisted
``raw`` by the persisted multiplier — this avoids re-fetching project
metadata + EPSS / KEV caches and stays consistent with whatever the
formula was at scoring time (which is the right semantic for
calibration anyway).
"""

from __future__ import annotations

from typing import Any

# Components we ablate. Each is a (display name, key under
# ``risk_score_breakdown``). "severity" is special: ablation collapses
# the per-row ``base`` to the dataset mean instead of dividing.
ABLATABLE_MULT_COMPONENTS: list[tuple[str, str]] = [
    ("reachability", "reach_mult"),
    ("epss", "epss_mult"),
    ("kev", "kev_mult"),
    ("exposure", "exposure_mult"),
    ("criticality", "crit_mult"),
]


def _ranks(values: list[float]) -> list[float]:
    """Average-rank of each value (handles ties)."""
    n = len(values)
    indexed = sorted(range(n), key=lambda i: values[i])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and values[indexed[j + 1]] == values[indexed[i]]:
            j += 1
        avg = (i + j) / 2.0 + 1.0  # 1-indexed average rank
        for k in range(i, j + 1):
            ranks[indexed[k]] = avg
        i = j + 1
    return ranks


def _pearson(xs: list[float], ys: list[float]) -> float:
    n = len(xs)
    if n < 2:
        return 0.0
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    dx = sum((x - mx) ** 2 for x in xs) ** 0.5
    dy = sum((y - my) ** 2 for y in ys) ** 0.5
    if dx == 0 or dy == 0:
        return 0.0
    return num / (dx * dy)


def spearman(xs: list[float], ys: list[float]) -> float:
    if len(xs) != len(ys) or len(xs) < 2:
        return 0.0
    return _pearson(_ranks(xs), _ranks(ys))


def _ablated_score(row: dict[str, Any], component: str | None) -> float | None:
    """Return the row's risk score with ``component`` neutralised.

    ``component`` is one of: None (full score), "severity", or any of
    the keys in :data:`ABLATABLE_MULT_COMPONENTS`. We rebuild from
    persisted breakdown numbers so the result is deterministic.
    """
    full = row.get("risk_score")
    if full is None or not isinstance(full, (int, float)):
        return None
    if component is None:
        return float(full)

    raw = row.get("breakdown_raw")
    if raw is None:
        return None
    raw_f = float(raw)

    if component == "severity":
        # Severity ablation: replace ``base`` with a neutral value.
        # We use the dataset's mean ``base``, computed by the caller and
        # passed via ``component == "severity"``? Implementation note:
        # mean substitution is handled in :func:`run_ablation` because it
        # needs the full corpus.
        raise RuntimeError("severity ablation handled at corpus level")

    # Otherwise: divide out the per-row multiplier. raw / mult = "the
    # rest of the formula".
    key = dict(ABLATABLE_MULT_COMPONENTS).get(component)
    if not key:
        return None
    mult = row.get(f"breakdown_{key}")
    if mult is None:
        return None
    try:
        m = float(mult)
    except (TypeError, ValueError):
        return None
    if m == 0.0:
        return None
    return raw_f / m


def _topk_overlap(
    full: list[float], ablated: list[float], k: int
) -> tuple[int, int, float]:
    """Of the indices in the top K under ``full``, how many appear in the
    top K under ``ablated``.

    Returns ``(overlap, k_actual, fraction)``."""
    n = len(full)
    if n == 0:
        return 0, 0, 0.0
    k_actual = min(k, n)
    full_top = set(sorted(range(n), key=lambda i: -full[i])[:k_actual])
    abl_top = set(sorted(range(n), key=lambda i: -ablated[i])[:k_actual])
    overlap = len(full_top & abl_top)
    return overlap, k_actual, overlap / k_actual if k_actual else 0.0


def run_ablation(
    rows: list[dict[str, Any]], *, top_k: int = 50
) -> dict[str, Any]:
    """Run the full ablation analysis.

    Returns a JSON-friendly dict with one entry per component plus a
    summary block.
    """
    scored = [
        r
        for r in rows
        if r.get("risk_score") is not None and r.get("breakdown_raw") is not None
    ]
    if len(scored) < 2:
        return {
            "n": len(scored),
            "components": [],
            "note": "need at least 2 scored findings for rank correlation",
            "top_k": top_k,
        }

    full_scores = [float(r["risk_score"]) for r in scored]

    components: list[dict[str, Any]] = []

    # 1. Severity ablation — replace base with corpus mean.
    bases = [
        float(r["breakdown_base"])
        for r in scored
        if r.get("breakdown_base") is not None
    ]
    if bases:
        mean_base = sum(bases) / len(bases)
        sev_scores: list[float | None] = []
        for r in scored:
            base = r.get("breakdown_base")
            raw = r.get("breakdown_raw")
            if base in (None, 0) or raw is None:
                sev_scores.append(None)
                continue
            mult_chain = float(raw) / float(base)
            sev_scores.append(mean_base * mult_chain)
        valid = [
            (f, a) for f, a in zip(full_scores, sev_scores) if a is not None
        ]
        if len(valid) >= 2:
            f_v, a_v = zip(*valid)
            rho = spearman(list(f_v), list(a_v))
            overlap, k_actual, frac = _topk_overlap(list(f_v), list(a_v), top_k)
            components.append(
                {
                    "component": "severity",
                    "n": len(valid),
                    "spearman": round(rho, 4),
                    "topk_overlap": overlap,
                    "topk_k": k_actual,
                    "topk_fraction_kept": round(frac, 4),
                    "note": (
                        "severity ablated by replacing per-row base with corpus "
                        f"mean ({mean_base:.2f})"
                    ),
                }
            )

    # 2. Multiplier ablations — divide out per-row multiplier.
    for name, _key in ABLATABLE_MULT_COMPONENTS:
        ablated = [_ablated_score(r, name) for r in scored]
        valid = [(f, a) for f, a in zip(full_scores, ablated) if a is not None]
        if len(valid) < 2:
            continue
        f_v, a_v = zip(*valid)
        rho = spearman(list(f_v), list(a_v))
        overlap, k_actual, frac = _topk_overlap(list(f_v), list(a_v), top_k)
        components.append(
            {
                "component": name,
                "n": len(valid),
                "spearman": round(rho, 4),
                "topk_overlap": overlap,
                "topk_k": k_actual,
                "topk_fraction_kept": round(frac, 4),
            }
        )

    # Sort low-spearman first — that's the most-influential component.
    components.sort(key=lambda c: c["spearman"])

    return {
        "n": len(scored),
        "top_k": top_k,
        "components": components,
        "interpretation": (
            "Lower Spearman rho means the ablated component is doing more "
            "work in shaping the ranking. topk_fraction_kept is the share "
            "of the top-K most-risky findings that survive the ablation."
        ),
    }

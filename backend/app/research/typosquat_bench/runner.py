"""Typo-squat benchmark runner (Track C1 + C2 evaluation).

For every labelled pair in :mod:`cases`:

1. Run the production grep-style detector
   (:func:`app.scan_tools.typosquat.detect_typosquat_findings`) on a
   single synthetic component and capture whether it fired.
2. Compute every signal score from
   :mod:`app.scan_tools.typosquat_signals`.
3. Compute the ensemble score (default weights).

Then aggregate:

* **Production detector**: confusion matrix + P/R/F1.
* **Per-signal threshold sweep**: for each signal, sweep the cutoff
  from 0.0 → 1.0 in 0.05 steps; report best-F1 threshold + ROC points.
* **Ensemble threshold sweep**: same shape over the ensemble score.
* **AUC**: Mann-Whitney U on each signal + ensemble.

Used by ``GET /api/research/typosquat-benchmark`` and runnable
standalone for local research workflows.
"""

from __future__ import annotations

from typing import Any

from bson import ObjectId

from app.scan_tools.typosquat import (
    POPULAR,
    detect_typosquat_findings,
)
from app.scan_tools.typosquat_signals import (
    ALL_SIGNALS,
    DEFAULT_ENSEMBLE_WEIGHTS,
    META_SIGNALS,
    NAME_SIGNALS,
    best_target_score,
    score_pair,
)

from .cases import ALL_CASES, TypoCase


def _production_fired(case: TypoCase) -> bool:
    """Drive the shipped detector on a synthetic 1-component scan."""
    component = {
        "_id": ObjectId(),
        "name": case.candidate,
        "purl": f"pkg:{case.ecosystem}/{case.candidate}",
        "language": case.ecosystem,
        "version": "0.0.1",
    }
    rows = detect_typosquat_findings(
        [component], scan_id=ObjectId(), project_id=ObjectId()
    )
    return len(rows) > 0


def _confusion(label: str, predicted_squat: bool, counts: dict[str, int]) -> None:
    if label == "squat" and predicted_squat:
        counts["tp"] += 1
    elif label == "squat":
        counts["fn"] += 1
    elif label == "benign" and not predicted_squat:
        counts["tn"] += 1
    else:
        counts["fp"] += 1


def _summary(counts: dict[str, int]) -> dict[str, float]:
    tp, fp, fn, tn = counts["tp"], counts["fp"], counts["fn"], counts["tn"]
    n = tp + fp + fn + tn
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    acc = (tp + tn) / n if n else 0.0
    return {
        "n": n,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "accuracy": round(acc, 4),
    }


def _roc_auc(scores: list[float], labels: list[int]) -> float:
    """Mann-Whitney U formulation. Same as :mod:`risk_logreg`'s helper —
    duplicated locally to avoid a tight cross-module dep."""
    if not scores or len(scores) != len(labels):
        return 0.0
    pos = [s for s, l in zip(scores, labels) if l == 1]
    neg = [s for s, l in zip(scores, labels) if l == 0]
    if not pos or not neg:
        return 0.0
    pairs = sorted(zip(scores, labels), key=lambda t: t[0])
    n = len(pairs)
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and pairs[j + 1][0] == pairs[i][0]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[k] = avg
        i = j + 1
    sum_pos = sum(r for r, (_, lbl) in zip(ranks, pairs) if lbl == 1)
    n_pos = len(pos)
    n_neg = len(neg)
    u = sum_pos - n_pos * (n_pos + 1) / 2.0
    return u / (n_pos * n_neg)


def _sweep_thresholds(
    scores: list[float], labels: list[int]
) -> dict[str, Any]:
    """Sweep cutoff 0.0 → 1.0 in 0.05 steps; return best-F1 cutoff + a
    coarse ROC table (TPR vs FPR per cutoff) for plotting."""
    cutoffs = [round(0.05 * i, 2) for i in range(21)]
    best = {"cutoff": 0.0, "f1": 0.0, "precision": 0.0, "recall": 0.0}
    roc: list[dict[str, float]] = []
    n_pos = sum(1 for l in labels if l == 1)
    n_neg = sum(1 for l in labels if l == 0)
    for c in cutoffs:
        tp = fp = fn = tn = 0
        for s, l in zip(scores, labels):
            pred = 1 if s >= c else 0
            if l == 1 and pred == 1:
                tp += 1
            elif l == 1:
                fn += 1
            elif l == 0 and pred == 0:
                tn += 1
            else:
                fp += 1
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        tpr = tp / n_pos if n_pos else 0.0
        fpr = fp / n_neg if n_neg else 0.0
        roc.append({"cutoff": c, "tpr": round(tpr, 4), "fpr": round(fpr, 4), "f1": round(f1, 4)})
        if f1 > best["f1"]:
            best = {
                "cutoff": c,
                "f1": round(f1, 4),
                "precision": round(prec, 4),
                "recall": round(rec, 4),
            }
    return {"best": best, "roc": roc}


def run_benchmark() -> dict[str, Any]:
    # Pre-compute per-case scores so we only iterate once.
    per_case: list[dict[str, Any]] = []
    label_int: list[int] = []
    prod_counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}

    # Per-signal score lists.
    sig_scores: dict[str, list[float]] = {s: [] for s in ALL_SIGNALS}
    ensemble_scores: list[float] = []
    # Name-only ensemble (no metadata signals).
    name_only_weights = {k: v for k, v in DEFAULT_ENSEMBLE_WEIGHTS.items() if k in NAME_SIGNALS}
    name_only_scores: list[float] = []

    for case in ALL_CASES:
        targets = POPULAR.get(case.ecosystem) or set()
        # Production detector verdict
        fired = _production_fired(case)
        _confusion(case.label, fired, prod_counts)

        # Score against the labelled target only — the benchmark
        # question is "would the detector flag this candidate"; we use
        # the labelled target because for benign cases we want to
        # measure *that specific lookalike* not "any popular package".
        breakdown = score_pair(case.candidate, case.target, meta=case.meta)
        for s, v in breakdown.items():
            sig_scores[s].append(v)

        # Best ensemble score over every popular target — closer to
        # what the production scan path would do.
        _t, ens, _b = best_target_score(
            case.candidate, targets, meta=case.meta
        )
        # If the candidate matches no popular target, ens stays at 0;
        # also fall back to the labelled-target ensemble so a missing
        # POPULAR list (e.g. a small ecosystem) doesn't sink scoring.
        if ens == 0.0:
            from app.scan_tools.typosquat_signals import ensemble_score

            ens = ensemble_score(case.candidate, case.target, meta=case.meta)
        ensemble_scores.append(ens)

        from app.scan_tools.typosquat_signals import ensemble_score

        name_ens = ensemble_score(
            case.candidate, case.target, meta=case.meta, weights=name_only_weights
        )
        name_only_scores.append(name_ens)

        label_int.append(1 if case.label == "squat" else 0)
        per_case.append(
            {
                "case_id": case.case_id,
                "ecosystem": case.ecosystem,
                "candidate": case.candidate,
                "target": case.target,
                "label": case.label,
                "production_fired": fired,
                "production_correct": (
                    (case.label == "squat" and fired)
                    or (case.label == "benign" and not fired)
                ),
                "ensemble": ens,
                "ensemble_name_only": name_ens,
                "signals": {k: round(v, 4) for k, v in breakdown.items()},
                "note": case.note,
                "has_meta": case.meta is not None,
            }
        )

    # Per-signal sweep + AUC.
    per_signal_eval: dict[str, dict[str, Any]] = {}
    for s in ALL_SIGNALS:
        sweep = _sweep_thresholds(sig_scores[s], label_int)
        auc = _roc_auc(sig_scores[s], label_int)
        per_signal_eval[s] = {
            "auc": round(auc, 4),
            "best": sweep["best"],
            "category": "name" if s in NAME_SIGNALS else "meta",
        }

    ensemble_sweep = _sweep_thresholds(ensemble_scores, label_int)
    ensemble_auc = _roc_auc(ensemble_scores, label_int)
    name_only_sweep = _sweep_thresholds(name_only_scores, label_int)
    name_only_auc = _roc_auc(name_only_scores, label_int)

    # Sort signals by AUC desc — most-informative first.
    per_signal_sorted = sorted(
        per_signal_eval.items(), key=lambda kv: -kv[1]["auc"]
    )

    return {
        "n_cases": len(ALL_CASES),
        "n_squat": sum(label_int),
        "n_benign": len(label_int) - sum(label_int),
        "production_detector": _summary(prod_counts),
        "per_signal": {k: v for k, v in per_signal_sorted},
        "name_only_ensemble": {
            "auc": round(name_only_auc, 4),
            "best": name_only_sweep["best"],
            "roc": name_only_sweep["roc"],
        },
        "full_ensemble": {
            "auc": round(ensemble_auc, 4),
            "best": ensemble_sweep["best"],
            "roc": ensemble_sweep["roc"],
            "weights": DEFAULT_ENSEMBLE_WEIGHTS,
        },
        "cases": per_case,
        "signal_categories": {
            "name": list(NAME_SIGNALS),
            "meta": list(META_SIGNALS),
        },
        "interpretation": (
            "AUC ranks signals by their ability to separate squat vs "
            "benign on this corpus. The ensemble's `best.cutoff` is the "
            "F1-maximising threshold to use as a deploy-time setting. "
            "Compare full_ensemble vs name_only_ensemble to quantify "
            "what the metadata signals add over name-only scoring."
        ),
    }

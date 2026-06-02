"""Learned-weight logistic regression on labelled findings (Track A3).

Trains a small L2-regularised logistic regression that predicts the
probability a finding is **real** (status in {resolved, remediated,
accepted}) vs **false_positive**, using the same six axes the hand-tuned
formula uses. Open / unresolved findings are treated as unlabelled and
excluded from training.

Pure-Python (no numpy / sklearn) — the model is small enough that a
plain gradient-descent loop on a list-of-list design matrix is fine, and
keeping it dependency-free means the analysis ships with the existing
backend container.

Output is the learned coefficients with a baseline ROC-AUC and the
class balance, so the user can see at a glance whether the labelled
data set is large and balanced enough to draw conclusions from.
"""

from __future__ import annotations

import math
from typing import Any

# Severity ordering used as a single numeric feature when the row only
# carries the categorical key. Matches the default
# ``risk_severity_weights`` ladder: critical 80 / high 60 / medium 40 /
# low 20 / unknown 30.
SEVERITY_NUMERIC: dict[str, float] = {
    "critical": 80.0,
    "high": 60.0,
    "medium": 40.0,
    "low": 20.0,
    "info": 10.0,
    "unknown": 30.0,
}

# Reachability — categorical → small numeric ladder consistent with the
# default ``risk_reachability_weights`` (reachable 1.5, unknown 1.0,
# unreachable 0.5).
REACH_NUMERIC: dict[str, float] = {
    "reachable": 1.5,
    "unknown": 1.0,
    "unreachable": 0.5,
}

# Exposure (project-level): public/internet 1.4 / partner 1.2 / internal
# 1.0 / isolated 0.8 — same shape as risk_exposure_weights.
EXPOSURE_NUMERIC: dict[str, float] = {
    "public": 1.4,
    "internet": 1.4,
    "partner": 1.2,
    "internal": 1.0,
    "isolated": 0.8,
}


FEATURES = (
    "severity_num",
    "reachability_num",
    "epss_percentile",
    "kev_flag",
    "exposure_num",
    "criticality",
)


def _row_to_features(row: dict[str, Any]) -> list[float] | None:
    """Build a feature vector. Returns ``None`` if the row is missing
    inputs that we can't sensibly impute."""
    sev_key = (row.get("severity") or "").strip().lower()
    sev_num = SEVERITY_NUMERIC.get(sev_key, SEVERITY_NUMERIC["unknown"])

    reach_key = (row.get("reachability") or "").strip().lower()
    reach_num = REACH_NUMERIC.get(reach_key, REACH_NUMERIC["unknown"])

    epss = row.get("epss_percentile")
    epss_num = float(epss) if isinstance(epss, (int, float)) else 0.5

    kev = 1.0 if row.get("kev") else 0.0

    expo_key = (row.get("exposure") or "").strip().lower()
    expo_num = EXPOSURE_NUMERIC.get(expo_key, EXPOSURE_NUMERIC["internal"])

    crit = row.get("criticality")
    crit_num = float(crit) if isinstance(crit, (int, float)) else 3.0

    return [sev_num, reach_num, epss_num, kev, expo_num, crit_num]


def _standardise(
    X: list[list[float]],
) -> tuple[list[list[float]], list[float], list[float]]:
    """Z-score columns. Returns ``(standardised, means, stds)`` so the
    learned coefficients can be reported on either standardised or
    natural scale."""
    n = len(X)
    if n == 0:
        return X, [], []
    d = len(X[0])
    means = [sum(row[j] for row in X) / n for j in range(d)]
    stds = []
    for j in range(d):
        var = sum((row[j] - means[j]) ** 2 for row in X) / n
        s = math.sqrt(var) if var > 0 else 1.0
        stds.append(s)
    Z = [[(row[j] - means[j]) / stds[j] for j in range(d)] for row in X]
    return Z, means, stds


def _sigmoid(z: float) -> float:
    if z >= 0:
        e = math.exp(-z)
        return 1.0 / (1.0 + e)
    e = math.exp(z)
    return e / (1.0 + e)


def _train_logreg(
    X: list[list[float]],
    y: list[int],
    *,
    lr: float = 0.1,
    epochs: int = 400,
    l2: float = 0.01,
) -> tuple[list[float], float]:
    """Plain batch gradient descent on logistic loss with L2 on the
    weights (not the bias). Returns ``(weights, bias)``."""
    n = len(X)
    if n == 0:
        return [], 0.0
    d = len(X[0])
    w = [0.0] * d
    b = 0.0
    for _ in range(epochs):
        # Forward.
        grads_w = [0.0] * d
        grad_b = 0.0
        for i in range(n):
            z = b + sum(w[j] * X[i][j] for j in range(d))
            p = _sigmoid(z)
            err = p - y[i]
            for j in range(d):
                grads_w[j] += err * X[i][j]
            grad_b += err
        # L2 + average + step.
        for j in range(d):
            grads_w[j] = grads_w[j] / n + l2 * w[j]
        grad_b /= n
        for j in range(d):
            w[j] -= lr * grads_w[j]
        b -= lr * grad_b
    return w, b


def _roc_auc(scores: list[float], y: list[int]) -> float:
    """Mann-Whitney U formulation. O(n log n)."""
    if not scores or len(scores) != len(y):
        return 0.0
    pos = [s for s, l in zip(scores, y) if l == 1]
    neg = [s for s, l in zip(scores, y) if l == 0]
    if not pos or not neg:
        return 0.0
    pairs = sorted(zip(scores, y), key=lambda t: t[0])
    # Ranks (average for ties).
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
    sum_pos_ranks = sum(r for r, (_, lbl) in zip(ranks, pairs) if lbl == 1)
    n_pos = len(pos)
    n_neg = len(neg)
    u = sum_pos_ranks - n_pos * (n_pos + 1) / 2.0
    return u / (n_pos * n_neg)


def run_logreg(
    rows: list[dict[str, Any]],
    *,
    epochs: int = 400,
    lr: float = 0.1,
    l2: float = 0.01,
) -> dict[str, Any]:
    """Fit logistic regression on the labelled subset; report
    coefficients, ROC-AUC of the learned model, and ROC-AUC of the
    current ``risk_score`` for comparison."""
    X: list[list[float]] = []
    y: list[int] = []
    risk_scores: list[float] = []
    for row in rows:
        label = row.get("outcome_label")
        if label not in ("real", "false_positive"):
            continue
        feats = _row_to_features(row)
        if feats is None:
            continue
        X.append(feats)
        y.append(1 if label == "real" else 0)
        rs = row.get("risk_score")
        risk_scores.append(float(rs) if isinstance(rs, (int, float)) else 0.0)

    n = len(y)
    n_pos = sum(y)
    n_neg = n - n_pos
    if n < 20 or n_pos == 0 or n_neg == 0:
        return {
            "n_labelled": n,
            "n_real": n_pos,
            "n_false_positive": n_neg,
            "fit": None,
            "note": (
                "need at least 20 labelled findings with both classes "
                "represented before fitting (n_real and n_false_positive "
                "must each be > 0)"
            ),
            "features": list(FEATURES),
        }

    Z, means, stds = _standardise(X)
    w, b = _train_logreg(Z, y, lr=lr, epochs=epochs, l2=l2)

    # Predicted probabilities + AUCs.
    preds = [_sigmoid(b + sum(w[j] * Z[i][j] for j in range(len(w)))) for i in range(n)]
    learned_auc = _roc_auc(preds, y)
    current_auc = _roc_auc(risk_scores, y)

    coeffs = []
    for j, name in enumerate(FEATURES):
        coeffs.append(
            {
                "feature": name,
                "weight_standardised": round(w[j], 4),
                # Weight on natural scale: standardised weight / std.
                "weight_natural": round(w[j] / stds[j], 6) if stds[j] else 0.0,
                "feature_mean": round(means[j], 4),
                "feature_std": round(stds[j], 4),
            }
        )
    coeffs.sort(key=lambda c: -abs(c["weight_standardised"]))

    return {
        "n_labelled": n,
        "n_real": n_pos,
        "n_false_positive": n_neg,
        "class_balance_real": round(n_pos / n, 4),
        "fit": {
            "intercept": round(b, 4),
            "coefficients": coeffs,
            "epochs": epochs,
            "lr": lr,
            "l2": l2,
        },
        "auc": {
            "learned_model": round(learned_auc, 4),
            "current_risk_score": round(current_auc, 4),
            "delta": round(learned_auc - current_auc, 4),
        },
        "features": list(FEATURES),
        "interpretation": (
            "weight_standardised is the model coefficient with each input "
            "z-scored (so magnitudes are comparable across features). "
            "weight_natural is the same coefficient on the raw scale. "
            "auc.delta > 0 means the learned model out-ranks the current "
            "hand-tuned formula on this corpus; auc.delta near 0 means "
            "the hand-tuned formula is already close to optimal."
        ),
    }

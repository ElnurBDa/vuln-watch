"""SLA-breach predictor (Track G1).

Trains a small L2-regularised logistic regression that predicts whether
the parent scan will breach its triage SLA, given per-finding signals.
Same numerical machinery as :mod:`app.research.risk_logreg` (pure-Python
gradient descent + Mann-Whitney AUC) so the analysis ships with the
existing backend container — no numpy / sklearn.

Features per finding (one row per finding; the label rides on its
parent scan):

- ``severity_num``         — categorical → numeric ladder
- ``kind_misconfig``       — 1 if kind=misconfig, else 0
- ``kind_secret``          — 1 if kind=secret, else 0
- ``age_seconds``          — now - first_seen_at
- ``exposure_num``         — project asset exposure ladder
- ``criticality``          — project business criticality (1..5)
- ``reachable_flag``       — 1 if reachability=reachable
- ``unreachable_flag``     — 1 if reachability=unreachable
- ``kev_flag``             — 1 if CISA KEV listed
- ``epss_percentile``      — FIRST.org EPSS (0..1)

Label: ``scans.triage_sla_breached`` — boolean carried by the parent
scan. Findings whose parent scan has no SLA flag (still running, never
finalised) are excluded.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from bson import ObjectId

from app.database import get_database
from app.research.risk_logreg import (
    EXPOSURE_NUMERIC,
    SEVERITY_NUMERIC,
    _roc_auc,
    _sigmoid,
    _standardise,
    _train_logreg,
)


FEATURES = (
    "severity_num",
    "kind_misconfig",
    "kind_secret",
    "age_seconds",
    "exposure_num",
    "criticality",
    "reachable_flag",
    "unreachable_flag",
    "kev_flag",
    "epss_percentile",
)


def _row_to_features(
    finding: dict[str, Any],
    project: dict[str, Any],
    now: datetime,
) -> list[float] | None:
    sev_key = (finding.get("severity") or "").strip().lower()
    sev_num = SEVERITY_NUMERIC.get(sev_key, SEVERITY_NUMERIC["unknown"])

    kind = (finding.get("kind") or "vulnerability").strip().lower()
    kind_misconfig = 1.0 if kind == "misconfig" else 0.0
    kind_secret = 1.0 if kind == "secret" else 0.0

    first_seen = finding.get("first_seen_at")
    if isinstance(first_seen, datetime):
        if first_seen.tzinfo is None:
            first_seen = first_seen.replace(tzinfo=timezone.utc)
        age = max(0.0, (now - first_seen).total_seconds())
    else:
        age = 0.0

    expo_key = (project.get("exposure") or "").strip().lower()
    expo_num = EXPOSURE_NUMERIC.get(expo_key, EXPOSURE_NUMERIC["internal"])

    crit = project.get("business_criticality")
    crit_num = float(crit) if isinstance(crit, (int, float)) else 3.0

    reach_key = (finding.get("reachability") or "").strip().lower()
    reachable_flag = 1.0 if reach_key == "reachable" else 0.0
    unreachable_flag = 1.0 if reach_key == "unreachable" else 0.0

    kev = 1.0 if finding.get("kev") else 0.0
    epss = finding.get("epss_percentile")
    epss_num = float(epss) if isinstance(epss, (int, float)) else 0.5

    return [
        sev_num,
        kind_misconfig,
        kind_secret,
        age,
        expo_num,
        crit_num,
        reachable_flag,
        unreachable_flag,
        kev,
        epss_num,
    ]


async def _collect_rows(
    *,
    project_id: str | None,
    limit: int | None,
) -> tuple[list[list[float]], list[int], int, int]:
    """Pull labelled (finding, parent-scan) pairs and return
    ``(X, y, n_total_findings, n_skipped_unlabelled)``.

    A finding is "labelled" iff its parent scan is finalised
    (``triage_sla_breached`` is a bool — False or True).
    """
    db = get_database()
    now = datetime.now(timezone.utc)

    proj_filter: dict[str, Any] = {}
    if project_id:
        try:
            proj_filter = {"_id": ObjectId(project_id)}
        except Exception:  # noqa: BLE001
            return [], [], 0, 0

    proj_meta: dict[str, dict[str, Any]] = {}
    async for p in db.projects.find(
        proj_filter, {"exposure": 1, "business_criticality": 1}
    ):
        proj_meta[str(p["_id"])] = p

    f_filter: dict[str, Any] = {}
    if project_id:
        try:
            f_filter["project_id"] = ObjectId(project_id)
        except Exception:  # noqa: BLE001
            return [], [], 0, 0

    cursor = db.findings.find(
        f_filter,
        {
            "_id": 1,
            "project_id": 1,
            "last_seen_scan_id": 1,
            "kind": 1,
            "severity": 1,
            "reachability": 1,
            "epss_percentile": 1,
            "kev": 1,
            "first_seen_at": 1,
        },
    )

    # Cache scan SLA labels keyed by scan_id.
    scan_label_cache: dict[str, bool | None] = {}

    async def _label_for(scan_id_str: str) -> bool | None:
        if scan_id_str in scan_label_cache:
            return scan_label_cache[scan_id_str]
        try:
            sid = ObjectId(scan_id_str)
        except Exception:  # noqa: BLE001
            scan_label_cache[scan_id_str] = None
            return None
        scan = await db.scans.find_one({"_id": sid}, {"triage_sla_breached": 1})
        v = scan.get("triage_sla_breached") if scan else None
        scan_label_cache[scan_id_str] = bool(v) if isinstance(v, bool) else None
        return scan_label_cache[scan_id_str]

    X: list[list[float]] = []
    y: list[int] = []
    n_total = 0
    n_unlabelled = 0
    async for f in cursor:
        if limit is not None and n_total >= limit:
            break
        n_total += 1
        scan_id = f.get("last_seen_scan_id")
        if not scan_id:
            n_unlabelled += 1
            continue
        label = await _label_for(str(scan_id))
        if label is None:
            n_unlabelled += 1
            continue
        proj = proj_meta.get(str(f.get("project_id"))) or {}
        feats = _row_to_features(f, proj, now)
        if feats is None:
            n_unlabelled += 1
            continue
        X.append(feats)
        y.append(1 if label else 0)

    return X, y, n_total, n_unlabelled


async def run_sla_predictor(
    *,
    project_id: str | None = None,
    limit: int | None = None,
    epochs: int = 400,
    lr: float = 0.1,
    l2: float = 0.01,
) -> dict[str, Any]:
    """Train + report. See module docstring."""
    X, y, n_total, n_unlabelled = await _collect_rows(
        project_id=project_id, limit=limit
    )

    n = len(y)
    n_pos = sum(y)
    n_neg = n - n_pos

    if n < 20 or n_pos == 0 or n_neg == 0:
        return {
            "n_total_findings": n_total,
            "n_unlabelled": n_unlabelled,
            "n_labelled": n,
            "n_breach": n_pos,
            "n_clean": n_neg,
            "fit": None,
            "auc": None,
            "features": list(FEATURES),
            "note": (
                "need at least 20 findings whose parent scan has a finalised "
                "triage_sla_breached label, with at least one breach and one "
                "clean example"
            ),
        }

    Z, means, stds = _standardise(X)
    w, b = _train_logreg(Z, y, lr=lr, epochs=epochs, l2=l2)

    preds = [_sigmoid(b + sum(w[j] * Z[i][j] for j in range(len(w)))) for i in range(n)]
    auc = _roc_auc(preds, y)

    coeffs = []
    for j, name in enumerate(FEATURES):
        coeffs.append(
            {
                "feature": name,
                "weight_standardised": round(w[j], 4),
                "weight_natural": round(w[j] / stds[j], 6) if stds[j] else 0.0,
                "feature_mean": round(means[j], 4),
                "feature_std": round(stds[j], 4),
            }
        )
    coeffs.sort(key=lambda c: -abs(c["weight_standardised"]))

    return {
        "n_total_findings": n_total,
        "n_unlabelled": n_unlabelled,
        "n_labelled": n,
        "n_breach": n_pos,
        "n_clean": n_neg,
        "class_balance_breach": round(n_pos / n, 4),
        "fit": {
            "intercept": round(b, 4),
            "coefficients": coeffs,
            "epochs": epochs,
            "lr": lr,
            "l2": l2,
        },
        "auc": round(auc, 4),
        "features": list(FEATURES),
        "interpretation": (
            "AUC near 0.5 means the inputs do not separate breach from "
            "clean — either the SLA is uncorrelated with these signals "
            "or the labelled set is too small. AUC ≥ 0.7 means a useful "
            "early-warning signal: the UI can mark high-probability "
            "findings as 'likely-to-breach'. Coefficients are sorted by "
            "|weight_standardised| (largest shaping power first)."
        ),
    }

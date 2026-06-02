"""Benchmark runner — executes the grep classifier and the AST /
invocation classifier against the in-tree labelled cases (Track B1) and
returns precision / recall / F1 + per-case detail.

Synthesis: cases live in :mod:`cases`. Each is materialised into a
fresh ``tmp`` directory under the system tempdir (one per case so file
walks don't bleed across cases), the classifier runs, the verdict is
collapsed to ``reachable`` / ``unreachable``, and we tally
TP / FP / FN / TN against the ground truth.

Pure-Python — no numpy / pandas. Tens-of-cases corpus runs in a few
hundred ms total.
"""

from __future__ import annotations

import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from app.scan_tools import reachability as grep_classifier
from app.scan_tools import reachability_ast as ast_classifier

from .cases import ALL_CASES, BenchCase


def _materialise(case: BenchCase) -> Path:
    """Drop the case's source map into a fresh tmp dir; return the root."""
    root = Path(tempfile.mkdtemp(prefix=f"reach_bench_{case.case_id}_"))
    for rel, content in case.sources.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    return root


def _grep_verdict(case: BenchCase, root: Path) -> str:
    """Drive the production grep classifier and read back the verdict."""
    rows: list[dict[str, Any]] = [
        {
            "package_name": case.package,
            "purl": f"pkg:{case.ecosystem}/{case.package}",
            "language": case.ecosystem,
        }
    ]
    grep_classifier.classify_reachability(repo_root=root, rows=rows)
    return rows[0].get("reachability") or "unknown"


def _ast_verdict(case: BenchCase, root: Path) -> tuple[str, str]:
    """Run the AST classifier; return (raw_verdict, strict-collapsed
    label). Strict means imported_only counts as unreachable."""
    exts = grep_classifier._EXTENSIONS.get(case.ecosystem, ())  # noqa: SLF001
    files = list(grep_classifier._iter_source_files(root, exts))  # noqa: SLF001
    raw = ast_classifier.classify(case.ecosystem, files, case.package)
    return raw, ast_classifier.to_grep_label(raw)


def _confusion_step(
    pred: str, truth: str, counts: dict[str, int]
) -> None:
    """Treat ``reachable`` as positive."""
    if truth == "reachable" and pred == "reachable":
        counts["tp"] += 1
    elif truth == "reachable":
        counts["fn"] += 1
    elif truth == "unreachable" and pred == "unreachable":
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


def run_benchmark() -> dict[str, Any]:
    """Run both classifiers; return per-case detail + per-classifier
    summary, optionally split by ecosystem."""
    grep_counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    ast_counts = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    by_eco_grep: dict[str, dict[str, int]] = {}
    by_eco_ast: dict[str, dict[str, int]] = {}

    cases_out: list[dict[str, Any]] = []
    grep_secs = 0.0
    ast_secs = 0.0

    for case in ALL_CASES:
        root = _materialise(case)
        try:
            t0 = time.perf_counter()
            grep_pred = _grep_verdict(case, root)
            grep_secs += time.perf_counter() - t0

            t1 = time.perf_counter()
            ast_raw, ast_pred = _ast_verdict(case, root)
            ast_secs += time.perf_counter() - t1

            _confusion_step(grep_pred, case.ground_truth, grep_counts)
            _confusion_step(ast_pred, case.ground_truth, ast_counts)
            by_eco_grep.setdefault(
                case.ecosystem, {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
            )
            by_eco_ast.setdefault(
                case.ecosystem, {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
            )
            _confusion_step(grep_pred, case.ground_truth, by_eco_grep[case.ecosystem])
            _confusion_step(ast_pred, case.ground_truth, by_eco_ast[case.ecosystem])

            cases_out.append(
                {
                    "case_id": case.case_id,
                    "ecosystem": case.ecosystem,
                    "package": case.package,
                    "ground_truth": case.ground_truth,
                    "grep_verdict": grep_pred,
                    "ast_verdict_raw": ast_raw,
                    "ast_verdict": ast_pred,
                    "grep_correct": grep_pred == case.ground_truth,
                    "ast_correct": ast_pred == case.ground_truth,
                    "note": case.note,
                }
            )
        finally:
            shutil.rmtree(root, ignore_errors=True)

    return {
        "n_cases": len(ALL_CASES),
        "grep": {
            **_summary(grep_counts),
            "runtime_ms": round(grep_secs * 1000, 2),
            "by_ecosystem": {
                k: _summary(v) for k, v in by_eco_grep.items()
            },
        },
        "ast": {
            **_summary(ast_counts),
            "runtime_ms": round(ast_secs * 1000, 2),
            "by_ecosystem": {
                k: _summary(v) for k, v in by_eco_ast.items()
            },
        },
        "cases": cases_out,
        "interpretation": (
            "ground_truth uses the strict semantic — imported-but-not-invoked "
            "counts as unreachable. ``ast_verdict_raw`` is the 3-way label "
            "(invoked / imported_only / absent); ``ast_verdict`` is its strict "
            "2-way collapse for parity with the grep classifier."
        ),
    }

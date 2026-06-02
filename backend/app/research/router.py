"""Research summary — authenticated analysts; CSV export.

Track A endpoints (risk-score validity):

- ``GET /api/research/risk-export`` — per-finding inputs / outputs /
  outcome (CSV or JSON) for off-platform calibration analysis.
- ``GET /api/research/risk-ablation`` — per-component sensitivity:
  Spearman rank correlation + Top-K overlap when each component is
  held at neutral.
- ``GET /api/research/risk-logreg`` — pure-Python L2-regularised
  logistic regression on labelled findings, with ROC-AUC vs the
  current hand-tuned formula.

Track B endpoints (reachability heuristic quality):

- ``GET /api/research/reachability-benchmark`` — runs the production
  grep classifier and the AST / invocation classifier against an
  in-tree labelled corpus; returns precision / recall / F1 + per-case
  detail + runtime cost.
- ``GET /api/research/reachability-followup`` — for each reachability
  bucket (reachable / unreachable / unknown), computes KEV rate,
  post-hoc KEV-add rate, real-status rate, and EPSS distribution.
  Quantifies whether the demote-on-unreachable lever is adding signal.

Track C endpoints (typo-squat detector quality):

- ``GET /api/research/typosquat-benchmark`` — runs the production
  Damerau-Levenshtein detector and the multi-signal ensemble against
  an in-tree labelled corpus of disclosed squats vs benign
  look-alikes. Returns confusion matrix for the production detector,
  AUC + best-F1 cutoff per individual signal, and AUC + ROC for the
  name-only and full-metadata ensembles.

Track D endpoints (CrewAI agent evaluation):

- ``GET /api/research/agent-pr-success`` — remediation-PR merge rate
  by ecosystem / severity / kind (D2).
- ``GET /api/research/agent-output-eval`` — coverage + hallucination
  upper-bound + cross-rescan consistency on persisted agent output
  (D1).
- ``GET /api/research/agent-broker-vs-inproc`` — broker (chained ARQ
  jobs) vs in-process Crew, comparing per-stage and total latency
  plus agent-output coverage (D3).

Track E endpoints (chat-with-findings groundedness):

- ``GET /api/research/chat-benchmark`` — retrieval-strategy
  comparison on a labelled Q&A corpus. Measures recall@1 / @5 / @15
  and MRR for production (top-K by risk_score), BM25, exact-CVE,
  exact-package, token-Jaccard, and a hybrid strategy. Tells us
  whether the current scope-grounded retrieval picks the right
  finding for the LLM to ground its answer on.

Track F endpoints (scanner / SBOM quality):

- ``GET /api/research/sbom-reproducibility?project_id=…`` — F1: per-
  pair Jaccard + flicker analysis across a project's scan history.
- ``GET /api/research/scanner-agreement[?project_id=…]`` — F2:
  cross-source agreement (trivy_fs / nested_osv / ghsa / kev / epss)
  on each (CVE, package) group plus the real-rate-by-source-count
  conditional that quantifies whether multi-source consensus
  correlates with human-triaged real findings.
- ``GET /api/research/sbom-quality-validation[?project_id=…]`` — F3:
  what the ``sbom_quality`` 3-level signal actually correlates with
  (component count, finding count, pipeline flags, ecosystem skew).
"""

from typing import Annotated

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Response

from app.auth.dependencies import CurrentUser, get_current_user, require_roles
from app.auth.models import Role
from app.research.agent_broker_vs_inproc import compute_broker_vs_inproc
from app.research.agent_output_eval import compute_agent_output_eval
from app.research.agent_pr_success import compute_pr_success
from app.research.chat_bench.runner import run_benchmark as run_chat_benchmark
from app.research.corpus_report_generator import generate_corpus_report
from app.research.dedupe_audit import run_dedupe_audit
from app.research.sla_breach_predictor import run_sla_predictor
from app.research.corpus_reports_service import (
    delete_report as delete_corpus_report,
)
from app.research.corpus_reports_service import get_report as get_corpus_report
from app.research.corpus_reports_service import list_reports as list_corpus_reports
from app.research.corpus_reports_service import save_report as save_corpus_report
from app.research.models import ResearchSummaryOut
from app.research.reachability_bench.runner import run_benchmark as run_reach_benchmark
from app.research.reachability_followup import compute_followup
from app.research.risk_ablation import run_ablation
from app.research.risk_export import collect_risk_rows, rows_to_csv
from app.research.risk_logreg import run_logreg
from app.research.sbom_quality_validation import compute_sbom_quality_validation
from app.research.sbom_reproducibility import compute_reproducibility
from app.research.scanner_agreement import compute_scanner_agreement
from app.research.service import build_research_summary, research_summary_as_csv
from app.research.typosquat_bench.runner import run_benchmark as run_typo_benchmark

router = APIRouter(
    dependencies=[Depends(get_current_user), Depends(require_roles(Role.admin, Role.analyst, Role.viewer))]
)


@router.get("/summary", response_model=None)
async def research_summary(
    format: Annotated[str | None, Query(alias="format")] = None,
) -> ResearchSummaryOut | Response:
    summary = await build_research_summary()
    if format and format.lower() == "csv":
        return Response(
            content=research_summary_as_csv(summary),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="vulnwatch-research.csv"'},
        )
    return summary


@router.get("/risk-export", response_model=None)
async def risk_export(
    project_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int | None, Query(ge=1, le=200_000)] = None,
    format: Annotated[str | None, Query(alias="format")] = None,
) -> dict | Response:
    """Per-finding research export. Optionally project-scoped.

    The breakdown columns are unpacked from ``risk_score_breakdown`` so
    the CSV has a stable rectangular shape. ``outcome_label`` is
    ``real`` (resolved/remediated/accepted), ``false_positive``, or
    ``open`` (unlabelled).
    """
    rows = await collect_risk_rows(project_id=project_id, limit=limit)
    if format and format.lower() == "csv":
        return Response(
            content=rows_to_csv(rows),
            media_type="text/csv; charset=utf-8",
            headers={
                "Content-Disposition": 'attachment; filename="vulnwatch-risk-export.csv"'
            },
        )
    return {"rows": rows, "count": len(rows)}


@router.get("/risk-ablation")
async def risk_ablation(
    project_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int | None, Query(ge=1, le=200_000)] = None,
    top_k: Annotated[int, Query(ge=1, le=1000)] = 50,
) -> dict:
    """Per-component sensitivity. Lower Spearman rho means the
    component is doing more work in shaping the ranking; the Top-K
    overlap quantifies how much the highest-priority list shifts."""
    rows = await collect_risk_rows(project_id=project_id, limit=limit)
    return run_ablation(rows, top_k=top_k)


@router.get("/risk-logreg")
async def risk_logreg(
    project_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int | None, Query(ge=1, le=200_000)] = None,
    epochs: Annotated[int, Query(ge=10, le=5000)] = 400,
    lr: Annotated[float, Query(gt=0.0, le=1.0)] = 0.1,
    l2: Annotated[float, Query(ge=0.0, le=10.0)] = 0.01,
) -> dict:
    """L2-regularised logistic regression on the labelled subset
    (``real`` vs ``false_positive``). Returns coefficients on both the
    standardised and natural scales plus the ROC-AUC delta against the
    current hand-tuned ``risk_score``."""
    rows = await collect_risk_rows(project_id=project_id, limit=limit)
    return run_logreg(rows, epochs=epochs, lr=lr, l2=l2)


@router.get("/reachability-benchmark")
async def reachability_benchmark() -> dict:
    """Benchmark the grep classifier and the AST / invocation
    classifier against an in-tree labelled corpus. The fixture lives
    in ``app/research/reachability_bench/cases.py`` so the result is
    reproducible across deploys."""
    return run_reach_benchmark()


@router.get("/reachability-followup")
async def reachability_followup(
    project_id: Annotated[str | None, Query()] = None,
) -> dict:
    """Real-evidence rates by reachability bucket — answers whether
    the demote-on-unreachable lever is actually adding signal."""
    return await compute_followup(project_id=project_id)


@router.get("/typosquat-benchmark")
async def typosquat_benchmark() -> dict:
    """Benchmark the production typo-squat detector and the
    multi-signal ensemble against an in-tree labelled corpus. The
    fixture lives in ``app/research/typosquat_bench/cases.py``."""
    return run_typo_benchmark()


@router.get("/agent-pr-success")
async def agent_pr_success(
    project_id: Annotated[str | None, Query()] = None,
) -> dict:
    """Remediation-PR merge rate (D2) — base rate plus break-down by
    ecosystem, severity, and finding kind. Time-to-merge mean / median
    is computed where ``pr_triggered_at`` and ``pr_merged_at`` are
    both present."""
    return await compute_pr_success(project_id=project_id)


@router.get("/agent-output-eval")
async def agent_output_eval(
    project_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int | None, Query(ge=1, le=200_000)] = 5_000,
) -> dict:
    """Agent-output evaluator (D1) — coverage + hallucination upper-
    bound (CVE / package-shaped tokens absent from input) + run-to-run
    consistency proxy via dedupe-grouped output edit distance."""
    return await compute_agent_output_eval(project_id=project_id, limit=limit)


@router.get("/agent-broker-vs-inproc")
async def agent_broker_vs_inproc(
    project_id: Annotated[str | None, Query()] = None,
) -> dict:
    """Broker vs in-process Crew comparison (D3) — total / per-stage
    latency, agent-output coverage per mode, and a headline speed
    ratio + coverage delta."""
    return await compute_broker_vs_inproc(project_id=project_id)


@router.get("/chat-benchmark")
async def chat_benchmark(
    top_k: Annotated[int, Query(ge=1, le=50)] = 15,
) -> dict:
    """Chat-retrieval benchmark (Track E). Runs every retrieval
    strategy against an in-tree labelled Q&A corpus and reports
    recall@K + MRR. The fixture lives in
    ``app/research/chat_bench/cases.py``."""
    return run_chat_benchmark(top_k=top_k)


@router.get("/sbom-reproducibility")
async def sbom_reproducibility(
    project_id: Annotated[str, Query()],
    max_scans: Annotated[int, Query(ge=2, le=200)] = 30,
) -> dict:
    """Reproducibility audit (F1) — per-project pairwise SBOM
    Jaccard + add/remove/upgrade counts + flicker detection across
    the project's completed-scan history."""
    return await compute_reproducibility(project_id=project_id, max_scans=max_scans)


@router.get("/scanner-agreement")
async def scanner_agreement(
    project_id: Annotated[str | None, Query()] = None,
) -> dict:
    """Cross-source agreement (F2) — for each (CVE, package) group,
    union of independent sources (trivy_fs / nested_osv / ghsa / kev /
    epss); reports source coverage, agreement-count distribution,
    pairwise overlap, and real-rate by agreement count."""
    return await compute_scanner_agreement(project_id=project_id)


@router.get("/sla-breach-predictor")
async def sla_breach_predictor(
    project_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int | None, Query(ge=1, le=200_000)] = None,
    epochs: Annotated[int, Query(ge=10, le=5000)] = 400,
    lr: Annotated[float, Query(gt=0.0, le=1.0)] = 0.1,
    l2: Annotated[float, Query(ge=0.0, le=10.0)] = 0.01,
) -> dict:
    """Track G1 — train an L2 logistic regression that predicts whether
    a finding's parent scan will breach the triage SLA, using
    severity / kind / age / exposure / criticality / reachability /
    KEV / EPSS as inputs. Returns AUC + sorted coefficients."""
    return await run_sla_predictor(
        project_id=project_id, limit=limit, epochs=epochs, lr=lr, l2=l2
    )


@router.get("/dedupe-audit")
async def dedupe_audit(
    project_id: Annotated[str | None, Query()] = None,
    candidate_limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> dict:
    """Track G2 — workspace-wide compression ratio (raw rows in vs
    distinct master findings out) plus a ranked list of candidate
    false-merges (master findings whose per-scan rows disagree on
    severity / fixed_version)."""
    return await run_dedupe_audit(
        project_id=project_id, candidate_limit=candidate_limit
    )


@router.get("/sbom-quality-validation")
async def sbom_quality_validation(
    project_id: Annotated[str | None, Query()] = None,
) -> dict:
    """SBOM-quality validation (F3) — distribution of components,
    findings, pipeline flags, and ecosystem skew per
    `sbom_quality` bucket (`ok` / `warn` / `bad`)."""
    return await compute_sbom_quality_validation(project_id=project_id)


# ── Corpus reports — named, persisted infographic snapshots ───────────────────
@router.get("/corpus-reports")
async def corpus_reports_list(
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> dict:
    """Lightweight list (figures + narrative omitted) of all generated reports,
    newest first. Use to populate the Reports tab dropdown."""
    rows = await list_corpus_reports(limit=limit)
    return {"items": rows, "count": len(rows)}


@router.get("/corpus-reports/{report_id}")
async def corpus_reports_get(report_id: str) -> dict:
    """Full report including base64-PNG figures and the markdown narrative."""
    doc = await get_corpus_report(report_id)
    if not doc:
        raise HTTPException(status_code=404, detail="Report not found")
    return doc


@router.post(
    "/corpus-reports",
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def corpus_reports_create(
    body: Annotated[dict, Body()],
    user: Annotated[CurrentUser, Depends(get_current_user)],
) -> dict:
    """Generate + persist a named report from current Mongo state.

    Synchronous: figures render in a worker thread (~5–10 s on a 100-project
    corpus). The response includes the new report id and its lightweight
    metadata; clients should follow up with GET /{id} to fetch figures.
    """
    name = (body.get("name") or "").strip()
    description = (body.get("description") or "").strip() or None
    if not name:
        raise HTTPException(status_code=400, detail="`name` is required")

    doc = await generate_corpus_report(
        name=name, description=description, created_by=user.id
    )
    new_id = await save_corpus_report(doc)
    return {
        "id": new_id,
        "name": doc["name"],
        "slug": doc["slug"],
        "description": doc.get("description"),
        "created_at": doc["created_at"],
        "created_by": doc.get("created_by"),
        "stats": doc.get("stats") or {},
    }


@router.delete(
    "/corpus-reports/{report_id}",
    dependencies=[Depends(require_roles(Role.admin, Role.analyst))],
)
async def corpus_reports_delete(report_id: str) -> dict:
    ok = await delete_corpus_report(report_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Report not found")
    return {"deleted": True, "id": report_id}

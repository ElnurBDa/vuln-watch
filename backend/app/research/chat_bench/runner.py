"""Chat-retrieval benchmark runner (Track E2 evaluation).

For every labelled (question → gold-finding-ids) pair in
:mod:`cases`, run each retrieval strategy and compute:

* recall@1, recall@5, recall@15
* MRR (mean reciprocal rank of the first gold)
* per-category breakdown (identifier / symptom / aggregation)

Strategies:

1. **production** — top-15 by ``risk_score`` (mirrors what
   :mod:`app.chat.context` ships into the LLM).
2. **bm25** — BM25 over the concatenated text corpus per finding.
3. **exact-cve** — extract every CVE-XXXX-YYYY token from the
   question, return findings whose ``cve_id`` matches; fallback to
   nothing.
4. **exact-package** — package-shaped tokens from the question
   matched against ``package_name``; fallback to nothing.
5. **token-jaccard** — Jaccard similarity over normalised tokens
   (a cheap baseline for symptom queries).
6. **hybrid** — exact-cve ∪ exact-package, then top-up with
   BM25 to fill K; falls back to production if both exact-* return
   empty *and* BM25 has zero matches.

All in pure Python — no scipy / sklearn / vector store. Used by
``GET /api/research/chat-benchmark``.
"""

from __future__ import annotations

import math
import re
from typing import Any, Iterable

from .cases import FINDINGS, QUERIES, BenchFinding


_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9._\-]{1,}")
_STOPWORDS = {
    "the", "a", "an", "is", "are", "we", "our", "in", "on", "to", "of",
    "and", "or", "any", "do", "have", "has", "any", "still", "yet",
    "what", "show", "me", "tell", "about", "issues", "issue", "be",
    "for", "by", "with", "at", "as", "this", "that", "are", "first",
    "look", "should", "anything", "around",
}

# Synonym map — small, hand-curated. Keys are tokens we expect in
# questions; values are tokens that might only appear in finding text.
_SYNONYMS: dict[str, set[str]] = {
    "ssrf": {"ssrf", "request", "forgery"},
    "redos": {"redos", "denial-of-service", "regular", "expression"},
    "rce": {"rce", "remote", "code", "execution", "log4shell", "jndi"},
    "credentials": {"secrets", "credentials", "password", "key", "aws"},
    "secret": {"secrets", "credentials", "password", "key", "aws"},
    "secrets": {"secrets", "credentials", "password", "key", "aws"},
    "kev": {"kev", "exploited"},
    "iac": {"terraform", "kubernetes", "dockerfile", "iac", "misconfig", "misconfiguration"},
    "infrastructure": {"terraform", "kubernetes", "dockerfile", "iac"},
    "container": {"container", "docker", "kubernetes", "runc"},
    "pod": {"pod", "kubernetes", "k8s"},
    "dockerfile": {"dockerfile", "docker"},
    "k8s": {"kubernetes", "pod"},
    "kubernetes": {"kubernetes", "pod"},
    "s3": {"s3", "bucket"},
    "aws": {"aws", "iam", "s3"},
    "regex": {"regex", "redos", "expression"},
    "prototype": {"prototype", "pollution"},
    "pollution": {"prototype", "pollution"},
    "remote": {"remote", "rce"},
    "code": {"code", "rce"},
    "execution": {"execution", "rce"},
    "leakage": {"leak", "leakage"},
}


def _tokenise(text: str) -> list[str]:
    if not text:
        return []
    return [t.lower() for t in _TOKEN_RE.findall(text)]


def _content_tokens(text: str) -> list[str]:
    return [t for t in _tokenise(text) if t not in _STOPWORDS and len(t) >= 3]


def _expand(tokens: Iterable[str]) -> set[str]:
    out: set[str] = set()
    for t in tokens:
        out.add(t)
        out.update(_SYNONYMS.get(t, ()))
    return out


def _finding_text(f: BenchFinding) -> str:
    parts: list[str] = [
        f.cve_id or "",
        f.package_name or "",
        f.rule_id or "",
        f.description or "",
        f.agent_summary or "",
    ]
    if f.kev:
        parts.append("kev cisa exploited")
    if f.severity:
        parts.append(f.severity)
    return " ".join(parts)


# ─── Strategies ────────────────────────────────────────────────────────


def strat_production(_question: str, corpus: list[BenchFinding], k: int) -> list[str]:
    """Top-K by risk_score (mirrors current chat context-builder)."""
    ranked = sorted(corpus, key=lambda f: -f.risk_score)
    return [f.id for f in ranked[:k]]


def _bm25_scores(
    query_tokens: list[str], corpus_tokens: list[list[str]]
) -> list[float]:
    """Standard BM25 with k1=1.5, b=0.75."""
    if not query_tokens or not corpus_tokens:
        return [0.0] * len(corpus_tokens)
    n = len(corpus_tokens)
    avgdl = sum(len(c) for c in corpus_tokens) / n if n else 0.0
    df: dict[str, int] = {}
    for c in corpus_tokens:
        for t in set(c):
            df[t] = df.get(t, 0) + 1
    idf: dict[str, float] = {
        t: math.log((n - df_t + 0.5) / (df_t + 0.5) + 1.0)
        for t, df_t in df.items()
    }
    k1 = 1.5
    b = 0.75
    scores: list[float] = []
    qset = set(query_tokens)
    for c in corpus_tokens:
        if not c:
            scores.append(0.0)
            continue
        dl = len(c)
        tf: dict[str, int] = {}
        for t in c:
            if t in qset:
                tf[t] = tf.get(t, 0) + 1
        s = 0.0
        for t, f in tf.items():
            num = f * (k1 + 1)
            denom = f + k1 * (1 - b + b * dl / avgdl) if avgdl else f + k1
            s += idf.get(t, 0.0) * (num / denom if denom else 0.0)
        scores.append(s)
    return scores


def strat_bm25(question: str, corpus: list[BenchFinding], k: int) -> list[str]:
    q = list(_expand(_content_tokens(question)))
    corp_tokens = [_content_tokens(_finding_text(f)) for f in corpus]
    scores = _bm25_scores(q, corp_tokens)
    ranked = sorted(zip(corpus, scores), key=lambda p: -p[1])
    return [f.id for f, s in ranked[:k] if s > 0]


def strat_exact_cve(question: str, corpus: list[BenchFinding], k: int) -> list[str]:
    cves = {m.group(0).upper() for m in _CVE_RE.finditer(question)}
    if not cves:
        return []
    out = [f.id for f in corpus if (f.cve_id or "").upper() in cves]
    return out[:k]


def strat_exact_package(
    question: str, corpus: list[BenchFinding], k: int
) -> list[str]:
    qtoks = set(_content_tokens(question))
    if not qtoks:
        return []
    out: list[str] = []
    for f in corpus:
        pkg = (f.package_name or "").lower()
        if not pkg:
            continue
        # Match exact package name OR last path component for namespaced
        # packages like `github.com/distribution/distribution`.
        candidates = {pkg}
        if "/" in pkg:
            candidates.add(pkg.rsplit("/", 1)[-1])
        if "-" in pkg:
            candidates.add(pkg.replace("-", ""))
        if candidates & qtoks:
            out.append(f.id)
    return out[:k]


def strat_token_jaccard(
    question: str, corpus: list[BenchFinding], k: int
) -> list[str]:
    q = _expand(_content_tokens(question))
    if not q:
        return []
    scored: list[tuple[str, float]] = []
    for f in corpus:
        cs = set(_content_tokens(_finding_text(f)))
        if not cs:
            continue
        union = q | cs
        inter = q & cs
        if not union:
            continue
        scored.append((f.id, len(inter) / len(union)))
    scored.sort(key=lambda p: -p[1])
    return [fid for fid, s in scored[:k] if s > 0]


def strat_hybrid(
    question: str, corpus: list[BenchFinding], k: int
) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for fid in strat_exact_cve(question, corpus, k):
        if fid not in seen:
            out.append(fid)
            seen.add(fid)
    for fid in strat_exact_package(question, corpus, k):
        if fid not in seen:
            out.append(fid)
            seen.add(fid)
    for fid in strat_bm25(question, corpus, k):
        if fid in seen:
            continue
        out.append(fid)
        seen.add(fid)
        if len(out) >= k:
            break
    if not out:
        # Last-ditch: production behaviour.
        for fid in strat_production(question, corpus, k):
            if fid not in seen:
                out.append(fid)
                seen.add(fid)
            if len(out) >= k:
                break
    return out[:k]


STRATEGIES = {
    "production": strat_production,
    "bm25": strat_bm25,
    "exact_cve": strat_exact_cve,
    "exact_package": strat_exact_package,
    "token_jaccard": strat_token_jaccard,
    "hybrid": strat_hybrid,
}


# ─── Metrics ───────────────────────────────────────────────────────────


def _recall_at_k(retrieved: list[str], gold: tuple[str, ...], k: int) -> float:
    if not gold:
        return 0.0
    top_k = retrieved[:k]
    hits = sum(1 for g in gold if g in top_k)
    return hits / len(gold)


def _first_rank(retrieved: list[str], gold: tuple[str, ...]) -> int | None:
    for i, fid in enumerate(retrieved):
        if fid in gold:
            return i + 1
    return None


def run_benchmark(top_k: int = 15) -> dict[str, Any]:
    """Run every strategy on every query; report metrics + per-case
    detail."""
    corpus = list(FINDINGS)
    cases_out: list[dict[str, Any]] = []
    summary: dict[str, dict[str, Any]] = {
        s: {
            "recall_at_1": [],
            "recall_at_5": [],
            "recall_at_15": [],
            "rr": [],
        }
        for s in STRATEGIES
    }
    by_cat: dict[str, dict[str, dict[str, list[float]]]] = {
        cat: {s: {"recall_at_5": [], "rr": []} for s in STRATEGIES}
        for cat in ("identifier", "symptom", "aggregation")
    }

    for q in QUERIES:
        per_strategy: dict[str, dict[str, Any]] = {}
        for s_name, fn in STRATEGIES.items():
            retrieved = fn(q.question, corpus, top_k)
            r1 = _recall_at_k(retrieved, q.gold_ids, 1)
            r5 = _recall_at_k(retrieved, q.gold_ids, 5)
            r15 = _recall_at_k(retrieved, q.gold_ids, 15)
            rank = _first_rank(retrieved, q.gold_ids)
            rr = (1.0 / rank) if rank else 0.0
            summary[s_name]["recall_at_1"].append(r1)
            summary[s_name]["recall_at_5"].append(r5)
            summary[s_name]["recall_at_15"].append(r15)
            summary[s_name]["rr"].append(rr)
            by_cat[q.category][s_name]["recall_at_5"].append(r5)
            by_cat[q.category][s_name]["rr"].append(rr)
            per_strategy[s_name] = {
                "retrieved": retrieved,
                "recall_at_5": round(r5, 4),
                "first_rank": rank,
            }
        cases_out.append(
            {
                "qid": q.qid,
                "question": q.question,
                "category": q.category,
                "gold_ids": list(q.gold_ids),
                "note": q.note,
                "per_strategy": per_strategy,
            }
        )

    def _avg(xs: list[float]) -> float:
        return round(sum(xs) / len(xs), 4) if xs else 0.0

    summary_out = {}
    for s_name, m in summary.items():
        summary_out[s_name] = {
            "recall_at_1": _avg(m["recall_at_1"]),
            "recall_at_5": _avg(m["recall_at_5"]),
            "recall_at_15": _avg(m["recall_at_15"]),
            "mrr": _avg(m["rr"]),
        }

    by_cat_out: dict[str, Any] = {}
    for cat, strat_metrics in by_cat.items():
        by_cat_out[cat] = {
            s: {
                "recall_at_5": _avg(v["recall_at_5"]),
                "mrr": _avg(v["rr"]),
            }
            for s, v in strat_metrics.items()
        }

    # Rank strategies by overall MRR — most-effective first.
    summary_sorted = dict(
        sorted(summary_out.items(), key=lambda kv: -kv[1]["mrr"])
    )

    return {
        "n_queries": len(QUERIES),
        "n_findings": len(FINDINGS),
        "top_k": top_k,
        "categories": {
            "identifier": sum(1 for q in QUERIES if q.category == "identifier"),
            "symptom": sum(1 for q in QUERIES if q.category == "symptom"),
            "aggregation": sum(1 for q in QUERIES if q.category == "aggregation"),
        },
        "summary": summary_sorted,
        "by_category": by_cat_out,
        "cases": cases_out,
        "interpretation": (
            "MRR + recall@5 are the headline metrics. The 'production' "
            "strategy mirrors what app/chat/context.py currently feeds "
            "the LLM (top-K by risk_score). hybrid combines exact-CVE / "
            "exact-package with BM25 backfill — typically the strongest "
            "on the identifier + symptom categories. Aggregation queries "
            "are inherently hard for any retrieval-only strategy because "
            "they ask for a category, not a specific finding."
        ),
    }

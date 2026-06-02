"""Synthetic finding corpus + labelled Q&A pairs for chat-retrieval
benchmarking (Track E1).

Each finding is a stripped-down ``findings`` document — only the
fields the chat retrieval / context layer actually reads. Each
question is a natural-language query paired with the *expected*
finding IDs that should be returned in the retrieved context for the
LLM to answer correctly.

The corpus is hand-crafted to exercise three classes of retrieval:

1. **Direct identifier mention** — the question names a CVE or a
   package by name; the gold finding contains that identifier.
2. **Symptom / description match** — the question describes a
   symptom (e.g. "SSRF in our HTTP client") that maps to the gold
   finding's description text but not its identifier.
3. **Cross-finding aggregation** — the question asks about all
   high-severity issues, multiple findings are gold.

Each finding has a unique ``id`` (str). Categorised so we can score
per-category as well as overall.
"""

from __future__ import annotations

from typing import Any, NamedTuple


class BenchFinding(NamedTuple):
    id: str
    cve_id: str | None
    package_name: str | None
    severity: str
    risk_score: float
    description: str
    agent_summary: str
    rule_id: str | None = None
    fixed_version: str | None = None
    kev: bool = False


class BenchQuery(NamedTuple):
    qid: str
    question: str
    gold_ids: tuple[str, ...]
    category: str  # "identifier" | "symptom" | "aggregation"
    note: str


# ─── Synthetic findings ────────────────────────────────────────────────
# Mix of realistic CVE shapes and Trivy-style misconfig rule rows.

FINDINGS: list[BenchFinding] = [
    BenchFinding(
        id="f01",
        cve_id="CVE-2023-45353",
        package_name="axios",
        severity="high",
        risk_score=78.0,
        description=(
            "Axios prior to 1.6.0 is vulnerable to server-side request "
            "forgery (SSRF) when handling redirects to private IP ranges."
        ),
        agent_summary="Upgrade axios to 1.6.0+ to remediate SSRF.",
        fixed_version="1.6.0",
        kev=False,
    ),
    BenchFinding(
        id="f02",
        cve_id="CVE-2024-21626",
        package_name="runc",
        severity="critical",
        risk_score=94.0,
        description=(
            "runc internal file descriptor leak ('Leaky Vessels') allows "
            "container escape to the host filesystem."
        ),
        agent_summary="Patch runc 1.1.12+. Listed in CISA KEV.",
        fixed_version="1.1.12",
        kev=True,
    ),
    BenchFinding(
        id="f03",
        cve_id="CVE-2022-23541",
        package_name="jsonwebtoken",
        severity="high",
        risk_score=72.0,
        description=(
            "jsonwebtoken algorithm confusion: HMAC keys can be supplied "
            "where an asymmetric public key is expected."
        ),
        agent_summary="Bump jsonwebtoken to 9.0.0; pin algorithm in verify().",
        fixed_version="9.0.0",
    ),
    BenchFinding(
        id="f04",
        cve_id="CVE-2023-26136",
        package_name="tough-cookie",
        severity="medium",
        risk_score=48.0,
        description=(
            "Prototype pollution in tough-cookie via crafted cookies."
        ),
        agent_summary="Upgrade tough-cookie to 4.1.3+.",
        fixed_version="4.1.3",
    ),
    BenchFinding(
        id="f05",
        cve_id="CVE-2023-44270",
        package_name="postcss",
        severity="medium",
        risk_score=40.0,
        description=(
            "ReDoS in postcss when parsing inline source maps in CSS."
        ),
        agent_summary="Upgrade postcss to 8.4.31+.",
        fixed_version="8.4.31",
    ),
    BenchFinding(
        id="f06",
        cve_id="CVE-2021-44228",
        package_name="log4j-core",
        severity="critical",
        risk_score=98.0,
        description=(
            "Log4Shell — JNDI lookup substitution allows remote code "
            "execution via attacker-controlled log content."
        ),
        agent_summary="Upgrade log4j-core to 2.17.1+.",
        fixed_version="2.17.1",
        kev=True,
    ),
    BenchFinding(
        id="f07",
        cve_id="CVE-2023-30533",
        package_name="sheetjs",
        severity="high",
        risk_score=70.0,
        description=(
            "Prototype pollution in SheetJS xlsx package when parsing "
            "untrusted xlsx files."
        ),
        agent_summary="Use the maintained CDN build (version 0.20.2+).",
        fixed_version="0.20.2",
    ),
    BenchFinding(
        id="f08",
        cve_id="CVE-2022-25883",
        package_name="semver",
        severity="medium",
        risk_score=45.0,
        description=(
            "Regular Expression Denial of Service (ReDoS) in semver "
            "package via crafted version strings."
        ),
        agent_summary="Upgrade semver to 7.5.2+.",
        fixed_version="7.5.2",
    ),
    BenchFinding(
        id="f09",
        cve_id="CVE-2024-29415",
        package_name="ip",
        severity="high",
        risk_score=68.0,
        description=(
            "ip package SSRF: isPublic() / isPrivate() do not classify "
            "0.0.0.0 correctly."
        ),
        agent_summary="Upgrade `ip` to 2.0.1+ or migrate to `ipaddr.js`.",
        fixed_version="2.0.1",
    ),
    BenchFinding(
        id="f10",
        cve_id="CVE-2023-4863",
        package_name="libwebp",
        severity="critical",
        risk_score=92.0,
        description=(
            "Heap buffer overflow in libwebp affecting Chromium-based "
            "browsers and other consumers; exploited in the wild."
        ),
        agent_summary="Upgrade libwebp to 1.3.2+.",
        fixed_version="1.3.2",
        kev=True,
    ),
    BenchFinding(
        id="f11",
        cve_id=None,
        package_name=None,
        severity="high",
        risk_score=66.0,
        rule_id="AVD-AWS-0086",
        description=(
            "Terraform: S3 bucket has public access block disabled — any "
            "object can be made world-readable."
        ),
        agent_summary="Set `block_public_acls = true` on the bucket.",
    ),
    BenchFinding(
        id="f12",
        cve_id=None,
        package_name=None,
        severity="critical",
        risk_score=85.0,
        rule_id="AVD-DS-0026",
        description=(
            "Dockerfile runs as root user — no `USER` directive and "
            "`HEALTHCHECK` runs privileged."
        ),
        agent_summary="Add `USER nonroot` and drop capabilities.",
    ),
    BenchFinding(
        id="f13",
        cve_id=None,
        package_name=None,
        severity="high",
        risk_score=64.0,
        rule_id="AVD-KSV-0001",
        description=(
            "Kubernetes pod allows process to gain higher privileges via "
            "`allowPrivilegeEscalation: true`."
        ),
        agent_summary="Set `securityContext.allowPrivilegeEscalation: false`.",
    ),
    BenchFinding(
        id="f14",
        cve_id=None,
        package_name=None,
        severity="critical",
        risk_score=88.0,
        rule_id="VW-SECRET-AWS",
        description=(
            "Hard-coded AWS access key found in `infra/deploy.sh`."
        ),
        agent_summary="Rotate the key in IAM and load it from a secret manager.",
    ),
    BenchFinding(
        id="f15",
        cve_id="CVE-2023-2253",
        package_name="github.com/distribution/distribution",
        severity="medium",
        risk_score=44.0,
        description=(
            "Distribution registry: HTTP API memory exhaustion via "
            "manifest deletion races."
        ),
        agent_summary="Bump distribution to v2.8.2-beta.1.",
        fixed_version="2.8.2-beta.1",
    ),
]


# ─── Q&A pairs ─────────────────────────────────────────────────────────

QUERIES: list[BenchQuery] = [
    # ── Direct identifier mention ─────────────────────────────────────
    BenchQuery(
        qid="q-cve-log4shell",
        question="Are we still affected by log4shell, and what's the patched version?",
        gold_ids=("f06",),
        category="identifier",
        note="symbolic name + asks for fixed_version",
    ),
    BenchQuery(
        qid="q-cve-21626",
        question="Tell me about CVE-2024-21626 in our scan.",
        gold_ids=("f02",),
        category="identifier",
        note="exact CVE id mention",
    ),
    BenchQuery(
        qid="q-cve-44228",
        question="What's the impact of CVE-2021-44228 on us?",
        gold_ids=("f06",),
        category="identifier",
        note="exact CVE id mention",
    ),
    BenchQuery(
        qid="q-pkg-axios",
        question="Do we have any open issues in axios?",
        gold_ids=("f01",),
        category="identifier",
        note="package name only",
    ),
    BenchQuery(
        qid="q-pkg-jsonwebtoken",
        question="Is our jsonwebtoken usage at risk?",
        gold_ids=("f03",),
        category="identifier",
        note="package name + risk framing",
    ),
    BenchQuery(
        qid="q-pkg-libwebp",
        question="What's the libwebp situation?",
        gold_ids=("f10",),
        category="identifier",
        note="package name only, casual phrasing",
    ),
    BenchQuery(
        qid="q-pkg-runc",
        question="Have we patched runc yet?",
        gold_ids=("f02",),
        category="identifier",
        note="package name + remediation framing",
    ),
    # ── Symptom / description match ───────────────────────────────────
    BenchQuery(
        qid="q-symptom-ssrf-http",
        question="Any SSRF issues in our HTTP client libraries?",
        gold_ids=("f01", "f09"),
        category="symptom",
        note="SSRF symptom matches axios + ip",
    ),
    BenchQuery(
        qid="q-symptom-redos",
        question="Are there any regex denial-of-service vulnerabilities?",
        gold_ids=("f05", "f08"),
        category="symptom",
        note="ReDoS in postcss + semver",
    ),
    BenchQuery(
        qid="q-symptom-proto-pollution",
        question="Show me the prototype pollution findings.",
        gold_ids=("f04", "f07"),
        category="symptom",
        note="prototype pollution: tough-cookie + sheetjs",
    ),
    BenchQuery(
        qid="q-symptom-container-escape",
        question="Do we have any container-escape risks?",
        gold_ids=("f02",),
        category="symptom",
        note="runc Leaky Vessels described as 'container escape'",
    ),
    BenchQuery(
        qid="q-symptom-secrets",
        question="Are there hard-coded credentials anywhere?",
        gold_ids=("f14",),
        category="symptom",
        note="AWS-key secret leak finding",
    ),
    BenchQuery(
        qid="q-symptom-iac-s3",
        question="Any AWS S3 exposure issues?",
        gold_ids=("f11",),
        category="symptom",
        note="Terraform S3 misconfig",
    ),
    BenchQuery(
        qid="q-symptom-k8s-priv",
        question="Are any of our pods running with privilege escalation enabled?",
        gold_ids=("f13",),
        category="symptom",
        note="Kubernetes allowPrivilegeEscalation",
    ),
    BenchQuery(
        qid="q-symptom-dockerfile-root",
        question="Anything bad in our Dockerfiles around root?",
        gold_ids=("f12",),
        category="symptom",
        note="Dockerfile USER root",
    ),
    BenchQuery(
        qid="q-symptom-rce-injection",
        question="Do we have any remote code execution risks?",
        gold_ids=("f06",),
        category="symptom",
        note="RCE via Log4Shell description",
    ),
    # ── Cross-finding aggregation ─────────────────────────────────────
    BenchQuery(
        qid="q-agg-criticals",
        question="What are all the critical findings I should look at first?",
        gold_ids=("f02", "f06", "f10", "f12", "f14"),
        category="aggregation",
        note="all severity=critical rows",
    ),
    BenchQuery(
        qid="q-agg-kev",
        question="Which findings are on the CISA KEV list?",
        gold_ids=("f02", "f06", "f10"),
        category="aggregation",
        note="all kev=True rows",
    ),
    BenchQuery(
        qid="q-agg-misconfig",
        question="Show me the infrastructure / IaC misconfigurations.",
        gold_ids=("f11", "f12", "f13"),
        category="aggregation",
        note="all rule_id=AVD-* rows",
    ),
]

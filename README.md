# VulnWatch

SBOM-driven vulnerability management. Scan repositories with Syft + Trivy, dedupe findings across rescans, enrich with EPSS + KEV + reachability, and auto-remediate with CrewAI agents that open (and optionally merge) pull requests.

FastAPI + ARQ on MongoDB + Redis, with a React frontend, an MCP server, a push-mode CI CLI, and a one-command Azure deploy.

---

## Highlights

- **Scan once, learn everything.** A single Trivy fs walk produces dependency CVEs, IaC misconfigurations, and committed-secret findings; Syft emits CycloneDX + SPDX in one pass.
- **Risk that isn't just CVSS.** Composite `risk_score` = severity × reachability × EPSS × KEV × asset exposure × business criticality, with a KEV floor for actively-exploited vulns and DB-overridable weights.
- **Broker-decoupled remediation.** Four chained ARQ jobs (scanner → classifier → policy → remediation) open PRs, optionally poll CI, and auto-merge on green — gated by branch-protection / signed-commit / dry-run safety rails.
- **Push-mode pre-merge gate.** `vulnwatch ci` CLI + project tokens. Exit 0 = pass, 1 = blocked, 2 = infra. Bundled GitHub composite action wraps install + verdict + PR comment.
- **Standards-first export.** SARIF 2.1.0 (GitHub Security tab), VEX (OpenVEX / CycloneDX-VEX / CSAF 2.0), SBOM diff, executive HTML reports, NIST/ISO/SOC2/PCI-DSS compliance coverage.
- **Operational integrations.** HMAC-signed webhook bus (Slack / Teams / generic), one-way auto-create + bidirectional close-sync to GitHub Issues / Jira / Linear, append-only audit log.
- **Built-in research surface.** In-tree benchmarks + analytics for risk score, reachability, typo-squat, agent quality, chat retrieval, SBOM/scanner agreement, triage workflow, and compliance-mapping defensibility — plus persisted matplotlib corpus snapshots.

---

## Quick start

```bash
cp .env.example .env
docker compose up --build -d
```

- API health: `http://localhost:8000/api/health`
- Frontend: `http://localhost:3000`

The `seed` container creates the initial admin account from `ADMIN_EMAIL` / `ADMIN_PASSWORD` in `.env`.

---

## Documentation

| Doc | Purpose |
| --- | --- |
| [`docs/INDEX.md`](docs/INDEX.md) | Structured deep-dive entry point |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Components and scan lifecycle |
| [`docs/API.md`](docs/API.md) | Route catalog + auth/role model |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | Scaling, queueing, cancellation, troubleshooting |
| [`backend/README.md`](backend/README.md) | Backend + worker dev notes |
| [`mcp/README.md`](mcp/README.md) | MCP server — every API endpoint as an LLM tool |
| [`cli/README.md`](cli/README.md) | `vulnwatch ci` push-mode CI gate |
| [`terraform/README.md`](terraform/README.md) | Single-VM Azure deploy (Debian 12 + Docker + Caddy) |

---

## Feature reference

<details>
<summary><strong>Scanning &amp; SBOM</strong></summary>

- Syft + Trivy multi-scanner: dependency CVEs, IaC misconfigurations, committed secrets in one fs walk
- CycloneDX + SPDX-JSON emitted from a single Syft invocation
- Customer-supplied SBOM upload (CycloneDX / SPDX) — bypasses clone + Syft + Trivy
- Container-image scanning via Trivy `image` with SLSA / sigstore attestation surface
- Optional nested-dependency OSV analysis (deadline-bounded)
- Lightweight import-grep reachability classification
- Inline GitHub Security Advisory enrichment per scan
- SBOM diff between any two scans (added / removed / upgraded components)

</details>

<details>
<summary><strong>Risk &amp; triage</strong></summary>

- EPSS + CISA KEV daily-cron caches, cold-start refresh on worker boot
- Composite 0–100 `risk_score` with per-input multipliers, KEV floor, and DB-overridable weights
- Real-time KEV / EPSS drift alerts on existing findings
- Typo-squat / starjacking heuristic detection
- MTTR + open-finding burn-down dashboards
- Triage SLA + SBOM-step SLA with optional webhook alerts

</details>

<details>
<summary><strong>Remediation automation</strong></summary>

- Broker-decoupled CrewAI: four chained ARQ jobs (scanner → classifier → policy → remediation)
- Remediation pull requests with optional CI polling and opt-in auto-merge on green
- Auto-merge agent cron — periodically merges every open VulnWatch PR for opted-in projects
- Safety rails: branch-protection check, signed-commit requirement, dry-run mode
- Per-project minimum severity threshold for PR creation

</details>

<details>
<summary><strong>Standards &amp; export</strong></summary>

- SARIF 2.1.0 — upload alongside CodeQL / Dependabot to GitHub's Security tab
- VEX export per project — OpenVEX / CycloneDX-VEX / CSAF 2.0
- Push-mode pre-merge gate: `vulnwatch ci` CLI + project tokens
- Weekly + monthly executive reports (print-friendly HTML)
- Compliance coverage reports — NIST 800-53 / ISO 27001 / SOC 2 / PCI-DSS, with gap-audit and weekly trajectory snapshots

</details>

<details>
<summary><strong>Integrations</strong></summary>

- HMAC-signed outbound webhook event bus with retry — subscribe to any audit-event action
- Native Slack (Block Kit) + Microsoft Teams (MessageCard) message formatting
- One-way issue-tracker sync — GitHub Issues, Jira, Linear (auto-create on configured events)
- Bidirectional close-sync — terminal closes in tracker propagate back to finding status
- Append-only audit log
- Continuous monitoring via per-project scan intervals
- Public VDP intake page for external security researchers
- Chat-with-findings — scope-grounded, no general-knowledge hallucinations

</details>

<details>
<summary><strong>Research surface</strong></summary>

In-tree benchmarks + analytics on persisted production data:

- **Track A** — Risk-score validity: per-finding export, per-component ablation (Spearman + Top-K), pure-Python L2 logistic regression for learned weights
- **Track B** — Reachability heuristic: labelled corpus + AST / invocation classifier sibling to the production grep classifier
- **Track C** — Typo-squat detector: labelled benchmark + multi-signal ensemble with per-signal AUC + ROC
- **Track D** — CrewAI agent evaluation: PR merge rate by ecosystem/severity/kind, hallucination upper-bound, broker-vs-inproc latency comparison
- **Track E** — Chat retrieval: labelled Q&A corpus + multi-strategy evaluator (BM25 / exact-CVE / token-Jaccard / hybrid) with recall@K + MRR
- **Track F** — Scanner / SBOM quality: per-project SBOM reproducibility + flicker, multi-source agreement, `sbom_quality` correlation breakdown
- **Track G** — Triage workflow analytics: SLA-breach predictor + dedupe efficacy audit
- **Track H** — Compliance mapping defensibility: structural gap audit + weekly cron-persisted coverage trajectory
- **Track I** — Unified `<Markdown/>` component across every CommonMark surface
- **Corpus reports** — named, persisted matplotlib infographic snapshots of workspace state

</details>

---

## Scaling

Parallel processing combines worker replicas and per-container ARQ concurrency:

- `WORKER_MAX_JOBS` — concurrency inside each worker container
- `docker compose up -d --scale worker=4` — number of worker containers

Recommended for scan-heavy workloads: keep `WORKER_MAX_JOBS=1` and scale containers first.

---

## Runtime notes

- A scan can be cancelled via `POST /api/scans/{scan_id}/cancel`. Pass `?force=true` to flip the scan to `cancelled` immediately and SIGKILL the active subprocess group.
- Mass scans support sequential (`run_mass_scans`) or parallel (`trigger_scan` per project) queuing.
- Nested OSV requires CycloneDX dependency edges (`dependencies[].dependsOn`).

---

## Production deployment (Azure)

`terraform/` ships a one-command single-VM deploy:

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars      # set domain + RG name
terraform init
terraform apply
# … create the DNS A record printed in the output ⇢ Caddy auto-HTTPS on first hit
```

Provisions a Debian 12 VM **inside an existing resource group** (Contributor on the RG is enough — no subscription-wide rights), opens 22 / 80 / 443, installs Docker + Caddy via cloud-init, rsyncs the repo, generates a `.env` with random secrets, and runs `docker compose up -d --build`. Tear-down is `./destroy.sh` and leaves the resource group intact.

See [`terraform/README.md`](terraform/README.md) for variables, sizing, and SSH troubleshooting.

# vulnwatch-cli

Push-mode pre-merge gate for [VulnWatch](../). Runs in CI: triggers a
scan against a hosted VulnWatch backend, polls until terminal, fetches
the policy verdict, exits non-zero if blocking.

## Install

```bash
pip install ./cli   # from repo root
# or, after publishing:
pip install vulnwatch-cli
```

## Usage

```bash
vulnwatch ci \
  --server  https://vulnwatch.example.com \
  --project 6532abc...                    \
  --token   pt_652...                     \
  --ref     "$GITHUB_SHA"                 \
  --min-severity   high                   \
  --min-risk-score 70                     \
  --block-on-kev                          \
  --wait-timeout 1800
```

All flags can also be set via env: `VULNWATCH_SERVER`,
`VULNWATCH_PROJECT`, `VULNWATCH_TOKEN`. `--ref` reads `GITHUB_SHA` by
default.

### Mint a project token

In the VulnWatch UI: Project detail → "API tokens" → "Mint token". Copy
the secret immediately — it is shown **once**, never again.

### Exit codes

| Code | Meaning                                                          |
| ---- | ---------------------------------------------------------------- |
| 0    | scan completed, policy verdict is PASS                           |
| 1    | scan completed, policy verdict is BLOCKED                        |
| 2    | infra failure (auth / network / scan didn't terminate in budget) |

### GitHub Actions example

Use the bundled composite action (preferred — handles install,
verdict polling, and PR comment in one step):

```yaml
- uses: ./.github/actions/vulnwatch-ci
  with:
    server:  ${{ secrets.VULNWATCH_SERVER }}
    project: ${{ secrets.VULNWATCH_PROJECT }}
    token:   ${{ secrets.VULNWATCH_TOKEN }}
    min-severity: high
    min-risk-score: 70
```

Or call the CLI directly:

```yaml
- name: VulnWatch pre-merge gate
  env:
    VULNWATCH_SERVER:  ${{ secrets.VULNWATCH_SERVER }}
    VULNWATCH_PROJECT: ${{ secrets.VULNWATCH_PROJECT }}
    VULNWATCH_TOKEN:   ${{ secrets.VULNWATCH_TOKEN }}
  run: |
    pip install vulnwatch-cli
    vulnwatch ci --min-severity high --min-risk-score 70 --format json > verdict.json
    vulnwatch pr-comment --input verdict.json > comment.md
    gh pr comment "$PR_NUMBER" --body-file comment.md
```

The job fails on exit 1 (blocking) or 2 (infra), unblocking the merge
only when VulnWatch confirms PASS.

### Machine-readable output

`--format json` prints a single JSON document containing the scan
metadata and the full verdict (including every blocking finding's CVE,
severity, risk score, file path, and reason). Phase B's PR-comment
formatter consumes this verbatim.

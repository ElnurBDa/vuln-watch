# `vulnwatch-ci` GitHub Action

Composite action wrapping the [`vulnwatch ci`](../../../cli/) CLI.
Triggers a scan, polls until terminal, posts a Markdown verdict
comment on the PR, and fails the job if the policy is violated.

## Quick start

```yaml
- name: VulnWatch pre-merge gate
  uses: ./.github/actions/vulnwatch-ci
  with:
    server:  https://vulnwatch.example.com
    project: ${{ secrets.VULNWATCH_PROJECT_ID }}
    token:   ${{ secrets.VULNWATCH_TOKEN }}
    min-severity:    high
    min-risk-score:  70
    block-on-kev:    "true"
```

When publishing the action to a separate repo, replace the
`uses: ./.github/...` path with `uses: yourorg/vulnwatch-ci@v1`.

## Inputs

| Input             | Default          | Description                                                              |
| ----------------- | ---------------- | ------------------------------------------------------------------------ |
| `server`          | (required)       | Base URL of the VulnWatch backend                                        |
| `project`         | (required)       | Project ID (24-char Mongo ObjectId)                                      |
| `token`           | (required)       | Project token (`pt_…`) minted from the UI                                |
| `min-severity`    | `high`           | Block if any open finding ≥ this severity                                |
| `min-risk-score`  | `0`              | Block if any open finding's `risk_score` ≥ this. `0` disables            |
| `block-on-kev`    | `true`           | Block if any open finding is on the CISA KEV list                        |
| `wait-timeout`    | `1800`           | Seconds to wait for terminal scan state                                  |
| `comment-on-pr`   | `true`           | Post a Markdown summary comment on the PR                                |
| `github-token`    | `github.token`   | Token used to post the comment                                           |

## Outputs

| Output          | Description                                |
| --------------- | ------------------------------------------ |
| `blocked`       | `true` if BLOCKED, else `false`            |
| `verdict-json`  | Path to the JSON verdict file              |

## Comment formatter

`vulnwatch pr-comment` reads the JSON verdict and emits Markdown. You
can call it directly in workflows that don't use this composite action:

```bash
vulnwatch ci --format json > verdict.json
vulnwatch pr-comment --input verdict.json > comment.md
gh pr comment "$PR_NUMBER" --body-file comment.md
```

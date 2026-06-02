"""Render the verdict JSON produced by `vulnwatch ci --format json`
into a Markdown PR comment.

Reads the verdict on stdin (or from `--input <path>`); prints Markdown
on stdout. The GitHub Action piping is just:

    vulnwatch ci --format json > verdict.json
    vulnwatch pr-comment --input verdict.json > comment.md
    gh pr comment "$PR_NUMBER" --body-file comment.md

The formatter is its own subcommand so the CLI core stays small and
re-usable: GitLab CI or a generic PR bot can call it the same way.
"""
from __future__ import annotations

import json
import sys
from typing import Any

import click


_HEADER = "## VulnWatch — pre-merge security check"
_PASS_BADGE = "![status](https://img.shields.io/badge/VulnWatch-PASS-5ae8b5)"
_BLOCK_BADGE = "![status](https://img.shields.io/badge/VulnWatch-BLOCKED-ff5577)"
_INPROG_BADGE = "![status](https://img.shields.io/badge/VulnWatch-checking-ffd166)"


def _badge(verdict: dict[str, Any]) -> str:
    if verdict.get("blocked"):
        return _BLOCK_BADGE
    status = str(verdict.get("scan_status") or "")
    if status not in {"completed", "failed", "cancelled"}:
        return _INPROG_BADGE
    return _PASS_BADGE


def _format_finding(f: dict[str, Any]) -> str:
    ident = f.get("cve_id") or f.get("rule_id") or f.get("id") or "?"
    sev = (f.get("severity") or "?").upper()
    risk = f.get("risk_score")
    risk_s = f"`risk={int(risk)}`" if isinstance(risk, (int, float)) else ""
    pkg = f.get("package_name") or ""
    fp = f.get("file_path") or ""
    extra: list[str] = []
    if pkg:
        extra.append(f"package: `{pkg}`")
    if fp:
        extra.append(f"file: `{fp}`")
    detail = " · ".join(extra)
    reason = f.get("reason") or ""
    line = f"- **{sev}** `{ident}` {risk_s} — _{reason}_"
    if detail:
        line += f"  \n  &nbsp;&nbsp;{detail}"
    return line


def render(payload: dict[str, Any]) -> str:
    """Top-level entry: produce the full Markdown comment."""
    verdict = payload.get("verdict") or payload  # accept either shape
    scan = payload.get("scan") or {}

    lines: list[str] = [_HEADER, "", _badge(verdict), ""]

    summary = verdict.get("summary") or ""
    if summary:
        lines.extend([summary, ""])

    bf = verdict.get("blocking_findings") or []
    if bf:
        lines.append(f"### {len(bf)} blocking finding(s)")
        lines.append("")
        for f in bf:
            lines.append(_format_finding(f))
        lines.append("")

    gates = verdict.get("gates") or {}
    if gates:
        lines.append("<details><summary>Gates applied</summary>")
        lines.append("")
        for k, v in gates.items():
            lines.append(f"- `{k}` = `{v}`")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    sid = verdict.get("scan_id") or scan.get("id")
    status = verdict.get("scan_status") or scan.get("status")
    if sid:
        lines.append(f"<sub>scan `{sid}` — status `{status or '?'}`</sub>")

    return "\n".join(lines).rstrip() + "\n"


@click.command("pr-comment")
@click.option("--input", "input_path", default="-",
              help="Path to verdict JSON (default: stdin).")
def pr_comment_command(input_path: str) -> None:
    """Render `vulnwatch ci --format json` output as Markdown."""
    if input_path == "-":
        raw = sys.stdin.read()
    else:
        with open(input_path, "r", encoding="utf-8") as f:
            raw = f.read()
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        click.echo(f"[pr-comment] invalid JSON on input: {exc}", err=True)
        sys.exit(2)
    click.echo(render(payload), nl=False)

"""`vulnwatch ci` — trigger a scan against a VulnWatch backend, poll
until terminal, fetch the policy verdict, and exit non-zero if blocked.

Designed to drop into any CI environment. Authenticates with a project
token minted from the VulnWatch UI; tokens are scoped to one project so
the secret leaking from CI logs cannot be used to read other projects.

Exit codes:
    0  — scan completed and policy verdict is PASS
    1  — scan completed but verdict is BLOCKED
    2  — infrastructure failure (network / auth / scan didn't reach a
         terminal state inside --wait-timeout)
"""
from __future__ import annotations

import json
import os
import sys
import time
from typing import Any

import click
import httpx

from vulnwatch_cli import __version__

DEFAULT_TIMEOUT_SEC = 1800
POLL_INTERVAL_SEC = 10
TERMINAL_STATUSES = {"completed", "failed", "cancelled"}


@click.group()
@click.version_option(__version__, prog_name="vulnwatch")
def cli() -> None:
    """VulnWatch CLI."""


from vulnwatch_cli.pr_comment import pr_comment_command  # noqa: E402

cli.add_command(pr_comment_command)


@cli.command("ci")
@click.option("--server", required=True, envvar="VULNWATCH_SERVER",
              help="Base URL of the VulnWatch API (env: VULNWATCH_SERVER)")
@click.option("--project", "project_id", required=True, envvar="VULNWATCH_PROJECT",
              help="Project ID (env: VULNWATCH_PROJECT)")
@click.option("--token", required=True, envvar="VULNWATCH_TOKEN",
              help="Project token, e.g. pt_… (env: VULNWATCH_TOKEN)")
@click.option("--ref", default=None, envvar="GITHUB_SHA",
              help="Optional git ref / SHA — recorded in scan metadata only.")
@click.option("--min-severity", default="high", show_default=True,
              type=click.Choice(["critical", "high", "medium", "low"]),
              help="Block if any open finding meets/exceeds this severity.")
@click.option("--min-risk-score", default=0.0, show_default=True, type=float,
              help="Block if any open finding's composite risk_score >= this. 0 disables.")
@click.option("--block-on-kev/--no-block-on-kev", default=True,
              help="Block if any open finding is on the CISA KEV list.")
@click.option("--wait-timeout", default=DEFAULT_TIMEOUT_SEC, show_default=True, type=int,
              help="Seconds to wait for the scan to reach a terminal state.")
@click.option("--poll-interval", default=POLL_INTERVAL_SEC, show_default=True, type=int,
              help="Seconds between status polls.")
@click.option("--format", "output_format", default="text", show_default=True,
              type=click.Choice(["text", "json"]),
              help="Human-readable summary vs. machine-readable JSON.")
@click.option("--insecure", is_flag=True, default=False,
              help="Disable TLS verification (NOT for production).")
def ci_command(
    server: str,
    project_id: str,
    token: str,
    ref: str | None,
    min_severity: str,
    min_risk_score: float,
    block_on_kev: bool,
    wait_timeout: int,
    poll_interval: int,
    output_format: str,
    insecure: bool,
) -> None:
    """Push-mode pre-merge gate.

    Triggers a scan, polls until terminal, fetches the policy verdict,
    and exits 0 (pass) / 1 (blocked) / 2 (infra error).
    """
    base = server.rstrip("/")
    headers = {"Authorization": f"Bearer {token}", "User-Agent": f"vulnwatch-cli/{__version__}"}

    transport_kw = {"verify": not insecure, "timeout": 60.0}

    try:
        with httpx.Client(headers=headers, **transport_kw) as client:
            scan_id = _trigger_scan(client, base, project_id, ref, output_format)
            scan_doc = _wait_for_terminal(
                client, base, scan_id, wait_timeout, poll_interval, output_format
            )
            verdict = _fetch_verdict(
                client,
                base,
                scan_id,
                min_severity=min_severity,
                min_risk_score=min_risk_score,
                block_on_kev=block_on_kev,
            )
    except _CliError as exc:
        _emit({"error": str(exc), "stage": exc.stage}, output_format, level="error")
        sys.exit(2)
    except httpx.HTTPError as exc:
        _emit({"error": f"network error: {exc}", "stage": "transport"}, output_format, level="error")
        sys.exit(2)

    if output_format == "json":
        click.echo(json.dumps({"scan": scan_doc, "verdict": verdict}, default=str, indent=2))
    else:
        _print_text_summary(scan_doc, verdict)

    sys.exit(1 if verdict.get("blocked") else 0)


# ─── helpers ──────────────────────────────────────────────────────────────


class _CliError(Exception):
    def __init__(self, msg: str, *, stage: str) -> None:
        super().__init__(msg)
        self.stage = stage


def _emit(payload: dict[str, Any], output_format: str, *, level: str = "info") -> None:
    if output_format == "json":
        click.echo(json.dumps({**payload, "level": level}, default=str), err=(level == "error"))
    else:
        prefix = {"info": "[info]", "error": "[error]", "warn": "[warn]"}.get(level, "[info]")
        click.echo(f"{prefix} {payload}", err=(level == "error"))


def _trigger_scan(client: httpx.Client, base: str, project_id: str, ref: str | None, fmt: str) -> str:
    body: dict[str, Any] = {}
    # The pipeline body is optional and the server uses defaults when omitted.
    # We don't pass `ref` into the trigger payload (the server clones from
    # the project's repo_url); it's surfaced in the CLI output for context only.
    r = client.post(f"{base}/api/projects/{project_id}/scan", json=body)
    if r.status_code == 401:
        raise _CliError("Authentication failed (token invalid / expired / revoked)", stage="auth")
    if r.status_code == 403:
        raise _CliError("Project token is not scoped to this project", stage="auth")
    if r.status_code >= 400:
        raise _CliError(f"trigger_scan returned {r.status_code}: {r.text[:200]}", stage="trigger")
    data = r.json()
    sid = data.get("scan_id")
    if not sid:
        raise _CliError(f"trigger_scan did not return scan_id: {data}", stage="trigger")
    _emit({"event": "scan_triggered", "scan_id": sid, "ref": ref}, fmt)
    return str(sid)


def _wait_for_terminal(
    client: httpx.Client,
    base: str,
    scan_id: str,
    wait_timeout: int,
    poll_interval: int,
    fmt: str,
) -> dict[str, Any]:
    deadline = time.monotonic() + max(60, wait_timeout)
    last_status: str | None = None
    while True:
        if time.monotonic() > deadline:
            raise _CliError(
                f"scan did not reach a terminal state in {wait_timeout}s "
                f"(last status: {last_status})",
                stage="poll",
            )
        r = client.get(f"{base}/api/scans/{scan_id}")
        if r.status_code == 401:
            raise _CliError("Authentication failed mid-poll", stage="auth")
        if r.status_code >= 400:
            raise _CliError(f"scan poll returned {r.status_code}: {r.text[:200]}", stage="poll")
        doc = r.json()
        status = str(doc.get("status") or "")
        if status != last_status:
            _emit({"event": "scan_status", "scan_id": scan_id, "status": status}, fmt)
            last_status = status
        if status in TERMINAL_STATUSES:
            return doc
        time.sleep(max(1, poll_interval))


def _fetch_verdict(
    client: httpx.Client,
    base: str,
    scan_id: str,
    *,
    min_severity: str,
    min_risk_score: float,
    block_on_kev: bool,
) -> dict[str, Any]:
    params = {
        "min_severity": min_severity,
        "min_risk_score": str(min_risk_score),
        "block_on_kev": "true" if block_on_kev else "false",
    }
    r = client.get(f"{base}/api/scans/{scan_id}/policy-verdict", params=params)
    if r.status_code >= 400:
        raise _CliError(f"verdict returned {r.status_code}: {r.text[:200]}", stage="verdict")
    return r.json()


def _print_text_summary(scan_doc: dict[str, Any], verdict: dict[str, Any]) -> None:
    blocked = bool(verdict.get("blocked"))
    bar = "═" * 60
    click.echo(bar)
    click.echo(f"  Scan {verdict.get('scan_id', '?')} — {verdict.get('scan_status', '?')}")
    click.echo(bar)
    click.echo(f"  Verdict: {'BLOCKED' if blocked else 'PASS'}")
    click.echo(f"  Summary: {verdict.get('summary', '')}")
    bf = verdict.get("blocking_findings") or []
    if bf:
        click.echo("")
        click.echo("  Blocking findings:")
        for f in bf:
            ident = f.get("cve_id") or f.get("rule_id") or f.get("id")
            sev = f.get("severity") or "?"
            risk = f.get("risk_score")
            extra = f"  risk={risk:.0f}" if isinstance(risk, (int, float)) else ""
            click.echo(f"    • [{sev:8}] {ident}{extra}  — {f.get('reason', '')}")
            if f.get("package_name"):
                click.echo(f"               package: {f['package_name']}")
            if f.get("file_path"):
                click.echo(f"               file:    {f['file_path']}")
    click.echo(bar)


def main() -> None:
    """Entry-point shim — used by tests / direct invocation."""
    cli(prog_name="vulnwatch")


if __name__ == "__main__":
    main()

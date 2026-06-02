"""Run Syft and Trivy CLIs (blocking — call from asyncio.to_thread in the worker).

Each runner accepts `is_cancelled` so a force-cancel can SIGKILL the subprocess
group via `scan_tools.proc.run_cancellable` instead of waiting the full stage out.
Default per-stage timeouts come from `app.config.settings`.
"""

from __future__ import annotations

import os
from collections.abc import Callable
from pathlib import Path

from app.config import settings
from app.scan_tools.proc import run_cancellable


def _trivy_cache_args() -> list[str]:
    """NFR P-12: pass --cache-dir explicitly so Trivy uses the shared volume even if
    some container layer resets $TRIVY_CACHE_DIR. Empty string → Trivy defaults."""
    cache = os.environ.get("TRIVY_CACHE_DIR", "").strip()
    return ["--cache-dir", cache] if cache else []


def run_syft(
    repo_root: Path,
    output_json: Path,
    *,
    timeout_sec: int | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    spdx_output: Path | None = None,
) -> None:
    """Run Syft, emit CycloneDX-JSON and (optionally) SPDX-JSON in the same invocation.

    Single-pass dual-output keeps the scan budget tight: parsing the repo twice would
    double the SBOM stage cost. SPDX is required by ENISA SBOM guidance and NIST SP
    800-218; CycloneDX is what the rest of the pipeline (Trivy SBOM, OSV nested walk)
    consumes.
    """
    if timeout_sec is None:
        timeout_sec = settings.syft_timeout_sec
    output_json.parent.mkdir(parents=True, exist_ok=True)
    out = str(output_json.resolve())
    cmd = [
        "syft",
        "scan",
        str(repo_root.resolve()),
        "--output",
        f"cyclonedx-json={out}",
    ]
    if spdx_output is not None:
        spdx_output.parent.mkdir(parents=True, exist_ok=True)
        cmd.extend(["--output", f"spdx-json={spdx_output.resolve()!s}"])
    run_cancellable(
        cmd,
        timeout_sec=timeout_sec,
        is_cancelled=is_cancelled,
    )


def run_trivy_cyclonedx(
    repo_root: Path,
    output_json: Path,
    *,
    timeout_sec: int | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> None:
    """Emit CycloneDX JSON from Trivy's own SBOM analysis (lockfiles / manifests).

    Use when Syft produces no components or no `dependencies` graph — Trivy may still
    resolve a graph from package metadata.
    """
    if timeout_sec is None:
        timeout_sec = settings.trivy_timeout_sec
    output_json.parent.mkdir(parents=True, exist_ok=True)
    run_cancellable(
        [
            "trivy",
            *_trivy_cache_args(),
            "fs",
            str(repo_root.resolve()),
            "--format",
            "cyclonedx",
            "--output",
            str(output_json.resolve()),
        ],
        timeout_sec=timeout_sec,
        is_cancelled=is_cancelled,
    )


def run_trivy_image(
    image_ref: str,
    output_json: Path,
    *,
    timeout_sec: int | None = None,
    is_cancelled: Callable[[], bool] | None = None,
) -> None:
    """Tier 5 #24 — `trivy image <ref>`. Pulls or uses a cached image
    and reports vulnerabilities in the OS package layer plus any
    language-runtime packages baked into the image.

    Skips secrets / misconfig (those make sense on the source tree,
    not on the runtime image). Pulling is left to Trivy; for private
    registries set `DOCKER_CONFIG` so Trivy reads existing creds.
    """
    if timeout_sec is None:
        timeout_sec = settings.trivy_timeout_sec
    output_json.parent.mkdir(parents=True, exist_ok=True)
    run_cancellable(
        [
            "trivy",
            *_trivy_cache_args(),
            "image",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--output",
            str(output_json.resolve()),
            image_ref,
        ],
        timeout_sec=timeout_sec,
        is_cancelled=is_cancelled,
    )


def run_trivy_fs(
    repo_root: Path,
    output_json: Path,
    *,
    timeout_sec: int | None = None,
    is_cancelled: Callable[[], bool] | None = None,
    scanners: list[str] | None = None,
) -> None:
    """Run Trivy filesystem/repository scan — reliably produces `Results[].Vulnerabilities`.

    `trivy sbom` on third‑party CycloneDX (e.g. from Syft) often yields an empty report on
    current Trivy releases; scanning the checkout matches lockfiles/manifests to the vuln DB.

    `scanners` selects which Trivy detectors to run in this single invocation
    — defaults to `["vuln"]` for backward compatibility. Pass any subset of
    `["vuln", "misconfig", "secret"]` to broaden coverage at near-zero
    marginal cost (Trivy walks the same tree once).
    """
    if timeout_sec is None:
        timeout_sec = settings.trivy_timeout_sec
    if not scanners:
        scanners = ["vuln"]
    output_json.parent.mkdir(parents=True, exist_ok=True)
    run_cancellable(
        [
            "trivy",
            *_trivy_cache_args(),
            "fs",
            str(repo_root.resolve()),
            "--scanners",
            ",".join(scanners),
            "--format",
            "json",
            "--output",
            str(output_json.resolve()),
        ],
        timeout_sec=timeout_sec,
        is_cancelled=is_cancelled,
    )

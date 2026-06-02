"""SLSA / sigstore attestation surface (Tier 5 #21).

Best-effort wrapper around the `cosign` CLI. For each container-image
ref scanned via Tier 5 #24, we run ``cosign tree <image>`` to detect
whether the image carries any signatures or in-toto attestations,
parse the output, and stamp a structured result on the scan
(``scan.slsa_attestations``).

This is *surface*, not enforcement: we expose the data so an operator
can see "this image isn't signed" or "this image has SLSA provenance"
without re-doing the lookup, and let policy / UX layers gate on it.

Cosign is **optional**. If the binary isn't installed, the first
attempt detects it and short-circuits the rest of the run with
``tool_missing: true`` so the worker doesn't fork a useless
subprocess per image.
"""
from __future__ import annotations

import logging
import shutil
import subprocess
from typing import Any

logger = logging.getLogger(__name__)

_COSIGN_BIN = "cosign"
_COSIGN_TIMEOUT_SEC = 30.0


def cosign_available() -> bool:
    """Cheap PATH check — runs once per scan, cached by the caller."""
    return shutil.which(_COSIGN_BIN) is not None


def check_image_attestations(image_ref: str) -> dict[str, Any]:
    """Inspect an image's signatures + attestations via ``cosign tree``.

    Returns one of:

    - `{checked: True, signed: bool, attested_provenance: bool, raw: str}`
    - `{checked: False, error: str}`

    Failures are reported per-image; we never raise. Cosign's exit
    code is 0 even when nothing is attached, so we parse stdout for
    section markers (``Signatures``, ``Attestations``).
    """
    if not cosign_available():
        return {"checked": False, "error": "cosign binary not on PATH"}
    try:
        proc = subprocess.run(
            [_COSIGN_BIN, "tree", image_ref],
            capture_output=True,
            text=True,
            timeout=_COSIGN_TIMEOUT_SEC,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"checked": False, "error": "cosign tree timed out"}
    except FileNotFoundError:
        return {"checked": False, "error": "cosign binary disappeared"}

    out = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0 and not out.strip():
        return {"checked": False, "error": f"cosign exited {proc.returncode}"}

    # cosign tree prints sections like:
    #   ...
    #   ├── Signatures for an image tag: ...
    #   └── Attestations for an image tag: ...
    # On unsigned images these sections are absent.
    has_signatures = "Signatures for" in out
    has_attestations = "Attestations for" in out

    # SLSA provenance is the most common attestation predicate type.
    # When attestations exist, look for the `slsaprovenance` token —
    # cosign tree doesn't break out predicate types, so this is best-
    # effort string matching.
    attested_provenance = has_attestations and (
        "slsaprovenance" in out or "in-toto.io/Statement/v0.1" in out
    )

    return {
        "checked": True,
        "signed": has_signatures,
        "attested_any": has_attestations,
        "attested_provenance": attested_provenance,
        "raw": out[:4000],
    }


def summarise_for_scan(per_image: list[dict[str, Any]]) -> dict[str, Any]:
    """Roll up the per-image results into a compact scan-level field
    so the UI can render a single status without iterating every
    entry."""
    if not per_image:
        return {"checked": False, "reason": "no_images_scanned"}
    tool_missing = all(
        (not r.get("checked")) and "binary" in (r.get("error") or "")
        for r in per_image
    )
    if tool_missing:
        return {"checked": False, "reason": "tool_missing", "per_image": per_image}
    signed = sum(1 for r in per_image if r.get("signed"))
    attested = sum(1 for r in per_image if r.get("attested_provenance"))
    return {
        "checked": True,
        "total": len(per_image),
        "signed": signed,
        "attested_provenance": attested,
        "unsigned": len(per_image) - signed,
        "per_image": per_image,
    }

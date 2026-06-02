"""Parse CycloneDX JSON (Syft) and Trivy JSON into Mongo-ready dicts."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from bson import ObjectId


def _license_strings(licenses: list[dict[str, Any]] | None) -> list[str]:
    if not licenses:
        return []
    out: list[str] = []
    for block in licenses:
        lic = block.get("license")
        if not isinstance(lic, dict):
            continue
        if lid := lic.get("id"):
            out.append(str(lid))
        elif name := lic.get("name"):
            out.append(str(name))
    return out


def _supplier_name(supplier: dict[str, Any] | str | None) -> str | None:
    if supplier is None:
        return None
    if isinstance(supplier, str):
        return supplier or None
    if isinstance(supplier, dict):
        return supplier.get("name") or supplier.get("url") or None
    return None


def _language_from_purl(purl: str | None) -> str | None:
    if not purl or not purl.startswith("pkg:"):
        return None
    try:
        rest = purl[4:]
        ecosystem = rest.split("/")[0].split("@")[0]
        return ecosystem or None
    except Exception:
        return None


def parse_cyclonedx_components(
    cyclonedx_path: Path,
    scan_id: ObjectId,
) -> list[dict[str, Any]]:
    raw = json.loads(cyclonedx_path.read_text(encoding="utf-8", errors="replace"))
    comps_raw = raw.get("components")
    if not isinstance(comps_raw, list):
        return []

    now = datetime.now(timezone.utc)
    rows: list[dict[str, Any]] = []
    # Syft emits one component per workflow file when it sees `uses: actions/checkout@v4`,
    # so the same (name, version, purl) can appear N times per repo. PURL is the canonical
    # identity — collapse exact-PURL duplicates here so total_components and the SBOM-quality
    # warning aren't inflated by CI-config noise.
    seen_purls: set[str] = set()
    seen_name_ver: set[tuple[str, str | None]] = set()
    for c in comps_raw:
        if not isinstance(c, dict):
            continue
        name = c.get("name")
        if not name:
            continue
        version = c.get("version")
        purl = c.get("purl")
        if purl:
            purl_key = str(purl).strip()
            if purl_key in seen_purls:
                continue
            seen_purls.add(purl_key)
        else:
            nv_key = (str(name), str(version) if version is not None else None)
            if nv_key in seen_name_ver:
                continue
            seen_name_ver.add(nv_key)
        bom_ref = c.get("bom-ref") or c.get("bom_ref")
        rows.append(
            {
                "scan_id": scan_id,
                "name": str(name),
                "version": str(version) if version is not None else None,
                "purl": purl,
                "bom_ref": str(bom_ref).strip() if bom_ref else None,
                "type": c.get("type") or "library",
                "supplier": _supplier_name(c.get("supplier")),
                "licenses": _license_strings(c.get("licenses")),
                "language": _language_from_purl(purl),
                "created_at": now,
            }
        )
    return rows


def _severity_map(sev: str | None) -> str:
    if not sev:
        return "info"
    s = sev.strip().upper()
    if s in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        return s.lower()
    return "info"


def _cvss_score(vuln: dict[str, Any]) -> float | None:
    cvss = vuln.get("CVSS")
    if not isinstance(cvss, dict):
        return None
    for bucket in cvss.values():
        if not isinstance(bucket, dict):
            continue
        for key in ("V3Score", "v3Score", "V2Score", "v2Score"):
            v = bucket.get(key)
            if v is not None:
                try:
                    return float(v)
                except (TypeError, ValueError):
                    continue
    return None


def _index_components_by_pkg(
    components: list[dict[str, Any]],
    inserted_ids: list[ObjectId],
) -> dict[tuple[str, str | None], ObjectId]:
    idx: dict[tuple[str, str | None], ObjectId] = {}
    for comp, cid in zip(components, inserted_ids, strict=True):
        key = (comp["name"], comp.get("version"))
        if key not in idx:
            idx[key] = cid
        purl = comp.get("purl")
        if isinstance(purl, str) and purl:
            idx[(purl, None)] = cid
    return idx


def _find_component_id(
    idx: dict[tuple[str, str | None], ObjectId],
    pkg_name: str,
    installed_version: str | None,
    purl_candidates: list[str | None],
) -> ObjectId | None:
    if (pkg_name, installed_version) in idx:
        return idx[pkg_name, installed_version]
    if (pkg_name, None) in idx:
        return idx[pkg_name, None]
    for p in purl_candidates:
        if p and (p, None) in idx:
            return idx[p, None]
    return None


def parse_trivy_findings(
    trivy_path: Path,
    scan_id: ObjectId,
    components: list[dict[str, Any]],
    component_ids: list[ObjectId],
) -> list[dict[str, Any]]:
    raw = json.loads(trivy_path.read_text(encoding="utf-8", errors="replace"))
    results = raw.get("Results")
    if not isinstance(results, list):
        return []

    idx = _index_components_by_pkg(components, component_ids)
    now = datetime.now(timezone.utc)
    rows: list[dict[str, Any]] = []

    for block in results:
        if not isinstance(block, dict):
            continue
        vulns = block.get("Vulnerabilities")
        if not isinstance(vulns, list):
            continue
        for v in vulns:
            if not isinstance(v, dict):
                continue
            vid = v.get("VulnerabilityID") or v.get("ID")
            if not vid:
                continue
            pkg = v.get("PkgName") or ""
            inst_ver = v.get("InstalledVersion")
            inst_ver_s = str(inst_ver) if inst_ver is not None else None
            purls: list[str | None] = []
            if pid := v.get("PkgID"):
                purls.append(str(pid) if pid else None)
            pkg_ref = v.get("PkgRef")
            if pkg_ref:
                purls.append(str(pkg_ref))
            comp_oid = _find_component_id(idx, pkg, inst_ver_s, purls)

            sev = _severity_map(v.get("Severity"))
            rows.append(
                {
                    "scan_id": scan_id,
                    "component_id": comp_oid,
                    "cve_id": str(vid),
                    "package_name": pkg or None,
                    "severity": sev,
                    "cvss_score": _cvss_score(v),
                    "description": (v.get("Description") or v.get("Title") or "")[:8000]
                    or None,
                    "affected_versions": inst_ver_s,
                    "fixed_version": v.get("FixedVersion"),
                    "analysis_scope": "trivy_fs",
                    "finding_source": "trivy_fs",
                    "dependency_depth": 0,
                    "path_signature": "",
                    "status": "open",
                    "reachability": "unknown",
                    "exploit_maturity": None,
                    "pr_url": None,
                    "pr_number": None,
                    "agent_summary": None,
                    "remediation_suggestion": None,
                    "assigned_to": None,
                    "notes": [],
                    "created_at": now,
                    "updated_at": now,
                }
            )
    return rows


def parse_trivy_image(
    trivy_path: Path,
    scan_id: ObjectId,
    image_ref: str,
) -> list[dict[str, Any]]:
    """Tier 5 #24: parse `trivy image` JSON output.

    Same `Vulnerabilities[]` shape as `trivy fs`, but rows carry
    `analysis_scope=trivy_image` and a `file_path` like
    ``image://<ref>`` so the SARIF / Findings UI can attribute the
    finding to the right artefact rather than mixing it with the
    repo's source-tree dependency vulns.
    """
    raw = json.loads(trivy_path.read_text(encoding="utf-8", errors="replace"))
    results = raw.get("Results")
    if not isinstance(results, list):
        return []
    now = datetime.now(timezone.utc)
    rows: list[dict[str, Any]] = []
    for block in results:
        if not isinstance(block, dict):
            continue
        vulns = block.get("Vulnerabilities")
        if not isinstance(vulns, list):
            continue
        target = str(block.get("Target") or "") or None
        for v in vulns:
            if not isinstance(v, dict):
                continue
            vid = v.get("VulnerabilityID") or v.get("ID")
            if not vid:
                continue
            pkg = v.get("PkgName") or ""
            inst_ver = v.get("InstalledVersion")
            inst_ver_s = str(inst_ver) if inst_ver is not None else None
            sev = _severity_map(v.get("Severity"))
            rows.append(
                {
                    "scan_id": scan_id,
                    "component_id": None,
                    "cve_id": str(vid),
                    "package_name": pkg or None,
                    "severity": sev,
                    "cvss_score": _cvss_score(v),
                    "description": (v.get("Description") or v.get("Title") or "")[:8000]
                    or None,
                    "affected_versions": inst_ver_s,
                    "fixed_version": v.get("FixedVersion"),
                    "kind": "vulnerability",
                    "analysis_scope": "trivy_image",
                    "finding_source": "trivy_image",
                    "dependency_depth": 0,
                    "file_path": f"image://{image_ref}",
                    # Path signature includes the image and target layer so
                    # rescans of the same image dedupe but two different
                    # images carrying the same CVE on the same package do
                    # NOT collapse to one master finding.
                    "path_signature": f"image::{image_ref}::{target or 'unknown'}",
                    "status": "open",
                    "reachability": "unknown",
                    "exploit_maturity": None,
                    "pr_url": None,
                    "pr_number": None,
                    "agent_summary": None,
                    "remediation_suggestion": None,
                    "assigned_to": None,
                    "notes": [],
                    "created_at": now,
                    "updated_at": now,
                }
            )
    return rows


def parse_trivy_misconfigs(
    trivy_path: Path,
    scan_id: ObjectId,
) -> list[dict[str, Any]]:
    """Tier 1 #2: Trivy `--scanners misconfig` results.

    Reads the same Trivy JSON output that `parse_trivy_findings` consumes
    and returns rows for the `Misconfigurations` section (Terraform, k8s,
    Dockerfile, CloudFormation, etc.). Each row carries `kind="misconfig"`
    and a non-null `rule_id` (Trivy's `AVD-*` advisory ID); `cve_id`,
    `package_name`, and dependency-graph fields are absent — these are
    file-level findings, not package-level.
    """
    raw = json.loads(trivy_path.read_text(encoding="utf-8", errors="replace"))
    results = raw.get("Results")
    if not isinstance(results, list):
        return []
    now = datetime.now(timezone.utc)
    rows: list[dict[str, Any]] = []
    for block in results:
        if not isinstance(block, dict):
            continue
        miscs = block.get("Misconfigurations")
        if not isinstance(miscs, list):
            continue
        target = str(block.get("Target") or "") or None
        for m in miscs:
            if not isinstance(m, dict):
                continue
            rule_id = m.get("ID") or m.get("AVDID")
            if not rule_id:
                continue
            cause = m.get("CauseMetadata") or {}
            start_line = cause.get("StartLine") if isinstance(cause, dict) else None
            end_line = cause.get("EndLine") if isinstance(cause, dict) else None
            rows.append(
                {
                    "scan_id": scan_id,
                    "component_id": None,
                    "cve_id": None,
                    "kind": "misconfig",
                    "rule_id": str(rule_id),
                    "title": (m.get("Title") or "")[:512] or None,
                    "description": (m.get("Description") or "")[:8000] or None,
                    "resolution": (m.get("Resolution") or "")[:2000] or None,
                    "package_name": None,
                    "severity": _severity_map(m.get("Severity")),
                    "cvss_score": None,
                    "affected_versions": None,
                    "fixed_version": None,
                    "file_path": target,
                    "start_line": int(start_line) if isinstance(start_line, (int, float)) and start_line else None,
                    "end_line": int(end_line) if isinstance(end_line, (int, float)) and end_line else None,
                    "analysis_scope": "trivy_misconfig",
                    "finding_source": "trivy_misconfig",
                    "dependency_depth": None,
                    "path_signature": f"{target or ''}:{start_line or ''}",
                    "status": "open",
                    "reachability": "unknown",
                    "exploit_maturity": None,
                    "pr_url": None,
                    "pr_number": None,
                    "agent_summary": None,
                    "remediation_suggestion": None,
                    "assigned_to": None,
                    "notes": [],
                    "created_at": now,
                    "updated_at": now,
                }
            )
    return rows


def parse_trivy_secrets(
    trivy_path: Path,
    scan_id: ObjectId,
) -> list[dict[str, Any]]:
    """Tier 1 #2: Trivy `--scanners secret` results.

    Returns rows for committed credentials / API keys / private-key blocks
    found in the source tree. The actual matched text is *not* persisted
    — only the file path, line range, and rule ID — because the database
    must never become a secrets sink.
    """
    raw = json.loads(trivy_path.read_text(encoding="utf-8", errors="replace"))
    results = raw.get("Results")
    if not isinstance(results, list):
        return []
    now = datetime.now(timezone.utc)
    rows: list[dict[str, Any]] = []
    for block in results:
        if not isinstance(block, dict):
            continue
        secrets = block.get("Secrets")
        if not isinstance(secrets, list):
            continue
        target = str(block.get("Target") or "") or None
        for s in secrets:
            if not isinstance(s, dict):
                continue
            rule_id = s.get("RuleID") or s.get("Category")
            if not rule_id:
                continue
            start_line = s.get("StartLine")
            end_line = s.get("EndLine")
            rows.append(
                {
                    "scan_id": scan_id,
                    "component_id": None,
                    "cve_id": None,
                    "kind": "secret",
                    "rule_id": str(rule_id),
                    "title": (s.get("Title") or s.get("Category") or "")[:512] or None,
                    # Note: `s.get("Match")` is intentionally not stored — that's
                    # the leaked-secret literal. Persisting it would turn the DB
                    # into a credentials honeypot.
                    "description": None,
                    "resolution": (
                        "Rotate the credential, remove from VCS history "
                        "(git-filter-repo / BFG), and store in a secrets manager."
                    ),
                    "package_name": None,
                    "severity": _severity_map(s.get("Severity")),
                    "cvss_score": None,
                    "affected_versions": None,
                    "fixed_version": None,
                    "file_path": target,
                    "start_line": int(start_line) if isinstance(start_line, (int, float)) and start_line else None,
                    "end_line": int(end_line) if isinstance(end_line, (int, float)) and end_line else None,
                    "analysis_scope": "trivy_secret",
                    "finding_source": "trivy_secret",
                    "dependency_depth": None,
                    "path_signature": f"{target or ''}:{start_line or ''}",
                    "status": "open",
                    "reachability": "unknown",
                    "exploit_maturity": None,
                    "pr_url": None,
                    "pr_number": None,
                    "agent_summary": None,
                    "remediation_suggestion": None,
                    "assigned_to": None,
                    "notes": [],
                    "created_at": now,
                    "updated_at": now,
                }
            )
    return rows


def count_severities(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        s = f.get("severity") or "info"
        if s in counts:
            counts[s] += 1
    return counts

"""Wire-format serializers — canonical VexDocument → dict ready to JSON-dump.

Three formats:
- OpenVEX        : OpenSSF spec, sigstore-aligned, minimal
- CycloneDX-VEX  : OWASP, embeddable in CDX SBOMs
- CSAF 2.0       : OASIS, what NIST / CISA publish

Each serializer is a pure function with no side effects so the route
handler can pick one off a query param.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from app.vex.models import VexDocument, VexStatement, VexStatus

VexFormat = Literal["openvex", "cyclonedx", "csaf"]


def _isoformat(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _product_id(stmt: VexStatement) -> str:
    """Stable identifier per (project, component). Prefer PURL — every
    consumer can resolve it."""
    if stmt.product.purl:
        return stmt.product.purl
    repo = (stmt.product.repo_url or "").strip()
    name = (stmt.product.component_name or "").strip()
    if repo and name:
        return f"{repo}#{name}"
    return f"vulnwatch:{stmt.product.project_id}:{name or 'unknown'}"


# ─── OpenVEX ────────────────────────────────────────────────────────────


def serialize_openvex(doc: VexDocument) -> dict[str, Any]:
    """https://github.com/openvex/spec — `@context` + `statements[]`.

    Each statement carries `vulnerability.name`, `products[]`,
    `status`, `justification`, `impact_statement`, `action_statement`.
    """
    statements: list[dict[str, Any]] = []
    for s in doc.statements:
        block: dict[str, Any] = {
            "vulnerability": {"name": s.cve_id},
            "products": [
                {
                    "@id": _product_id(s),
                    "identifiers": _identifiers(s),
                }
            ],
            "status": s.status,
            "timestamp": _isoformat(s.timestamp),
        }
        if s.justification:
            block["justification"] = s.justification
        if s.impact_statement:
            block["impact_statement"] = s.impact_statement
        if s.action_statement:
            block["action_statement"] = s.action_statement
        statements.append(block)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": doc.document_id,
        "author": doc.author,
        "role": doc.author_role,
        "timestamp": _isoformat(doc.timestamp),
        "version": 1,
        "statements": statements,
    }


def _identifiers(stmt: VexStatement) -> dict[str, str]:
    out: dict[str, str] = {}
    if stmt.product.purl:
        out["purl"] = stmt.product.purl
    return out


# ─── CycloneDX-VEX ──────────────────────────────────────────────────────


_CDX_STATE_MAP: dict[VexStatus, str] = {
    "not_affected": "not_affected",
    "affected": "affected",
    "fixed": "resolved",
    "under_investigation": "in_triage",
}


def serialize_cyclonedx_vex(doc: VexDocument) -> dict[str, Any]:
    """CycloneDX 1.5 with a `vulnerabilities[]` array and `bom-ref`
    targets. Drops in alongside an existing CycloneDX SBOM or stands
    alone.
    """
    vulns: list[dict[str, Any]] = []
    for s in doc.statements:
        analysis: dict[str, Any] = {
            "state": _CDX_STATE_MAP[s.status],
        }
        if s.justification:
            analysis["justification"] = s.justification
        if s.impact_statement:
            analysis["detail"] = s.impact_statement
        if s.action_statement:
            analysis["response"] = ["update"] if "upgrade" in s.action_statement.lower() else ["workaround_available"]
        affects: list[dict[str, Any]] = [{"ref": _product_id(s)}]
        vulns.append(
            {
                "id": s.cve_id,
                "source": {"name": "NVD"},
                "analysis": analysis,
                "affects": affects,
                "updated": _isoformat(s.timestamp),
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{doc.document_id}",
        "version": 1,
        "metadata": {
            "timestamp": _isoformat(doc.timestamp),
            "tools": [{"vendor": doc.author, "name": "VulnWatch"}],
            "component": {
                "type": "application",
                "name": doc.project_name,
                "bom-ref": f"vulnwatch:{doc.project_id}",
                **({"externalReferences": [{"type": "vcs", "url": doc.project_repo_url}]} if doc.project_repo_url else {}),
            },
        },
        "vulnerabilities": vulns,
    }


# ─── CSAF 2.0 ───────────────────────────────────────────────────────────


_CSAF_STATUS_MAP: dict[VexStatus, str] = {
    "not_affected": "known_not_affected",
    "affected": "known_affected",
    "fixed": "fixed",
    "under_investigation": "under_investigation",
}


def serialize_csaf(doc: VexDocument) -> dict[str, Any]:
    """CSAF 2.0 (OASIS). Schema is far richer than the others;
    we emit the minimum required fields plus the per-CVE statements
    in `vulnerabilities[].product_status` per spec section 3.2.3.

    Each CVE gets its own `vulnerabilities[]` entry that lists the
    affected products under the matching `product_status` array.
    """
    by_cve: dict[str, dict[str, list[str]]] = {}
    impact_by_cve: dict[str, str] = {}
    action_by_cve: dict[str, str] = {}
    just_by_cve: dict[str, str] = {}
    products: dict[str, dict[str, Any]] = {}

    for s in doc.statements:
        pid = _product_id(s)
        if pid not in products:
            products[pid] = {
                "product_id": pid,
                "name": s.product.component_name or s.product.project_name,
            }
            if s.product.purl:
                products[pid]["product_identification_helper"] = {"purl": s.product.purl}
        bucket = by_cve.setdefault(s.cve_id, {})
        bucket.setdefault(_CSAF_STATUS_MAP[s.status], []).append(pid)
        if s.impact_statement and s.cve_id not in impact_by_cve:
            impact_by_cve[s.cve_id] = s.impact_statement
        if s.action_statement and s.cve_id not in action_by_cve:
            action_by_cve[s.cve_id] = s.action_statement
        if s.justification and s.cve_id not in just_by_cve:
            just_by_cve[s.cve_id] = s.justification

    vulns: list[dict[str, Any]] = []
    for cve, status_buckets in by_cve.items():
        entry: dict[str, Any] = {
            "cve": cve,
            "product_status": status_buckets,
        }
        threats: list[dict[str, Any]] = []
        if cve in just_by_cve:
            threats.append({"category": "impact", "details": just_by_cve[cve]})
        if cve in impact_by_cve:
            threats.append({"category": "impact", "details": impact_by_cve[cve]})
        if threats:
            entry["threats"] = threats
        if cve in action_by_cve:
            entry["remediations"] = [
                {
                    "category": "vendor_fix",
                    "details": action_by_cve[cve],
                    "product_ids": [
                        p for buckets in status_buckets.values() for p in buckets
                    ],
                }
            ]
        vulns.append(entry)

    return {
        "document": {
            "category": "csaf_vex",
            "csaf_version": "2.0",
            "title": f"VulnWatch VEX for {doc.project_name}",
            "publisher": {
                "category": "vendor",
                "name": doc.author,
                "namespace": doc.project_repo_url or "https://vulnwatch.invalid",
            },
            "tracking": {
                "id": doc.document_id,
                "version": "1",
                "status": "final",
                "initial_release_date": _isoformat(doc.timestamp),
                "current_release_date": _isoformat(doc.timestamp),
                "revision_history": [
                    {
                        "number": "1",
                        "date": _isoformat(doc.timestamp),
                        "summary": "Initial release.",
                    }
                ],
            },
        },
        "product_tree": {
            "full_product_names": list(products.values()),
        },
        "vulnerabilities": vulns,
    }


def serialize(doc: VexDocument, fmt: VexFormat) -> dict[str, Any]:
    """Dispatch — the single entry point used by the route handler."""
    if fmt == "openvex":
        return serialize_openvex(doc)
    if fmt == "cyclonedx":
        return serialize_cyclonedx_vex(doc)
    if fmt == "csaf":
        return serialize_csaf(doc)
    raise ValueError(f"Unknown VEX format: {fmt}")

"""Static control catalogues + finding-kind → control mappings.

Curated, not auto-generated. Each control entry is one line of text
the auditor can paste into the working papers; the mapping picks the
controls our finding kinds *actually* substantiate, not the long
tail.

Adding a framework: append to ``FRAMEWORKS`` and add the kind→ids
rows in ``KIND_CONTROLS``. Adding a kind: extend ``KIND_CONTROLS``.
"""
from __future__ import annotations

from typing import Literal

Framework = Literal["nist_800_53", "iso_27001", "soc2", "pci_dss"]


FRAMEWORK_LABELS: dict[Framework, str] = {
    "nist_800_53": "NIST SP 800-53 Rev. 5",
    "iso_27001": "ISO/IEC 27001:2022 Annex A",
    "soc2": "SOC 2 — Trust Services Criteria (2017)",
    "pci_dss": "PCI-DSS v4.0",
}


# Control catalogues — one entry per control we map something to.
# Field shape: {id: {title, family}}.
NIST_CONTROLS = {
    "AC-3":  {"title": "Access Enforcement", "family": "Access Control"},
    "CM-6":  {"title": "Configuration Settings", "family": "Configuration Management"},
    "CM-7":  {"title": "Least Functionality", "family": "Configuration Management"},
    "RA-5":  {"title": "Vulnerability Monitoring & Scanning", "family": "Risk Assessment"},
    "SI-2":  {"title": "Flaw Remediation", "family": "System & Information Integrity"},
    "SI-5":  {"title": "Security Alerts, Advisories & Directives", "family": "System & Information Integrity"},
    "SR-3":  {"title": "Supply Chain Controls & Processes", "family": "Supply Chain Risk Management"},
    "SR-4":  {"title": "Provenance", "family": "Supply Chain Risk Management"},
    "SC-12": {"title": "Cryptographic Key Establishment & Management", "family": "System & Communications Protection"},
    "IA-5":  {"title": "Authenticator Management", "family": "Identification & Authentication"},
    "AU-6":  {"title": "Audit Record Review, Analysis & Reporting", "family": "Audit & Accountability"},
}

ISO_CONTROLS = {
    "A.5.7":   {"title": "Threat intelligence", "family": "Organizational"},
    "A.8.8":   {"title": "Management of technical vulnerabilities", "family": "Technological"},
    "A.8.9":   {"title": "Configuration management", "family": "Technological"},
    "A.8.24":  {"title": "Use of cryptography", "family": "Technological"},
    "A.8.28":  {"title": "Secure coding", "family": "Technological"},
    "A.8.30":  {"title": "Outsourced development", "family": "Technological"},
    "A.5.19":  {"title": "Supplier relationships information security", "family": "Organizational"},
    "A.5.21":  {"title": "ICT supply chain security", "family": "Organizational"},
    "A.5.23":  {"title": "Cloud services information security", "family": "Organizational"},
    "A.9.4.1": {"title": "Information access restriction", "family": "Access Control (legacy 27002:2013)"},
}

SOC2_CONTROLS = {
    "CC6.1": {"title": "Logical and physical access controls — restrict access", "family": "Common Criteria — Logical & Physical Access"},
    "CC6.6": {"title": "Logical access controls — vulnerabilities and prevention", "family": "Common Criteria — Logical & Physical Access"},
    "CC6.7": {"title": "Restrict transmission, movement and removal of information", "family": "Common Criteria — Logical & Physical Access"},
    "CC7.1": {"title": "Detection and monitoring of changes / configurations", "family": "Common Criteria — System Operations"},
    "CC7.2": {"title": "Detection and remediation of security events", "family": "Common Criteria — System Operations"},
    "CC7.3": {"title": "Evaluate security events to assess impact", "family": "Common Criteria — System Operations"},
    "CC7.4": {"title": "Respond to identified security incidents", "family": "Common Criteria — System Operations"},
    "CC8.1": {"title": "Authorize, design, develop, configure changes to infrastructure / data / software", "family": "Common Criteria — Change Management"},
}

PCI_CONTROLS = {
    "1.2":  {"title": "Configure and maintain network security controls", "family": "Build & Maintain a Secure Network"},
    "2.2":  {"title": "System components are configured and managed securely", "family": "Build & Maintain a Secure Network"},
    "3.5":  {"title": "PAN is secured wherever it is stored", "family": "Protect Account Data"},
    "6.2":  {"title": "Develop bespoke and custom software securely", "family": "Maintain a Vulnerability Management Program"},
    "6.3":  {"title": "Identify, prioritize and address security vulnerabilities", "family": "Maintain a Vulnerability Management Program"},
    "6.4":  {"title": "Protect public-facing web applications against attacks", "family": "Maintain a Vulnerability Management Program"},
    "8.2":  {"title": "User identification and related accounts are strictly managed", "family": "Implement Strong Access Control Measures"},
    "11.3": {"title": "External and internal vulnerabilities are regularly identified, prioritized, and addressed", "family": "Regularly Test Security of Systems and Networks"},
    "11.4": {"title": "External and internal intrusions are detected and responded to", "family": "Regularly Test Security of Systems and Networks"},
}

CONTROL_CATALOGUES: dict[Framework, dict[str, dict[str, str]]] = {
    "nist_800_53": NIST_CONTROLS,
    "iso_27001": ISO_CONTROLS,
    "soc2": SOC2_CONTROLS,
    "pci_dss": PCI_CONTROLS,
}


# kind → list of control IDs per framework. The list is the *minimum*
# set the auditor would expect — high/critical vulnerabilities widen
# coverage further (handled in service via `SEVERITY_BOOSTS`).
KIND_CONTROLS: dict[str, dict[Framework, list[str]]] = {
    "vulnerability": {
        "nist_800_53": ["RA-5", "SI-2", "SI-5"],
        "iso_27001": ["A.8.8", "A.5.7"],
        "soc2": ["CC7.1", "CC7.2", "CC8.1"],
        "pci_dss": ["6.2", "6.3", "11.3"],
    },
    "misconfig": {
        "nist_800_53": ["CM-6", "CM-7"],
        "iso_27001": ["A.8.9"],
        "soc2": ["CC7.1", "CC8.1"],
        "pci_dss": ["1.2", "2.2"],
    },
    "secret": {
        "nist_800_53": ["AC-3", "IA-5", "SC-12"],
        "iso_27001": ["A.8.24", "A.9.4.1"],
        "soc2": ["CC6.1", "CC6.7"],
        "pci_dss": ["3.5", "8.2"],
    },
    "typosquat": {
        "nist_800_53": ["SR-3", "SR-4"],
        "iso_27001": ["A.5.19", "A.5.21", "A.8.30"],
        "soc2": ["CC6.6", "CC8.1"],
        "pci_dss": ["6.2", "6.3"],
    },
}


# Severity-band boosts. Critical / High vulnerabilities additionally
# implicate the "incident response" controls — auditors expect to see
# evidence those are wired up when a high-severity finding lands.
SEVERITY_BOOSTS: dict[str, dict[Framework, list[str]]] = {
    "critical": {
        "nist_800_53": ["AU-6"],
        "soc2": ["CC7.3", "CC7.4"],
        "pci_dss": ["11.4"],
    },
    "high": {
        "soc2": ["CC7.3"],
    },
}


def controls_for_finding(
    *,
    framework: Framework,
    kind: str | None,
    severity: str | None,
) -> list[str]:
    """Resolve the control IDs a finding substantiates evidence for."""
    out: list[str] = []
    k = (kind or "vulnerability").strip().lower() or "vulnerability"
    spec = KIND_CONTROLS.get(k) or {}
    out.extend(spec.get(framework, []))
    sev = (severity or "").strip().lower()
    boost = SEVERITY_BOOSTS.get(sev) or {}
    out.extend(boost.get(framework, []))
    # Dedupe preserving order.
    seen: set[str] = set()
    deduped: list[str] = []
    for c in out:
        if c not in seen:
            seen.add(c)
            deduped.append(c)
    return deduped

"""Compliance-framework mapping (Tier 3 #14).

Aggregates current open findings against the four compliance
frameworks our enterprise users actually get audited against —
NIST 800-53 Rev 5, ISO 27001:2022 Annex A, SOC 2 (Trust Services
Criteria 2017), and PCI-DSS 4.0 — and renders a coverage report
showing which controls are exercised by live findings.

The mapping is deliberately keyed on **finding kind + severity
band**, not CWE / CVE descriptions, because the kind taxonomy we
already have (`vulnerability`, `misconfig`, `secret`, `typosquat`)
maps cleanly to control families. Auditors don't need granular
CWE-→-control inference; they need to see "do you have data on
control X" in a defensible way.
"""

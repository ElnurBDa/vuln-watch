"""VEX export — OpenVEX / CycloneDX-VEX / CSAF 2.0 (Tier 1 #3).

Serializes per-project triage decisions (`status`, `reachability`,
notes) into a Vulnerability Exploitability eXchange document so
downstream consumers can ingest "this CVE appears in our SBOM but
doesn't affect us" without re-doing the analysis.

Three formats share one canonical internal representation
(`models.VexStatement`); each serializer is a pure function that maps
the canonical statements to the format's wire shape.
"""

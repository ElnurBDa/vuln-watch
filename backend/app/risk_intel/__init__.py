"""EPSS + CISA KEV intelligence feeds (Tier 1 #1, PR1).

Pulls FIRST.org's EPSS daily CSV and CISA's Known Exploited Vulnerabilities
JSON into local cache collections so per-finding lookups are sub-millisecond
indexed reads instead of live HTTP calls. Used by the risk_score enrichment
stage (PR2) and surfaced in the UI as KEV/EPSS badges (PR3).
"""

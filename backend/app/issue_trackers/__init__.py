"""Issue-tracker integrations (Tier 2 #9, Phase A — outbound only).

Workspace-level integrations with GitHub Issues, Jira, and Linear.
When a configured audit-event action fires, a worker job creates an
issue in the linked tracker and stores the mapping in
``finding_issue_links`` for future bidirectional sync (Phase B).

Providers all implement the same async signature
``create_issue(integration_doc, envelope) -> {provider, key, url}``
so the consumer doesn't have to branch on the wire shape.
"""

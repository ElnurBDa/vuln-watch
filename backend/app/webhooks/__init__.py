"""Generic webhook event bus (Tier 2 #6).

Every `record_event` call also fans out to project-scoped webhook
subscribers whose `actions[]` filter matches. Each delivery is HMAC-
signed and retried with exponential backoff via ARQ. Slack / Teams
(Tier 2 #8) and Jira / Linear / Issue tracker integrations
(Tier 2 #9) plug in as specialised consumers of this bus.
"""

"""Project tokens for push-mode CI integration (Tier 2 #5).

Long-lived, project-scoped credentials so the `vulnwatch ci` CLI can
trigger scans + read verdicts from a CI pipeline without holding a
short-lived JWT. Tokens are hashed at rest, revocable, and limited to
the project they were minted under (no cross-project access).
"""

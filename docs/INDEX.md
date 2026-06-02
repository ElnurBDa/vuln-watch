# VulnWatch Docs Index

This folder is the structured documentation set for humans and AI agents.

## Read order

1. `../README.md` - quick orientation and startup.
2. `ARCHITECTURE.md` - system components, scan lifecycle, data flow.
3. `API.md` - route catalog, auth model, request/response patterns.
4. `OPERATIONS.md` - compose operations, scaling, cancellation, troubleshooting.
5. `../mcp/README.md` - MCP server wrapping every API endpoint as an authenticated tool for LLM clients.
6. `../cli/README.md` - `vulnwatch ci` CLI for push-mode CI integration (Tier 2 #5).
7. `../.github/actions/vulnwatch-ci/README.md` - Composite GitHub Action wrapping the CLI (PR comments + verdict gate).
8. `../terraform/README.md` - one-command Azure single-VM deployment (Debian 12 + Docker + Caddy auto-HTTPS).

## Single-source-of-truth guidance

- Runtime behavior is ultimately defined by code in `backend/app/`.
- API contract is defined by routers + Pydantic models.
- Worker behavior is defined in `backend/app/worker.py`.
- This docs set is intentionally explicit but should never contradict code.

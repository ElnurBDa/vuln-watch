"""Chat-with-findings (Tier 4 #19).

A grounded chat endpoint that takes a user question and returns an
LLM answer scoped to a workspace / project / scan / finding "knowledge
pack" assembled from Mongo. Not full RAG — no vector store — but the
pragmatic 80% solution: structured retrieval by scope, then a single
LLM call with the retrieved context as a system message.

Provider selection follows the existing classifier-agent LLM env
(`CLASSIFIER_AGENT_LLM`), so the chat surface uses the same model
the team already pays for. Calls go directly via httpx to the
provider's API to avoid pulling more SDKs.
"""

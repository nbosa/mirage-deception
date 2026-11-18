# Scope

## In this tree

**Phase 0.** Threat model, rules of engagement, and versioned schemas for the ledger and the theme pack.

**Phase 1.** World State Ledger; per-session lure credentials; OpenAI-compatible and Ollama-shaped routes on a stub backend; JSONL telemetry with optional GenAI spans.

**Phase 2, core.** Rule-based inferrer, reward scheduler, synthetic canaries, the leaky MLOps gateway theme, and the loopback self-play harness.

## Deferred

**Phase 3.** Operator dashboards.

**Phase 4.** Further themes (MCP servers, RAG corpora) and adaptive difficulty. `p_success` is static per goal in this build.

**Phase 5.** Agent fingerprinting beyond the session id and the connecting address, and any deployment that is not loopback. No Docker, compose, or cloud config is included, on purpose.

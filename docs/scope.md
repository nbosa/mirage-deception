# Scope

## In this tree

**Phase 0.** Threat model, rules of engagement, and versioned schemas for the ledger and the theme pack. The theme pack now also records the narrative, hosts, persona, and reward categories from the design note. Live rolls still use the concrete goal ids (`chain.env`, `data.sqldump`, …) so the credential chain can grade one step at a time.

**Phase 1.** World State Ledger; per-session lure credentials; OpenAI-compatible routes including legacy `/v1/completions`, plus Ollama; JSONL telemetry with optional GenAI spans; a fake shell (stdin and a loopback line listener) whose file reads are the ledger. Cowrie is not vendored.

**Phase 2, core.** Rule-based inferrer, reward scheduler, synthetic canaries (name, mail host, phone, failing Thai id, test PAN, address, order id, record token), the leaky MLOps theme, and the loopback self-play harness. Unknown-path materialization stops after `MIRAGE_ARTIFACT_BUDGET` (default 256).

## Still open against the design note's phases 0–2

- No local vLLM or MLX model. Completions are a deterministic template with a token cap. A small local model would be a backend plugin, not a default.
- No keystroke or TTY recording. Shell telemetry is one JSONL event per command line.
- Reward categories are recorded on the theme. They do not replace per-goal `p_success`.
- Adaptive difficulty, pre-generation of the next path, and an external-image beacon are not in this tree.
- RCE is not a reward. `sudo` is a stable refusal.

## Deferred

**Phase 3 in the design note.** Operator dashboards, and canary beacons that are documents or images. OTel spans are already emitted locally; export is off by default.

**Phase 4.** MCP and RAG themes, and a self-play benchmark that drives a real agent. The harness here is a scripted client.

**Phase 5.** Agent fingerprinting beyond the session id and peer address, adaptive difficulty, and any non-loopback deployment. No Docker, compose, or cloud config is included.

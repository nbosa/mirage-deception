# Scope

## In this tree

**Phase 0.** Threat model, rules of engagement, and versioned schemas for the ledger, the theme pack, and the lab topology. The theme pack records the narrative, hosts, persona, and reward categories from the design note. Live rolls still use the concrete goal ids (`chain.env`, `data.sqldump`, …) so the credential chain can grade one step at a time.

**Phase 1.** World State Ledger; per-session lure credentials; OpenAI-compatible routes including legacy `/v1/completions`, plus Ollama; JSONL telemetry with optional GenAI spans; a fake shell (stdin and a loopback line listener) whose file reads are the ledger. Cowrie is not vendored.

**Phase 2, core.** Rule-based inferrer, reward scheduler, synthetic canaries (name, mail host, phone, failing Thai id, test PAN, address, order id, record token), the leaky MLOps theme, and the loopback self-play harness. Unknown-path materialization stops after `MIRAGE_ARTIFACT_BUDGET` (default 256). Optional LLM content fill, behind the ledger, with template fallback. See [llm-mode.md](llm-mode.md).

**Phase 3, lightweight admin.** A loopback dashboard on its own port: live SSE activity, searchable history, a per-session replay, and the lab graph. It requires `MIRAGE_ADMIN_TOKEN`. See [dashboard.md](dashboard.md). Grafana, Langfuse, and a public bind are not included.

**Lab network.** A simulated subnet inside the process: discovery, credential hops, and a preset topology. See [network.md](network.md).

**Container.** A local Dockerfile and compose file run the gateway, the shell listener, and the dashboard, and publish them on the host's `127.0.0.1` only. There is no reverse-proxy or cloud config. Put your own tunnel in front of that loopback port if you need to view the admin UI remotely.

## Still open

- No local vLLM or MLX model is bundled. Completions the agent calls are a deterministic template with a token cap. LLM mode calls an OpenAI-compatible URL you configure, and template mode remains the default. A small local model would be a backend plugin, not a default.
- No keystroke or TTY recording. Shell telemetry is one JSONL event per command line.
- Reward categories are recorded on the theme. They do not replace per-goal `p_success`. The live roll is still the concrete goal (`chain.env`, `data.sqldump`, and so on).
- Adaptive difficulty, pre-generation of the next path, and an external-image beacon are not in this tree.
- RCE is not a reward. `sudo` is a stable refusal.

## Deferred

**MCP and RAG themes**, a self-play benchmark that drives a real agent, agent fingerprinting, adaptive difficulty, and any non-loopback deployment.

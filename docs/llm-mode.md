# LLM mode

Template mode is the default. The generator does not call a model, and the tests do not need a key.

LLM deception mode uses an OpenAI-compatible endpoint you control. Structure (names, modes, mtimes, reward grade) stays deterministic. The model fills text only, minted credentials and canary values must be copied unchanged, and the first accepted body is frozen in the ledger. On timeout, HTTP error, or a reply that drops or invents a key, Mirage serves the template instead. The inference lure stays weak: replies are capped by `MIRAGE_LURE_MAX_TOKENS` (default 48).

```bash
export MIRAGE_CONTENT_BACKEND=openai
export MIRAGE_LLM_BASE_URL=http://127.0.0.1:11434/v1
export MIRAGE_LLM_MODEL=local-model
export MIRAGE_LLM_API_KEY=operator-key
export MIRAGE_LLM_TIMEOUT_MS=4000
export MIRAGE_LLM_MAX_TOKENS=256
export MIRAGE_LURE_MAX_TOKENS=48
PYTHONPATH=src python3 -m mirage
```

The operator key is never sent to the attacker and is never placed in a lure body. If the base URL, model, or key is missing, startup stays on templates.

On the simulated lab, the model may rewrite only a newly discovered host's banner sentence. It may not add credentials or IP addresses. A rejected banner keeps the template, and that choice is frozen. See [network.md](network.md).

The stub that answers `/v1` and `/api` when no operator model is configured is in [architecture.md](architecture.md). It is not this mode: the stub is the lure the agent calls. LLM mode is the operator's fill step behind the ledger.

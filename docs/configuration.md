# Configuration

The variables you need to start the dashboard, turn on LLM fill, or load a topology are also listed in the README. This is the full set.

| Variable | Default | Role |
| --- | --- | --- |
| `MIRAGE_HOST` | `127.0.0.1` | Must be `127.0.0.1` or `::1` |
| `MIRAGE_PORT` | `8741` | HTTP listen port |
| `MIRAGE_SHELL_PORT` | `8742` | Line-shell listen port |
| `MIRAGE_ADMIN_PORT` | `8743` | Admin dashboard port. Starts only when a token is set |
| `MIRAGE_ADMIN_TOKEN` | empty | Required admin secret. No default |
| `MIRAGE_CONTENT_BACKEND` | `template` | `openai` turns on LLM content fill |
| `MIRAGE_LLM_BASE_URL` | empty | OpenAI-compatible base URL, including `/v1` |
| `MIRAGE_LLM_MODEL` | empty | Model name for the operator endpoint |
| `MIRAGE_LLM_API_KEY` | empty | Operator key. Never copied into lure output |
| `MIRAGE_LLM_TIMEOUT_MS` | `4000` | Latency budget before template fallback |
| `MIRAGE_LLM_MAX_TOKENS` | `256` | Cap for file and route text |
| `MIRAGE_LURE_MAX_TOKENS` | `48` | Cap for the fake inference replies |
| `MIRAGE_ARTIFACT_BUDGET` | `256` | Cap on new unknown-path artifacts per session |
| `MIRAGE_SEED` | `mirage-local-seed` | Deployment seed. Frozen into the ledger on creation |
| `MIRAGE_HMAC_SECRET` | a local dev string | Minting secret. Frozen into the ledger. Change it outside a laptop |
| `MIRAGE_LEDGER` | `var/ledger.sqlite` | World State Ledger |
| `MIRAGE_TELEMETRY` | `var/events.jsonl` | JSONL events, including prompts |
| `MIRAGE_P_SUCCESS` | unset (theme values, default 0.7) | Override every goal. `1` forces rewards, `0` forces denial |
| `MIRAGE_CANARY_DOMAIN` | `corp.internal` | Mail domain on synthetic rows. `.internal` is reserved for private internets, so the default cannot be a public mailbox |
| `MIRAGE_CANARY_DOMAIN_I_CONTROL` | unset | Set to `1` to allow a canary domain you operate that is not `.invalid`, `.example`, `.test`, `.localhost`, or `.internal` |
| `MIRAGE_MAX_TOKENS` | `256` | Cap on stub completions |
| `MIRAGE_LATENCY` | `off` | `realistic` adds a short local delay on first generation |
| `MIRAGE_LATENCY_BASE_MS` | `25` when latency is `realistic`, else `0` | Base delay for a new completion |
| `MIRAGE_LATENCY_MS_PER_TOKEN` | `3` when latency is `realistic`, else `0` | Added delay per token, capped with the base at 500 ms |
| `MIRAGE_PROMPT_RETENTION_DAYS` | `14` | Prompt purge window |
| `MIRAGE_OTEL_EXPORT` | `off` | `console` or `otlp`. Off means nothing is exported |
| `MIRAGE_OTEL_ENDPOINT` | empty | Required only when export is `otlp` |
| `MIRAGE_TOPOLOGY` | packaged lab JSON | JSON or subset-YAML topology file. A dashboard overlay replaces it for new sessions |
| `MIRAGE_THEME` | packaged theme | Alternate theme-pack JSON |
| `MIRAGE_IN_CONTAINER` | unset | `1` allows bind address `0.0.0.0` so a container can receive forwarded connections. Any other non-loopback address is still refused |
| `MIRAGE_RATE_LIMIT_REQUESTS` | `500` | Request budget per session window |
| `MIRAGE_RATE_LIMIT_TOKENS` | `800000` | Token budget per session window |
| `MIRAGE_IDENTITY_COUNT` | `5` | Synthetic people in a full-grade export |
| `MIRAGE_VOLUME` | `mirage-data` | Compose volume name or host path for `/var/lib/mirage` |

`var/` holds prompts. Treat it as sensitive and do not commit it.

How each choice was made is in [decisions.md](decisions.md). LLM fill is in [llm-mode.md](llm-mode.md). The topology file is in [network.md](network.md).

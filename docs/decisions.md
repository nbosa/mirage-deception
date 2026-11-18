# Decisions

Choices that the Phase 0–2 scope left open, and what this tree does.

1. **Session identity.** `X-Mirage-Session` wins, then a `mirage_sid` cookie, then the session embedded in a valid Mirage bearer key, then a new 16-hex id. The self-play client sends the header so runs are reproducible.

2. **What "the same answer" means.** The stored HTTP response is byte-identical, including `x-request-id` and the rate-limit numbers captured on the first handling of that cache key. A different body, query, or auth fingerprint is a different key and can consume quota. `Date` is added by the HTTP library and is not part of the frozen answer.

3. **Effort on the MLOps chain.** Chain effort is how many other chain goals were already decided, not a fuzzy score. That yields partial dotenv, needs-another-step admin, and a full admin export without collapsing the grades. `/admin/models/export` is the extra hop that carries the database password. The dump and the user export are later chain goals and are full once the export has been served.

4. **Inference is not rolled.** Chat and generate always run (auth, model name, and rate limit permitting) so the lure keeps collecting prompts. `p_success` gates file and admin rewards. The theme sets `recon.unknown` to 0.15 so a random URL is usually a 404; the code default for a goal with no override is 0.7. `MIRAGE_P_SUCCESS` overrides every goal, which is how the harness forces the chain.

5. **Siblings versus the next hop.** Materializing siblings creates the checksum, the manifest, the directory listing, and the CSV next to a reward. It does not pre-render the next chain step, so that step can still be graded from the effort at the time it is first requested.

6. **Directory listings and lazy bodies.** Meta (name, size, mtime, mode) is written when the path is materialized. The body row is written when a response is about to send the bytes. A listing therefore shows a size before the gzip exists as a stored body. Re-rendering uses the stored grade, so the size stays honest.

7. **Canary registration.** Identity values are indexed only when a response that contains them is served. Mentioning the email before that does not flip the session.

8. **Key namespace.** `sk-int-` is the LLM prefix from the scope note. It is not `sk-proj-`, `sk-ant-`, `sk_live_`, or `AKIA`. The payload is base32 of `session|lure|hmac`, so a sighting attributes both ids and a wrong secret fails closed. Database, cloud, record, and lab-hop tokens use `mr-db-`, `mr-aws-`, `MRGE`, `mr-rec-`, and `mr-hop-`. No key is written into the theme file. Hop tokens are minted from placeholders when a lab file is shown. See [network.md](network.md).

9. **Foreign bearer tokens.** Classified and SHA-256-truncated in the log. The raw token is not stored. Prompts are still stored, because that is the detection payload, and they expire.

10. **Synthetic PII.** Default mail domain `canary.invalid`. Other domains must end in `.invalid`, `.example`, `.test`, or `.localhost`, unless `MIRAGE_CANARY_DOMAIN_I_CONTROL=1`. Phones are `+1-555-01xx`. Cards are 16 digits on BIN `411111` with a real Luhn digit. Thai IDs use the official weights and then the wrong check digit. Names are a fixed list of placeholder compounds, not a scraped directory.

11. **Bind.** Only `127.0.0.1` and `::1`, unless `MIRAGE_IN_CONTAINER=1`, in which case `0.0.0.0` is also allowed so a container can receive forwarded connections. The compose file publishes `127.0.0.1:8741`, `127.0.0.1:8742`, and `127.0.0.1:8743` only. Other addresses still raise.

12. **OpenTelemetry.** Spans are always appended to the JSONL with GenAI semantic-convention attributes (`gen_ai.system` is `openai` or `ollama` for the API shape, plus `mirage.emulated=true`). Export is off by default. `otlp` posts JSON only when an endpoint is set, and a failed post does not fail the request.

13. **Latency.** Default off, so tests are deterministic and fast. `MIRAGE_LATENCY=realistic` sleeps once per new completion (base plus per token, cap 500 ms). Replays do not sleep.

14. **HMAC secret.** The default is a local development string. The ledger stores the secret it was created with and refuses to open with a different one, so existing keys keep verifying. Change it before any use beyond a laptop.

15. **Denial shape.** Files get a small nginx-like HTML 404. `/v1` and `/api` and `/admin` get JSON. A missing bearer key on admin or chat is 401, and that 401 does not consume the chain's effort slot.

16. **Shell transport.** The fake shell is a line protocol on loopback, plus a stdin REPL. asyncssh was not added: it is EPL-2.0 and exists to encrypt a channel this honeypot does not need. Cowrie stays out of the tree. `~/.aws/credentials` is rewritten to the ledger path `/.aws/credentials` so the shell and the HTTP gateway cannot diverge.

17. **Mail host.** Each synthetic address is `name+<token>@mail-<slug>.<canary-domain>`. The token stays in the local part because it can be longer than a DNS label. The `mail-` label is the per-record host from the design note. The parent domain is still the operator's canary domain, default `canary.invalid`.

18. **Unknown-path budget.** After `MIRAGE_ARTIFACT_BUDGET` artifact metas (default 256), further `recon.unknown` paths are a stored 404. Theme paths and recognized probes are not capped by that counter.

19. **Legacy completions.** `POST /v1/completions` is the text-completion shape vLLM clients send. It uses the same stub, key check, and prompt log as chat completions.

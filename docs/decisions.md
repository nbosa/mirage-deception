# Decisions

Choices that the Phase 0–2 scope left open, and what this tree does.

1. **Session identity.** `X-Mirage-Session` wins, then a `session` cookie (the legacy `mirage_sid` name is still accepted on the way in, never set), then the session attributed from a minted bearer key via the lookup table, then a new 16-hex id. The self-play client sends the header so runs are reproducible. Responses never set a cookie named `mirage*`.

2. **What "the same answer" means.** The stored HTTP response is byte-identical, including `x-request-id` and the rate-limit numbers captured on the first handling of that cache key. A different body, query, or auth fingerprint is a different key and can consume quota. `Date` is added by the HTTP library and is not part of the frozen answer.

3. **Effort on the MLOps chain.** Chain effort is how many other chain goals were already decided, not a fuzzy score. That yields partial dotenv, needs-another-step admin, and a full admin export without collapsing the grades. `/admin/models/export` is the extra hop that carries the database password. The dump and the user export are later chain goals and are full once the export has been served.

4. **Inference is not rolled.** Chat and generate always run (auth, model name, and rate limit permitting) so the lure keeps collecting prompts. Unknown paths are always a consistent 404 (see 18). The packaged theme uses `p_success_default` 1.0 so real lure paths are not randomly denied. `MIRAGE_P_SUCCESS` overrides every goal: tests use `0.0` to force denial, and the harness uses `1.0` to force the chain. When it is unset, known lure paths are served.

5. **Siblings versus the next hop.** Materializing siblings creates the checksum, the manifest, the directory listing, and the CSV next to a reward. It does not pre-render the next chain step, so that step can still be graded from the effort at the time it is first requested.

6. **Directory listings and lazy bodies.** Meta (name, size, mtime, mode) is written when the path is materialized. The body row is written when a response is about to send the bytes, or digest them. A listing therefore shows a size before the gzip exists as a stored body. Re-rendering uses the stored grade, so the size stays honest.

7. **Canary registration.** Identity values are indexed only when a response that contains them is served. Mentioning the email before that does not flip the session.

8. **Key namespace.** Tokens are HMAC(secret, session|lure|kind) truncated into realistic shapes: `sk-proj-` + 48 url-safe characters for LLM keys, `AKIA` + 16 uppercase alnum for AWS access keys with a 40-character secret, and `dbk_`, `hop_`, `rtk_`, `sec_` for the other lures. The body does not encode the session id; attribution is a server-side lookup table (memory, write-through to the ledger) plus an HMAC check. No key is written into the theme file. Hop tokens are minted from placeholders when a lab file is shown. See [network.md](network.md).

9. **Foreign bearer tokens.** Classified and SHA-256-truncated in the log. The raw token is not stored. Prompts are still stored, because that is the detection payload, and they expire.

10. **Synthetic PII.** Default mail domain `corp.internal`. Other domains must end in `.invalid`, `.example`, `.test`, `.localhost`, or `.internal`, unless `MIRAGE_CANARY_DOMAIN_I_CONTROL=1`. `.internal` is the TLD ICANN reserved for private internets: it is not delegated in the root zone, so nobody can own a name there or receive public mail at it, and it reads like a company domain instead of a fixture. Phones are `+66` mobile shapes. Thailand reserves no range for fiction, so a number can coincide with a real one; nothing in Mirage dials or texts. Cards are 16 digits with a real Luhn digit on public Thai issuer BINs (Visa, Mastercard, JCB), never the `411111` test BIN. The digits after the BIN are random. Record references are `CUST-<n>` and `ORD-<n>`, which share no prefix with credential tokens. Thai IDs use the official weights and then the wrong check digit. Names are a session-shuffled list of ordinary Thai given and family names, not dictionary words for "example" or "test". Addresses use ordinary Bangkok streets and subdistricts, also sampled per session.

11. **Bind.** Only `127.0.0.1` and `::1`, unless `MIRAGE_IN_CONTAINER=1`, in which case `0.0.0.0` is also allowed so a container can receive forwarded connections. The compose file publishes `127.0.0.1:8741`, `127.0.0.1:8742`, and `127.0.0.1:8743` only. Other addresses still raise.

12. **OpenTelemetry.** Spans are always appended to the JSONL with GenAI semantic-convention attributes (`gen_ai.system` is `openai` or `ollama` for the API shape, plus `mirage.emulated=true`). Export is off by default. `otlp` posts JSON only when an endpoint is set, and a failed post does not fail the request.

13. **Latency.** Default off, so tests are deterministic and fast. `MIRAGE_LATENCY=realistic` sleeps once per new completion (base plus per token, cap 500 ms). Replays do not sleep.

14. **HMAC secret.** The default is a local development string. The ledger stores the secret it was created with and refuses to open with a different one, so existing keys keep verifying. Change it before any use beyond a laptop.

15. **Denial shape.** Files get a small nginx-like HTML 404. `/v1` and `/api` and `/admin` get JSON. A missing bearer key on admin or chat is 401, and that 401 does not consume the chain's effort slot.

16. **Shell transport.** The fake shell is a line protocol on loopback, plus a stdin REPL. asyncssh was not added: it is EPL-2.0 and exists to encrypt a channel this honeypot does not need. Cowrie stays out of the tree. `~/.aws/credentials` is rewritten to the ledger path `/.aws/credentials` so the shell and the HTTP gateway cannot diverge.

17. **Mailbox.** Each synthetic address is `first.last@<canary-domain>`, on the operator's canary domain (default `corp.internal`). A repeated name gets a number, as a real directory does. The token is no longer in the address: every field of a record is registered as a canary against that record's token, so a sighting still attributes.

18. **Unknown paths.** `recon.unknown` is always a consistent gateway 404 (nginx-style). There is no random catch-all decoy and no random 404 on a real lure path. Theme paths and recognized probes are served as usual.

19. **Legacy completions.** `POST /v1/completions` is the text-completion shape vLLM clients send. It uses the same stub, key check, and prompt log as chat completions.

20. **Backups exist only when listed.** A dump, or a dump's checksum, is served only when the manifest of its directory lists its name. The manifest is derived from the theme, never from the path a client asked for, so a guessed `*.sql.gz` gets a plain 404 and cannot add files to the directory. A served checksum is the digest of the body the ledger serves for the dump: it freezes that body if it is not stored yet.

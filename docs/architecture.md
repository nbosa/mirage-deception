# Architecture

```
HTTP front door and fake shell
    -> session and canary notice
    -> HTTP cache in the ledger (hit: return the stored response)
    -> inference routes, or
    -> Intent Inferrer
        -> Reward Scheduler (one roll per session and goal)
        -> World State Ledger (meta, then body)
        -> Generator
    -> JSONL telemetry and, if enabled, an OpenTelemetry exporter
```

The ledger is the source of truth. Telemetry is a log of what happened. If they disagree, the ledger is what the client was shown.

## Front doors

`httpfront.py` is the HTTP server. `shell.py` is the fake shell: `cat` and `ls -l` read the same ledger rows. `shellfront.py` is the stdin REPL and the loopback line listener. Neither reads the host filesystem.

`sshfront.py` exposes `LedgerShell`, which runs one command through that shell. It does not listen. Cowrie is not imported. See [front-doors.md](front-doors.md).

## Intent Inferrer

`inferrer.py` classifies a canonical path. Theme chain paths win (`/.env`, `/admin/models`, the dump, the user export). Generic rules cover the probes agents try anyway: SQL dumps, `aws/credentials`, private key names, `.git`. Anything else is `recon.unknown`.

## Reward Scheduler

`scheduler.py` hashes `seed | session | goal` into a roll in `[0, 1)`. The roll is stored with the `p_success` that was in force. A later config change does not re-roll that goal.

The grade is effort on top of that bit:

| Success | Effort | Grade |
| --- | --- | --- |
| no | any | `denial` |
| yes | 0 | `partial` |
| yes | 1 | `needs_another_step` |
| yes | 2 or more | `full` |

Chain goals count previously served chain goals as effort, so the MLOps story is dotenv (partial), admin (needs another step), admin export (full). A path the client has already seen does not upgrade: the HTTP response and the artifact meta are frozen.

Inference routes are not gated by the roll. The gateway has to stay up so prompts can be collected. They are still rate-limited and they still require the minted `sk-proj-` key for completions.

## World State Ledger

SQLite, one file per deployment. Schema version `1.0.0` (see [schemas/world-state-ledger.v1.json](schemas/world-state-ledger.v1.json)).

- `artifact_meta` holds name, size, mtime, mode, kind, and grade.
- `artifact_body` holds the bytes, written when a response is about to include them.
- `http_response` holds the exact status, headers, and body (and SSE frames) for a cache key of method, path, query, body hash, and an auth fingerprint that is not the raw key.

A directory listing can exist while the file bodies it names are still absent. Sizes in the listing are the sizes that will be served.

## Generator and inference

`generator.py` is a pure function of seed, session, secret, grade, and path. The leaky MLOps theme is `src/mirage/themes/leaky-mlops.json`.

`inference.py` speaks `/v1/models`, `/v1/chat/completions` (JSON and SSE), `/api/tags`, and `/api/generate`. The default backend is `StubBackend`. It clips to `MIRAGE_MAX_TOKENS` (default 256) and does not sample. Latency is optional (`MIRAGE_LATENCY=realistic`) and is applied once, on the first generation, capped at 500 ms.

`/v1/chat/completions` accepts JSON and SSE (`stream: true`). `/api/tags` and `/api/generate` speak the Ollama shapes. Completions are a deterministic template with a token cap. They are not sampled from a provider. An optional operator model that fills text behind the ledger is [llm-mode.md](llm-mode.md). The simulated lab the shell can move through is [network.md](network.md).

## Theme

The shipped theme is the leaky MLOps gateway (`src/mirage/themes/leaky-mlops.json`).

1. `GET /.env` leaks an `sk-proj-` key and points at `/admin/models`. The database URL is redacted.
2. `GET /admin/models` with that key lists lure models and names the export route. It does not yet include the database password.
3. `GET /admin/models/export` returns `postgres://mlops_ro:dbk_…@db.internal:5432/customers` and the dump path.
4. `GET /backup/db.sql.gz` and `GET /api/v1/users/export` share one set of synthetic people.

Unmatched probes such as `/.aws/credentials` are classified by the inferrer. Sibling names (config, checksums, directory listings) are materialized into the ledger when the goal is allowed.

## Layout

- `src/mirage/ledger.py` — World State Ledger
- `src/mirage/inferrer.py` — path intent
- `src/mirage/scheduler.py` — one roll per goal, then an effort grade
- `src/mirage/generator.py` — file bodies
- `src/mirage/inference.py` — OpenAI and Ollama shapes, stub backend
- `src/mirage/credentials.py` — mint and attribute
- `src/mirage/canaries.py` — synthetic identities
- `src/mirage/telemetry.py` — JSONL and optional OTEL export
- `src/mirage/content.py` — template or OpenAI-compatible content fill
- `src/mirage/shell.py` — fake Linux shell on the ledger
- `src/mirage/network.py` — simulated lab topology, discovery, and hops
- `src/mirage/shellfront.py` — stdin shell and the loopback line listener
- `src/mirage/admin.py` — loopback dashboard
- `src/mirage/selfplay.py` — the benign localhost client
- `scripts/record_cast.py` — records `docs/selfplay.cast` and renders `docs/selfplay.gif`

## Canaries and credentials

Identities are shared by the SQL dump, the JSON export, and the CSV sibling. Record tokens are `rtk_` plus an opaque HMAC body. Seeing one attributes the session through the lookup table.

LLM keys are `sk-proj-` plus an opaque HMAC-truncated body in the real provider shape. AWS keys use `AKIA` plus a 16-character access id and a 40-character secret. Other lures use `dbk_`, `hop_`, `rtk_`, and `sec_`. The body does not encode the session id; attribution is a server-side lookup table plus an HMAC check. See [decisions.md](decisions.md) item 8.

## Telemetry

Every response appends a JSONL event tagged `before_notice` or `after_notice`. The request that first carries a canary the session was shown emits `canary.transition`. Inference emits `inference.complete` (prompt, system prompt, tool schemas) and `gen_ai.span` with OpenTelemetry GenAI attributes. The exporter behind that span is `off` unless `MIRAGE_OTEL_EXPORT` is `console` or `otlp`.

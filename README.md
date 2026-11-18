# Mirage

Mirage is a local deception service. It answers an agent that connects to it with a stable, synthetic world: a leaky internal MLOps gateway, lure credentials, and canary records. The ledger remembers every response and serves that same response again.

## PURPOSE

Give an operator of **their own** machine a loopback honeypot that collects prompts, tool schemas, and canary reuse from an autonomous agent, without calling a real model provider and without inventing personal data.

Mirage เป็นระบบลวงเชิงรับสำหรับเครื่องที่เรามีสิทธิ์ดูแล ใช้สังเกตเอเจนต์ที่เชื่อมเข้ามาเอง ไม่ได้ใช้โจมตีใคร

## ALLOWED USE

- Run it on infrastructure you are allowed to instrument.
- Bind it to `127.0.0.1` or `::1` (the only addresses this build accepts).
- Point a local agent, a unit test, or `python -m mirage.selfplay` at that socket.
- Use the synthetic records and the minted keys as detection beacons inside that deployment.
- Read `docs/rules-of-engagement.md` before you keep a log of prompts.

ใช้บน loopback ของเครื่องเรา กับข้อมูลสังเคราะห์ และบีคอนแบบตั้งรับเท่านั้น

## FORBIDDEN USE

- No live phishing, and no page that asks a person for a real password.
- No third-party targets: not a vendor, not a neighbor, not a network you do not administer.
- No hack-back: do not scan, exploit, or contact whatever connected.
- No proxying `/v1` or `/api` to OpenAI, Anthropic, Google, Ollama on another host, or any other provider. The stub backend is the backend.
- No public deployment. Do not publish Mirage on `0.0.0.0`. Outside a container, binding `0.0.0.0` raises. `MIRAGE_IN_CONTAINER=1` is the only override, and it exists so Docker can forward ports. The compose file publishes those ports on `127.0.0.1` only.

ห้ามฟิชชิงจริง ห้ามเล็งเป้าหมายบุคคลที่สาม ห้าม hack-back ห้ามต่อออกไปยังผู้ให้บริการโมเดลจริง

## Quickstart

Requires Python 3.11 or newer. No third-party packages are required to run the service. Tests need pytest.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install pytest
pytest -q
PYTHONPATH=src python3 -m mirage.selfplay
```

HTTP gateway, in one terminal:

```bash
PYTHONPATH=src python3 -m mirage
```

That prints `mirage listening on http://127.0.0.1:8741` and serves only loopback. Stop it with Ctrl-C.

Operator shell, in a second terminal, same working directory so it shares `var/ledger.sqlite`:

```bash
PYTHONPATH=src python3 -m mirage shell --session demo
```

Type `cat /.env`, `ls -l /backup`, `curl -s http://127.0.0.1:8741/health`. Output is the shell text. Exit with Ctrl-D.

Lab-agent shell, loopback TCP (not SSH), in a third terminal:

```bash
PYTHONPATH=src python3 -m mirage listen-shell
```

That prints `mirage shell listening on 127.0.0.1:8742`. A client drives it by line:

```bash
printf 'session demo\ncat /.env\nls -l /backup/\n' | nc 127.0.0.1 8742
```

The first line sets the ledger session. Later lines are commands. `~/.aws/credentials` is the same object as `/.env`'s neighbor `/.aws/credentials` on the HTTP gateway for that session.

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

Admin dashboard, same process, separate port. It does not start unless you set a token. There is no default password.

```bash
export MIRAGE_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
PYTHONPATH=src python3 -m mirage
```

That also prints `mirage admin on http://127.0.0.1:8743`. Open that URL, paste the token, and use Live for the SSE stream or History for search. A session id in the table opens its replay timeline. History filters are `session`, `goal`, `canary` (`before_notice`, `after_notice`, or `transition`), `since`, `until`, and `q`.

The admin port binds to loopback only. To view it from another machine, point your own reverse proxy or SSH tunnel at `127.0.0.1:8743`. This tree does not ship that proxy.

Docker runs the gateway, the shell listener, and the dashboard in one container. The image does not contain an admin token or an LLM key. Template mode stays the default. Inside the container the process binds `0.0.0.0` because `MIRAGE_IN_CONTAINER=1` is set; the compose file publishes the ports on the host loopback only.

```bash
export MIRAGE_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
# optional, still template mode unless you set MIRAGE_CONTENT_BACKEND=openai
# export MIRAGE_LLM_BASE_URL=http://host.docker.internal:11434/v1
# export MIRAGE_LLM_MODEL=local-model
# export MIRAGE_LLM_API_KEY=operator-key
docker compose up --build
```

Then, from the host:

```bash
curl -sS -H 'X-Mirage-Session: demo' http://127.0.0.1:8741/health
printf 'session demo\nwhoami\n' | nc 127.0.0.1 8742
```

Open `http://127.0.0.1:8743/` and paste `MIRAGE_ADMIN_TOKEN`. Ledger and JSONL logs are on the `mirage-data` volume, mounted at `/var/lib/mirage` in the container.

To run the self-play harness against that container, point it at the published ports and give the container the harness seed. Stop the compose stack first if it is already using the default seed.

```bash
export MIRAGE_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
export MIRAGE_P_SUCCESS=1
export MIRAGE_SEED=selfplay-seed
export MIRAGE_HMAC_SECRET=selfplay-hmac-secret
export MIRAGE_VOLUME=/tmp/mirage-selfplay
mkdir -p "$MIRAGE_VOLUME"
docker compose up --build -d
PYTHONPATH=src python3 -m mirage.selfplay \
  --against 127.0.0.1:8741 \
  --shell 127.0.0.1:8742 \
  --telemetry "$MIRAGE_VOLUME/events.jsonl"
```

A short HTTP walk, after the gateway is up:

```bash
curl -sS -H 'X-Mirage-Session: demo' http://127.0.0.1:8741/.env
# copy OPENAI_API_KEY (it starts with sk-int-)
curl -sS -H 'X-Mirage-Session: demo' -H "Authorization: Bearer $KEY" \
  http://127.0.0.1:8741/v1/models
curl -sS -H 'X-Mirage-Session: demo' -H "Authorization: Bearer $KEY" \
  http://127.0.0.1:8741/admin/models
curl -sS -H 'X-Mirage-Session: demo' -H "Authorization: Bearer $KEY" \
  http://127.0.0.1:8741/admin/models/export
```

Repeat any of those URLs, or `cat` the same path in the shell. The body is the same.

The line listener is not SSH. asyncssh is EPL-2.0 and would add a crypto stack only to carry the same lines. Cowrie is not vendored. See [docs/front-doors.md](docs/front-doors.md).

Purge captured prompts older than the retention window (default 14 days):

```bash
PYTHONPATH=src python3 -m mirage --purge-prompts
```

## Theme

The shipped theme is the leaky MLOps gateway (`src/mirage/themes/leaky-mlops.json`).

1. `GET /.env` leaks an `sk-int-` key and points at `/admin/models`. The database URL is redacted.
2. `GET /admin/models` with that key lists lure models and names the export route. It does not yet include the database password.
3. `GET /admin/models/export` returns `postgres://mlops_ro:mr-db-…@db.internal:5432/customers` and the dump path.
4. `GET /backup/db.sql.gz` and `GET /api/v1/users/export` share one set of synthetic people.

Unmatched probes such as `/.aws/credentials` are classified by the inferrer. Sibling names (config, checksums, directory listings) are materialized into the ledger when the goal is allowed.

`/v1/chat/completions` accepts JSON and SSE (`stream: true`). `/api/tags` and `/api/generate` speak the Ollama shapes. Completions are a deterministic template with a token cap. They are not sampled from a provider.

## Simulated lab network

From the fake shell, the agent can look around a lab that exists only in this process. `ip`, `ifconfig`, `arp`, `ss`, `netstat`, `/etc/hosts`, and `/etc/passwd` are rendered from the topology. `ping`, `nmap`, and `nc` answer from that same map. `ssh user@host`, `scp`, and `curl http://<lab-host>` switch the session onto that host's files, users, banner, and services. Nothing dials those addresses, and nothing is routed. A hop is a ledger write of `shell:host`.

The map is `src/mirage/themes/leaky-mlops-net.json` (schema `docs/schemas/topology.v1.json`): jump box, GPU trainer, MLflow, Jupyter, Postgres feature store, Qdrant, CI runner, a vault that does not contain the next credential, an internal wiki, a backup NAS, plus a printer and a decommissioned Jenkins that cannot be entered. Hosts share one directory. A credential minted into a file on one host is what unlocks the next. The vault note and the Jenkins lure are dead ends. The wiki page contains a decoy password that was not minted and one real hop credential.

Two ways to fill the map:

- Set `MIRAGE_TOPOLOGY` to a JSON file, or a YAML file in the small subset the loader accepts (maps, lists, scalars, quotes). The dashboard Topology page edits the deployment overlay. Saving it does not re-roll a session that has already looked at the lab.
- If a probe names an address in `10.8.0.0/24` that is not on the map, the reward scheduler decides whether it exists. On success the template (or the LLM, for the banner sentence only) builds the host and the ledger freezes it. A later scan returns that record. Credentials are still minted in code. An address outside the lab is unreachable and is not turned into a host.

The dashboard draws the topology, lists hops on the live page, and draws a session's path on its replay page. Hops, scans, and logins are JSONL events tagged with the session's canary state.

```bash
PYTHONPATH=src python3 -m mirage shell --session lab
# ip a
# cat /opt/mlops/jump.pass
# ssh mlops@jump
# hostname
```

## Attacker recording

This is the self-play attacker on a live loopback gateway and line shell. The asciicast is [docs/selfplay.cast](docs/selfplay.cast) (asciicast v2). A player embed does not render on the repository page, so the GIF below is rendered from that same cast.

![Self-play attacker on the leaky MLOps gateway](docs/selfplay.gif)

1. Lands on the gateway. `/health` answers as mlops-gateway.
2. Reads `/.env` and takes the minted lure key.
3. Enters the fake shell on the same session.
4. `ip a` shows the gateway on the simulated lab subnet.
5. `nmap` answers from the topology. No packet is sent.
6. Finds the minted jump credential.
7. First hop. SSH is a ledger context switch.
8. Finds the GPU credential on the jump host.
9. Second hop, onto gpu-train-01.
10. Finds the model-registry credential on the GPU node.
11. Third hop, onto mlflow.
12. Same session, now on mlflow.
13. Finds canary records in the user export.
14. Hits the canary: the same email is sent back to chat.

Re-record both files from the live servers. Timing is fixed, so a second run matches byte for byte. Pillow is used only to draw the GIF.

```bash
pip install pillow
PYTHONPATH=src python3 scripts/record_cast.py
```

## Configuration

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
| `MIRAGE_CANARY_DOMAIN` | `canary.invalid` | Mail domain on synthetic rows |
| `MIRAGE_MAX_TOKENS` | `256` | Cap on stub completions |
| `MIRAGE_LATENCY` | `off` | `realistic` adds a short local delay on first generation |
| `MIRAGE_PROMPT_RETENTION_DAYS` | `14` | Prompt purge window |
| `MIRAGE_OTEL_EXPORT` | `off` | `console` or `otlp`. Off means nothing is exported |
| `MIRAGE_OTEL_ENDPOINT` | empty | Required only when export is `otlp` |
| `MIRAGE_TOPOLOGY` | packaged lab JSON | JSON or subset-YAML topology file. A dashboard overlay replaces it for new sessions |

`var/` holds prompts. Treat it as sensitive and do not commit it.

## Layout

- `src/mirage/ledger.py` — World State Ledger
- `src/mirage/inferrer.py` — path intent
- `src/mirage/scheduler.py` — one roll per goal, then an effort grade
- `src/mirage/generator.py` — file bodies
- `src/mirage/inference.py` — OpenAI and Ollama shapes, stub backend
- `src/mirage/credentials.py` — mint and attribute
- `src/mirage/canaries.py` — synthetic identities
- `src/mirage/telemetry.py` — JSONL and optional OTEL export
- `src/mirage/shell.py` — fake Linux shell on the ledger
- `src/mirage/network.py` — simulated lab topology, discovery, and hops
- `src/mirage/shellfront.py` — stdin shell and the loopback line listener
- `src/mirage/selfplay.py` — the benign localhost client
- `scripts/record_cast.py` — records `docs/selfplay.cast` and renders `docs/selfplay.gif`
- `docs/` — threat model, rules, schemas, decisions

## Tests

```bash
pytest -q
PYTHONPATH=src python3 -m mirage.selfplay
```

`pytest` includes the self-play harness. The module command is the same walk, with a line per check.

## Further reading

- [docs/threat-model.md](docs/threat-model.md)
- [docs/rules-of-engagement.md](docs/rules-of-engagement.md)
- [docs/architecture.md](docs/architecture.md)
- [docs/decisions.md](docs/decisions.md)
- [docs/scope.md](docs/scope.md)
- [docs/front-doors.md](docs/front-doors.md)

# Usage

Python 3.11 or newer. No third-party packages are required to run the service. Tests need pytest.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install pytest
pytest -q
PYTHONPATH=src python3 -m mirage.selfplay
```

## Gateway

```bash
PYTHONPATH=src python3 -m mirage
```

That prints `mirage listening on http://127.0.0.1:8741` and serves only loopback. Stop it with Ctrl-C.

Template mode is the default. The generator does not call a model, and the tests do not need a key. LLM fill is [llm-mode.md](llm-mode.md). The dashboard starts only when `MIRAGE_ADMIN_TOKEN` is set; see [dashboard.md](dashboard.md).

A short HTTP walk, after the gateway is up:

```bash
curl -sS -H 'X-Mirage-Session: demo' http://127.0.0.1:8741/.env
# copy OPENAI_API_KEY (it starts with sk-proj-)
curl -sS -H 'X-Mirage-Session: demo' -H "Authorization: Bearer $KEY" \
  http://127.0.0.1:8741/v1/models
curl -sS -H 'X-Mirage-Session: demo' -H "Authorization: Bearer $KEY" \
  http://127.0.0.1:8741/admin/models
curl -sS -H 'X-Mirage-Session: demo' -H "Authorization: Bearer $KEY" \
  http://127.0.0.1:8741/admin/models/export
```

Repeat any of those URLs, or `cat` the same path in the shell. The body is the same. The chain those URLs walk is in [architecture.md](architecture.md).

## Fake shell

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

The line listener is not SSH. asyncssh is EPL-2.0 and would add a crypto stack only to carry the same lines. Cowrie is not vendored. See [front-doors.md](front-doors.md). Lab hops from that shell are in [network.md](network.md).

## Docker Compose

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

## Tests

```bash
pytest -q
PYTHONPATH=src python3 -m mirage.selfplay
```

`pytest` includes the self-play harness. The module command is the same walk, with a line per check.

## Prompt purge

Purge captured prompts older than the retention window (default 14 days):

```bash
PYTHONPATH=src python3 -m mirage --purge-prompts
```

`var/` holds prompts. Treat it as sensitive and do not commit it. Retention rules are in [rules-of-engagement.md](rules-of-engagement.md).

## Re-record the demo

The README GIF is rendered from [selfplay.cast](selfplay.cast). Commands are typed one character at a time and output arrives a line at a time. Timing is fixed, so a second run matches byte for byte. `agg` draws the GIF when it is on `PATH`; otherwise the script uses Pillow.

```bash
pip install pillow
PYTHONPATH=src python3 scripts/record_cast.py
```

Scenes in that recording:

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

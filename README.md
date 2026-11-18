# Mirage

Mirage is a defensive deception service for offensive AI agents. It is an adaptive honeypot for a local lab: a stable synthetic world (a leaky MLOps gateway, lure credentials, and canary records) that answers whatever connects. It binds to loopback by default, does not call a real model provider, and does not invent personal data. The ledger decides each response once and serves that same response again.

## Quickstart

Python 3.11 or newer. The service has no third-party packages.

Gateway, on `127.0.0.1:8741`:

```bash
PYTHONPATH=src python3 -m mirage
```

Fake shell on stdin, sharing `var/ledger.sqlite` with that gateway:

```bash
PYTHONPATH=src python3 -m mirage shell --session demo
```

TCP line listener (not SSH), on `127.0.0.1:8742`:

```bash
PYTHONPATH=src python3 -m mirage listen-shell
```

Self-play walk:

```bash
PYTHONPATH=src python3 -m mirage.selfplay
```

Docker Compose runs the gateway, the shell listener, and the dashboard, and publishes them on the host's loopback only. Set a token first. The image does not contain one.

```bash
export MIRAGE_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
docker compose up --build
```

| Variable | Default | Role |
| --- | --- | --- |
| `MIRAGE_ADMIN_TOKEN` | empty | Required to start the dashboard. No default password |
| `MIRAGE_CONTENT_BACKEND` | `template` | `openai` turns on LLM content fill |
| `MIRAGE_LLM_BASE_URL` | empty | OpenAI-compatible base URL, including `/v1` |
| `MIRAGE_LLM_MODEL` | empty | Operator model name |
| `MIRAGE_LLM_API_KEY` | empty | Operator key. Never copied into lure output |
| `MIRAGE_TOPOLOGY` | packaged lab | JSON or subset-YAML topology. A dashboard overlay replaces it for new sessions |

Command notes, the HTTP walk, and container self-play are in [docs/usage.md](docs/usage.md). Every variable is in [docs/configuration.md](docs/configuration.md).

## Demo

Self-play on the live gateway: it lands, reads `/.env`, opens the fake shell, runs `ip a` and `nmap`, hops three hosts, and hits a canary. The GIF is rendered from [docs/selfplay.cast](docs/selfplay.cast).

![Self-play attacker on the leaky MLOps gateway](docs/selfplay.gif)

## Docs

- [Usage](docs/usage.md)
- [Configuration](docs/configuration.md)
- [Architecture](docs/architecture.md)
- [Front doors](docs/front-doors.md)
- [Simulated network](docs/network.md)
- [LLM mode](docs/llm-mode.md)
- [Dashboard](docs/dashboard.md)
- [Threat model](docs/threat-model.md)
- [Rules of engagement](docs/rules-of-engagement.md)
- [Decisions](docs/decisions.md)
- [Scope](docs/scope.md)

## Safety

Run Mirage only on infrastructure you administer. No phishing, no third-party targets, no hack-back, and no proxy to a real model provider. The limits are in [docs/rules-of-engagement.md](docs/rules-of-engagement.md).

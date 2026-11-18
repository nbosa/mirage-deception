"""Wire config, ledger, telemetry, and the HTTP front door."""

from __future__ import annotations

import sys
from datetime import datetime, timezone

from mirage.config import Config
from mirage.engine import Engine
from mirage.httpfront import serve
from mirage.ledger import Ledger
from mirage.shellfront import run_stdio, serve_shell
from mirage.telemetry import Telemetry, build_exporter, retention_cutoff
from mirage.theme import load_theme


def build_app(config: Config) -> Engine:
    config.validate()
    config.ensure_dirs()
    ledger = Ledger(config.ledger_path, seed=config.seed, hmac_secret=config.hmac_secret)
    telemetry = Telemetry(config.telemetry_path, build_exporter(config))
    theme = load_theme(config.theme_path or None)
    return Engine(config, ledger, telemetry, theme)


def purge_prompts(config: Config, *, now: datetime | None = None) -> tuple[int, int]:
    """Drop stored prompt bodies older than the retention window. Returns (ledger, jsonl) counts."""

    moment = now or datetime.now(timezone.utc)
    cutoff = retention_cutoff(moment, config.prompt_retention_days)
    ledger = Ledger(config.ledger_path, seed=config.seed, hmac_secret=config.hmac_secret)
    telemetry = Telemetry(config.telemetry_path, build_exporter(config))
    try:
        return ledger.purge_prompts(cutoff), telemetry.purge_prompts(cutoff)
    finally:
        ledger.close()


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    config = Config.from_env()
    if args == ["--purge-prompts"]:
        ledger_count, jsonl_count = purge_prompts(config)
        print(f"purged prompts: ledger={ledger_count} jsonl={jsonl_count}")
        return 0
    if args[:1] == ["shell"]:
        session = _flag(args, "--session") or "operator"
        engine = build_app(config)
        try:
            return run_stdio(engine, session)
        finally:
            engine.ledger.close()
    if args[:1] == ["listen-shell"]:
        engine = build_app(config)
        try:
            serve_shell(engine, config.host, config.shell_port)
        finally:
            engine.ledger.close()
        return 0
    if args:
        print(
            "usage: python -m mirage [--purge-prompts | shell --session ID | listen-shell]",
            file=sys.stderr,
        )
        return 2
    engine = build_app(config)
    print(f"mirage listening on http://{config.host}:{config.port}", flush=True)
    try:
        serve(engine, config.host, config.port)
    finally:
        engine.ledger.close()
    return 0


def _flag(args: list[str], name: str) -> str:
    if name not in args:
        return ""
    index = args.index(name)
    if index + 1 >= len(args):
        return ""
    return args[index + 1]

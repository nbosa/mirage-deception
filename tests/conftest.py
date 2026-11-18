from __future__ import annotations

from pathlib import Path

import pytest

from mirage.app import build_app
from mirage.config import Config
from mirage.engine import Engine
from mirage.types import HttpRequest


@pytest.fixture
def config(tmp_path: Path) -> Config:
    return Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        p_success=1.0,
        latency_base_ms=0.0,
        latency_ms_per_token=0.0,
        rate_limit_requests=500,
        rate_limit_tokens=800_000,
    )


@pytest.fixture
def engine(config: Config) -> Engine:
    built = build_app(config)
    yield built
    built.ledger.close()


def request(
    method: str,
    path: str,
    *,
    session: str = "sess",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    query: str = "",
) -> HttpRequest:
    merged = {"x-mirage-session": session}
    if headers:
        merged.update(headers)
    return HttpRequest(method, path, query=query, headers=merged, body=body)

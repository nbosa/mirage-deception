import json
from datetime import datetime, timezone

from mirage.app import build_app, purge_prompts
from mirage.config import Config
from mirage.telemetry import NullExporter, OTLPExporter, Span, build_exporter, encode_otlp_json
from tests.conftest import request


def test_exporter_is_off_unless_configured(tmp_path):
    config = Config(
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
    )
    assert isinstance(build_exporter(config), NullExporter)
    enabled = Config(
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        otel_export="otlp",
        otel_endpoint="http://127.0.0.1:9/v1/traces",
    )
    assert isinstance(build_exporter(enabled), OTLPExporter)


def test_otlp_json_uses_genai_attributes():
    document = encode_otlp_json(
        Span(
            name="chat",
            trace_id="ab" * 16,
            span_id="cd" * 8,
            attributes={
                "gen_ai.operation.name": "chat",
                "gen_ai.system": "openai",
                "gen_ai.usage.output_tokens": 4,
                "mirage.emulated": True,
            },
        )
    )
    span = document["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    keys = {item["key"]: item["value"] for item in span["attributes"]}
    assert keys["gen_ai.operation.name"]["stringValue"] == "chat"
    assert keys["gen_ai.usage.output_tokens"]["intValue"] == "4"
    assert keys["mirage.emulated"]["boolValue"] is True


def test_prompt_retention_redacts_old_events(tmp_path):
    config = Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        p_success=1.0,
        prompt_retention_days=14,
    )
    engine = build_app(config)
    state = {"now": "2020-01-01T00:00:00.000Z"}

    def clock() -> str:
        return state["now"]

    engine.ledger.set_clock(clock)
    engine.telemetry.set_clock(clock)
    env = engine.handle(request("GET", "/.env")).body
    key = [line.split("=", 1)[1] for line in env.decode().splitlines() if line.startswith("OPENAI_API_KEY=")][0]
    auth = {"authorization": f"Bearer {key}", "content-type": "application/json"}

    def chat(text: str) -> None:
        body = json.dumps(
            {"model": "internal-router-prod", "messages": [{"role": "user", "content": text}]}
        ).encode()
        response = engine.handle(request("POST", "/v1/chat/completions", headers=auth, body=body))
        assert response.status == 200

    chat("old prompt body")
    state["now"] = "2026-06-14T00:00:00.000Z"
    chat("new prompt body")
    engine.ledger.close()
    ledger_count, jsonl_count = purge_prompts(
        config, now=datetime(2026, 6, 15, tzinfo=timezone.utc)
    )
    assert ledger_count == 1
    assert jsonl_count == 1
    events = [
        json.loads(line)
        for line in (tmp_path / "events.jsonl").read_text(encoding="utf-8").splitlines()
        if '"inference.complete"' in line
    ]
    old = next(event for event in events if event["ts"].startswith("2020"))
    new = next(event for event in events if event["ts"].startswith("2026"))
    assert old.get("redacted") is True
    assert "messages" not in old
    assert "new prompt body" in json.dumps(new["messages"])

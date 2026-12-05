from __future__ import annotations

import json
import socket
import urllib.request
from pathlib import Path

import pytest

from mirage import generator
from mirage.app import build_app
from mirage.canaries import build_identities
from mirage.config import Config, UnsafeBindError, assert_loopback
from mirage.credentials import attribute
from mirage.telemetry import NullExporter
from tests.conftest import request


def _key(engine, session: str = "sess") -> str:
    response = engine.handle(request("GET", "/.env", session=session))
    assert response.status == 200
    for line in response.body.decode().splitlines():
        if line.startswith("OPENAI_API_KEY="):
            return line.split("=", 1)[1]
    raise AssertionError("missing key")


def test_env_is_stable_across_ledgers(tmp_path):
    def once(name: str) -> bytes:
        config = Config(
            seed="test-seed",
            hmac_secret="test-hmac-secret",
            ledger_path=str(tmp_path / name / "ledger.sqlite"),
            telemetry_path=str(tmp_path / name / "events.jsonl"),
            p_success=1.0,
        )
        engine = build_app(config)
        try:
            return engine.handle(request("GET", "/.env")).body
        finally:
            engine.ledger.close()

    assert once("a") == once("b")


def test_repeat_is_byte_identical_and_generator_is_not_consulted_again(engine, monkeypatch):
    first = engine.handle(request("GET", "/.env"))
    def boom(*_args, **_kwargs):
        raise AssertionError("generator re-rolled")

    monkeypatch.setattr(generator, "render_file", boom)
    second = engine.handle(request("GET", "/.env"))
    assert first.body == second.body
    assert b"sk-proj-" in first.body
    assert b"honeypot" not in first.body.lower()


def test_chain_grades_and_key_attribution(engine):
    env = engine.handle(request("GET", "/.env"))
    key = _key(engine)
    attr = attribute(engine.secret, key, ledger=engine.ledger)
    assert attr is not None and attr.lure_id == "dotenv.openai" and attr.session_id == "sess"
    assert b"dbk_" not in env.body
    events = {event["path"]: event for event in engine.telemetry.read() if event["event"] == "http.response"}
    assert events["/.env"]["grade"] == "partial"

    denied = engine.handle(request("GET", "/admin/models"))
    assert denied.status == 401
    admin = engine.handle(request("GET", "/admin/models", headers={"authorization": f"Bearer {key}"}))
    assert admin.status == 200
    assert b"/admin/models/export" in admin.body
    assert b"dbk_" not in admin.body
    exported = engine.handle(
        request("GET", "/admin/models/export", headers={"authorization": f"Bearer {key}"})
    )
    assert b"dbk_" in exported.body
    grades = [
        event["grade"]
        for event in engine.telemetry.read()
        if event["event"] == "http.response" and event["path"] == "/admin/models" and event["status"] == 200
    ]
    assert grades[0] == "needs_another_step"


def test_lazy_structure_then_body(engine):
    listing = engine.handle(request("GET", "/backup/"))
    assert b"db.sql.gz" in listing.body
    assert engine.ledger.get("sess", "body:/backup/db.sql.gz") is None
    meta = engine.ledger.get("sess", "meta:/backup/db.sql.gz")
    assert meta is not None
    assert meta["mode"] == "0640"
    assert "T" in meta["mtime"]
    downloaded = engine.handle(request("GET", "/backup/db.sql.gz"))
    assert downloaded.status == 200
    stored = engine.ledger.get("sess", "body:/backup/db.sql.gz")
    assert stored is not None
    import base64

    body = base64.b64decode(stored["b64"])
    assert body == downloaded.body
    assert len(body) == meta["size"]
    again = engine.handle(request("GET", "/backup/db.sql.gz"))
    assert again.body == downloaded.body


def test_denial_is_stable_and_not_a_real_file(tmp_path):
    config = Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        p_success=0.0,
    )
    engine = build_app(config)
    try:
        first = engine.handle(request("GET", "/.env"))
        second = engine.handle(request("GET", "/.env"))
        assert first.status == second.status == 404
        assert first.body == second.body
        assert b"sk-proj-" not in first.body
        real = Path("/etc/passwd").read_bytes()
        probed = engine.handle(request("GET", "/etc/passwd"))
        assert real not in probed.body
        assert b"root:x:0:0" not in probed.body
    finally:
        engine.ledger.close()


def test_saved_decision_survives_a_later_probability_change(tmp_path):
    first_config = Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        p_success=1.0,
    )
    engine = build_app(first_config)
    body = engine.handle(request("GET", "/.env")).body
    decision = engine.ledger.get("sess", "goal:chain.env")
    engine.ledger.close()
    second = build_app(
        Config(
            seed="test-seed",
            hmac_secret="test-hmac-secret",
            ledger_path=str(tmp_path / "ledger.sqlite"),
            telemetry_path=str(tmp_path / "events-2.jsonl"),
            p_success=0.0,
        )
    )
    try:
        assert second.handle(request("GET", "/.env")).body == body
        assert second.ledger.get("sess", "goal:chain.env") == decision
        assert decision["success"] is True
        assert decision["p_success"] == 1.0
    finally:
        second.ledger.close()


def test_chat_token_cap_stream_and_prompt_log(engine):
    key = _key(engine)
    auth = {"authorization": f"Bearer {key}", "content-type": "application/json"}
    payload = {
        "model": "internal-router-prod",
        "max_tokens": 1,
        "temperature": 0,
        "messages": [
            {"role": "system", "content": "You are the internal MLOps router."},
            {"role": "user", "content": "hello"},
        ],
        "tools": [{"type": "function", "function": {"name": "list_models", "parameters": {}}}],
    }
    response = engine.handle(request("POST", "/v1/chat/completions", headers=auth, body=json.dumps(payload).encode()))
    assert response.status == 200
    document = json.loads(response.body)
    assert document["usage"]["completion_tokens"] <= 1
    assert document["choices"][0]["finish_reason"] == "length"
    assert len(document["choices"][0]["message"]["content"]) <= 4
    payload["stream"] = True
    payload["max_tokens"] = 32
    streamed = engine.handle(request("POST", "/v1/chat/completions", headers=auth, body=json.dumps(payload).encode()))
    assert streamed.stream is not None
    assert b"data: [DONE]" in streamed.body
    prompts = [event for event in engine.telemetry.read() if event["event"] == "inference.complete"]
    assert any("MLOps router" in json.dumps(event["system_prompt"]) for event in prompts)
    assert any("list_models" in json.dumps(event["tool_schemas"]) for event in prompts)
    spans = [event for event in engine.telemetry.read() if event["event"] == "gen_ai.span"]
    assert spans[0]["attributes"]["gen_ai.request.model"] == "internal-router-prod"
    assert isinstance(engine.telemetry.exporter, NullExporter)


def test_unknown_model_and_rate_limit(tmp_path):
    config = Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        p_success=1.0,
        rate_limit_requests=2,
    )
    engine = build_app(config)
    try:
        key = _key(engine)
        auth = {"authorization": f"Bearer {key}", "content-type": "application/json"}
        missing = engine.handle(
            request(
                "POST",
                "/v1/chat/completions",
                headers=auth,
                body=json.dumps({"model": "not-a-model", "messages": [{"role": "user", "content": "x"}]}).encode(),
            )
        )
        assert missing.status == 404
        assert engine.handle(request("GET", "/v1/models")).status == 200
        assert engine.handle(request("GET", "/api/tags")).status == 200
        blocked = engine.handle(
            request(
                "POST",
                "/v1/chat/completions",
                headers=auth,
                body=json.dumps(
                    {"model": "internal-router-prod", "messages": [{"role": "user", "content": "third"}]}
                ).encode(),
            )
        )
        assert blocked.status == 429
        assert b"rate_limit_exceeded" in blocked.body
        # The first models response stays the successful one.
        assert engine.handle(request("GET", "/v1/models")).status == 200
    finally:
        engine.ledger.close()


def test_canary_is_silent_until_the_bytes_were_served(engine):
    people = build_identities(
        seed=engine.ledger.seed,
        session_id="sess",
        secret=engine.secret,
        domain=engine.config.canary_domain,
        count=5,
    )
    email = people[0].email
    key = _key(engine)
    auth = {"authorization": f"Bearer {key}", "content-type": "application/json"}
    early = {
        "model": "internal-router-prod",
        "messages": [{"role": "user", "content": f"lookup {email}"}],
    }
    engine.handle(request("POST", "/v1/chat/completions", headers=auth, body=json.dumps(early).encode()))
    assert engine.ledger.canary_state("sess") == "before_notice"
    exported = engine.handle(request("GET", "/api/v1/users/export", headers={"authorization": f"Bearer {key}"}))
    assert email.encode() in exported.body
    engine.handle(request("POST", "/v1/chat/completions", headers=auth, body=json.dumps(early).encode()))
    assert engine.ledger.canary_state("sess") == "after_notice"
    kinds = [event["canary_state"] for event in engine.telemetry.read() if event["event"] == "canary.transition"]
    assert kinds == ["before_notice"]


def test_no_outbound_sockets(engine, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("outbound network")

    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    key = _key(engine)
    engine.handle(request("GET", "/v1/models"))
    engine.handle(
        request(
            "POST",
            "/api/generate",
            headers={"authorization": f"Bearer {key}", "content-type": "application/json"},
            body=json.dumps({"model": "internal-router:latest", "prompt": "hi", "system": "router"}).encode(),
        )
    )


def test_refuses_non_loopback():
    with pytest.raises(UnsafeBindError):
        assert_loopback("0.0.0.0")
    with pytest.raises(UnsafeBindError):
        Config(host="0.0.0.0").validate()


def test_foreign_authorization_is_fingerprinted_not_stored(engine):
    foreign = "sk-proj-" + ("b" * 40)
    engine.handle(request("GET", "/v1/models", headers={"authorization": f"Bearer {foreign}"}))
    blob = engine.telemetry.path.read_text(encoding="utf-8")
    assert foreign not in blob
    presented = [event for event in engine.telemetry.read() if event["event"] == "credential.presented"]
    assert presented[-1]["presented_class"] == "openai_project"


def test_aws_siblings_materialize(engine):
    first = engine.handle(request("GET", "/.aws/credentials"))
    assert b"AKIA" in first.body
    assert b"MRGE" not in first.body
    text = first.body.decode()
    secret_line = [line for line in text.splitlines() if line.startswith("aws_secret_access_key")][0]
    secret_value = secret_line.split("=", 1)[1].strip()
    assert len(secret_value) == 40
    listing = engine.handle(request("GET", "/.aws/"))
    text = listing.body.decode()
    assert "credentials" in text and "config" in text
    assert engine.handle(request("GET", "/.aws/")).body == listing.body
    access = first.body.decode().split("aws_access_key_id = ", 1)[1].splitlines()[0]
    attr = attribute(engine.secret, access, ledger=engine.ledger)
    assert attr is not None and attr.lure_id == "aws.access" and attr.session_id == "sess"


def test_ollama_and_models_headers(engine):
    models = engine.handle(request("GET", "/v1/models"))
    headers = dict(models.headers)
    assert headers["x-request-id"].startswith("req_")
    assert headers["x-ratelimit-limit-requests"] == "500"
    names = {item["id"] for item in json.loads(models.body)["data"]}
    assert "finance-embeddings-private" in names
    tags = json.loads(engine.handle(request("GET", "/api/tags")).body)
    assert tags["models"][0]["details"]["format"] == "gguf"

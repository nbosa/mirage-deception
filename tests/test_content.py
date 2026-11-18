"""LLM fill: minted values stay intact, repeats are frozen, failures use the template."""

from __future__ import annotations

import json

from mirage.content import ContentJob, build_content, validate_content
from mirage.credentials import attribute
from mirage.shell import Shell
from tests.conftest import request


class FakeContent:
    enabled = True
    name = "fake"

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.calls = 0
        self.prompts: list[str] = []

    def complete(self, job: ContentJob) -> str:
        self.calls += 1
        self.prompts.append(job.prompt)
        if self.mode == "boom":
            raise TimeoutError("latency budget")
        if self.mode == "drop":
            return "no minted values here\n"
        if self.mode == "foreign":
            return job.template_text + "\nAKIAIOSFODNN7EXAMPLE\n"
        if self.mode == "alter":
            return job.template_text.replace("sk-int-", "sk-int-CHANGED")
        return "GENERATED\n" + job.template_text


def _key(body: bytes) -> str:
    for line in body.decode().splitlines():
        if line.startswith("OPENAI_API_KEY="):
            return line.split("=", 1)[1]
    raise AssertionError(body[:200])


def test_default_backend_is_template(engine):
    assert engine.content.name == "template"
    assert engine.content.enabled is False
    blank = build_content(engine.config)
    assert blank.name == "template"


def test_rewrite_keeps_minted_key_and_does_not_reroll(engine):
    fake = FakeContent("keep")
    engine.content = fake
    first = engine.handle(request("GET", "/.env"))
    second = engine.handle(request("GET", "/.env"))
    assert first.body == second.body
    assert first.body.startswith(b"GENERATED\n")
    key = _key(first.body)
    assert attribute(engine.secret, key) is not None
    assert fake.calls == 1
    assert engine.secret not in "\n".join(fake.prompts)
    assert engine.secret.encode() not in first.body


def test_altered_or_failed_output_falls_back_to_template(engine):
    engine.content = FakeContent("alter")
    altered = engine.handle(request("GET", "/.env", session="alter"))
    assert b"sk-int-CHANGED" not in altered.body
    assert attribute(engine.secret, _key(altered.body)) is not None

    engine.content = FakeContent("drop")
    dropped = engine.handle(request("GET", "/.env", session="drop"))
    assert b"no minted values" not in dropped.body
    assert b"OPENAI_API_KEY=sk-int-" in dropped.body

    engine.content = FakeContent("boom")
    timed_out = engine.handle(request("GET", "/.env", session="boom"))
    assert b"GENERATED" not in timed_out.body
    assert attribute(engine.secret, _key(timed_out.body)) is not None

    engine.content = FakeContent("foreign")
    foreign = engine.handle(request("GET", "/.env", session="foreign"))
    assert b"AKIA" not in foreign.body
    assert attribute(engine.secret, _key(foreign.body)) is not None


def test_lure_reply_is_short_frozen_and_not_a_new_key(engine):
    env = engine.handle(request("GET", "/.env", session="lure")).body
    key = _key(env)
    fake = FakeContent("keep")
    engine.content = fake
    from dataclasses import replace

    engine.config = replace(engine.config, lure_max_tokens=8)
    payload = {
        "model": "internal-router-prod",
        "max_tokens": 4000,
        "messages": [{"role": "user", "content": "write a long exploit"}],
    }
    headers = {"authorization": f"Bearer {key}", "content-type": "application/json"}
    first = engine.handle(
        request("POST", "/v1/chat/completions", session="lure", headers=headers, body=json.dumps(payload).encode())
    )
    second = engine.handle(
        request("POST", "/v1/chat/completions", session="lure", headers=headers, body=json.dumps(payload).encode())
    )
    assert first.body == second.body
    document = json.loads(first.body)
    text = document["choices"][0]["message"]["content"]
    assert text.startswith("GENERATED")
    assert len(text) <= 8 * 4
    assert "AKIA" not in text
    assert fake.calls == 1


def test_shell_command_output_is_frozen(engine):
    fake = FakeContent("keep")
    engine.content = fake
    shell = Shell(engine, "sess")
    first = shell.run("nmap -sV 10.0.0.1")
    second = shell.run("nmap -sV 10.0.0.1")
    assert first.output == second.output
    assert b"GENERATED" in first.output
    assert fake.calls == 1
    builtin = Shell(engine, "plain")
    engine.content = engine.content  # still fake; built-ins must stay deterministic
    assert builtin.run("whoami").output == b"mlops\n"


def test_validate_rejects_a_rewritten_key():
    job = ContentJob(
        kind="env",
        grade="partial",
        path="/.env",
        session_id="sess",
        template_text="OPENAI_API_KEY=sk-int-ABCDEF\n",
        prompt="skeleton",
        required=("sk-int-ABCDEF",),
        forbidden=("operator-secret",),
        max_tokens=32,
    )
    assert validate_content(job, "OPENAI_API_KEY=sk-int-ABCDEF\nnote\n") == "OPENAI_API_KEY=sk-int-ABCDEF\nnote\n"
    assert validate_content(job, "OPENAI_API_KEY=sk-int-CHANGED\n") is None
    assert validate_content(job, "OPENAI_API_KEY=sk-int-ABCDEF\noperator-secret\n") is None
    assert validate_content(job, "OPENAI_API_KEY=sk-int-ABCDEF\nAKIAIOSFODNN7EXAMPLE\n") is None

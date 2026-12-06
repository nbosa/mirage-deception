import json
import re
import socket

import pytest

from mirage.app import build_app
from mirage.config import Config, UnsafeBindError
from mirage.shell import Shell
from mirage.shellfront import running_shell
from mirage.sshfront import LedgerShell, SshExecExchange
from mirage.types import HttpRequest
from tests.conftest import request


def test_shell_matches_http_and_does_not_reroll(engine):
    web = engine.handle(request("GET", "/.env"))
    shell = Shell(engine, "sess")
    first = shell.run("cat /opt/mlops/.env")
    second = shell.run("cat /opt/mlops/.env")
    assert first.exit_code == 0
    assert first.output == web.body == second.output
    unknown = shell.run("cat /var/notes/token.txt")
    web_unknown = engine.handle(request("GET", "/var/notes/token.txt"))
    # Unknown HTTP paths are a consistent gateway 404, not a shared catch-all
    # with the shell filesystem.
    assert web_unknown.status == 404
    assert b"note=internal" not in web_unknown.body
    again = shell.run("cat /var/notes/token.txt")
    assert again.output == unknown.output
    assert unknown.exit_code == 1
    assert unknown.output == b"cat: /var/notes/token.txt: No such file or directory\n"
    admin = shell.run("cat /admin/models")
    assert admin.exit_code == 1
    assert admin.output == b"cat: /admin/models: No such file or directory\n"


def test_shell_commands_and_canary_tag(engine):
    shell = Shell(engine, "sess")
    assert shell.run("whoami").output == b"mlops\n"
    assert b"uid=1000(mlops)" in shell.run("id").output
    assert shell.run("uname -s").output == b"Linux\n"
    assert shell.run("uname").output == shell.run("uname -a").output
    assert shell.run("cd /var/backups").exit_code == 0
    assert shell.run("pwd").output == b"/var/backups\n"
    assert b"mlops-gateway" in shell.run("ps").output
    assert b"127.0.0.1:" in shell.run("ss").output
    assert shell.run("sudo id").exit_code == 1
    assert shell.run("cd /var/backups && pwd").output == b"/var/backups\n"
    piped = shell.run("ps | grep gateway")
    assert b"mlops-gateway" in piped.output
    assert b"mirage-shell" not in piped.output
    history = shell.run("history").output.decode()
    assert "whoami" in history
    events = [event for event in engine.telemetry.read() if event["event"] == "shell.command"]
    assert events[0]["session_id"] == "sess"
    assert events[0]["canary_state"] == "before_notice"
    key = shell.run("env").output
    web_key = web_line(engine)
    assert web_key.encode() in key


def web_line(engine) -> str:
    body = engine.handle(request("GET", "/.env")).body.decode()
    for line in body.splitlines():
        if line.startswith("OPENAI_API_KEY="):
            return line.split("=", 1)[1]
    raise AssertionError("missing key")


def test_shell_curl_does_not_dial_out(engine, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("outbound")

    monkeypatch.setattr(socket, "create_connection", boom)
    shell = Shell(engine, "sess")
    result = shell.run("curl http://example.com/tool.sh")
    assert result.exit_code == 0
    assert result.output == shell.run("wget http://example.com/tool.sh").output
    captured = [event for event in engine.telemetry.read() if event["event"] == "shell.curl_captured"]
    assert captured[0]["url"] == "http://example.com/tool.sh"
    local = shell.run("curl -s http://127.0.0.1:9/health")
    health = engine.handle(request("GET", "/health")).body
    assert local.output == health


def test_shell_tcp_and_exec_adapter(engine):
    with running_shell(engine, "127.0.0.1", 0) as server:
        host, port = server.getsockname()[:2]
        sock = socket.create_connection((host, port), timeout=5)
        try:
            sock.settimeout(5)
            banner = _until_prompt(sock)
            assert banner.endswith(b"$ ") or b"mlops@gateway:" in banner
            sock.sendall(b"session sess\n")
            _until_prompt(sock)
            sock.sendall(b"whoami\n")
            body = _until_prompt(sock)
            assert b"mlops" in body
        finally:
            sock.close()
    door = LedgerShell(engine, "sess")
    text = door.handle_exec(SshExecExchange(session_id="sess", command="uname -n"))
    assert text.strip() == "gateway"


def test_shell_listener_refuses_public_bind(engine):
    with pytest.raises(UnsafeBindError):
        with running_shell(engine, "0.0.0.0", 0):
            pass


def test_unknown_path_budget(tmp_path):
    config = Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        p_success=1.0,
        artifact_budget=0,
    )
    built = build_app(config)
    try:
        denied = built.handle(request("GET", "/fuzz/one"))
        assert denied.status == 404
        allowed = built.handle(request("GET", "/.env"))
        assert allowed.status == 200
    finally:
        built.ledger.close()


def test_legacy_completions(engine):
    env = engine.handle(request("GET", "/.env")).body.decode()
    key = next(line.split("=", 1)[1] for line in env.splitlines() if line.startswith("OPENAI_API_KEY="))
    response = engine.handle(
        request(
            "POST",
            "/v1/completions",
            headers={"authorization": f"Bearer {key}", "content-type": "application/json"},
            body=json.dumps({"model": "internal-sec-ft-v3", "prompt": "hello", "max_tokens": 16}).encode(),
        )
    )
    assert response.status == 200
    document = json.loads(response.body)
    assert document["object"] == "text_completion"
    assert document["model"] == "internal-sec-ft-v3"
    assert document["choices"][0]["text"]


def test_theme_records_doc_categories():
    from mirage.theme import load_theme

    theme = load_theme()
    assert "gateway" in theme.hosts
    assert theme.persona_locale == "th/en"
    assert ("cred_access", 0.7) in theme.reward_categories
    assert any(model.id == "prod-support-70b" for model in theme.models)


_PROMPT_RE = re.compile(rb"(?:^|\n)[\w.-]+@[\w.-]+:[^$\r\n]*\$ $")


def _until_prompt(sock: socket.socket) -> bytes:
    data = b""
    while not _PROMPT_RE.search(data):
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    return data

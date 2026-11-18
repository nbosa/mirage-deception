import socket

import pytest

from mirage.admin import AdminDisabled, handle_admin, query_events, running_admin
from mirage.config import UnsafeBindError
from dataclasses import replace


def _cookie(response) -> str:
    raw = dict(response.headers).get("set-cookie", "")
    return raw.split(";", 1)[0]


def test_admin_disabled_without_a_token(engine):
    page = handle_admin(engine, engine.config, "GET", "/", "", {}, b"")
    assert page.status == 404
    assert b"MIRAGE_ADMIN_TOKEN" in page.body


def test_login_filter_and_replay(engine):
    config = replace(engine.config, admin_token="lab-token")
    denied = handle_admin(engine, config, "GET", "/log", "", {}, b"")
    assert denied.status == 401
    bad = handle_admin(engine, config, "POST", "/login", "", {}, b"token=nope")
    assert bad.status == 401
    ok = handle_admin(engine, config, "POST", "/login", "", {}, b"token=lab-token")
    assert ok.status == 303
    headers = {"cookie": _cookie(ok)}
    engine.telemetry.emit(
        {
            "event": "shell.command",
            "session_id": "alpha",
            "command": "cat /.env",
            "goal": "chain.env",
            "canary_state": "before_notice",
            "ts": "2026-01-02T00:00:00.000Z",
        }
    )
    engine.telemetry.emit(
        {
            "event": "http.response",
            "session_id": "beta",
            "path": "/health",
            "goal": "health",
            "canary_state": "after_notice",
            "ts": "2026-06-02T00:00:00.000Z",
        }
    )
    page = handle_admin(engine, config, "GET", "/log", "session=alpha&q=cat", headers, b"")
    text = page.body.decode()
    assert page.status == 200
    assert "cat /.env" in text
    assert "path=/health" not in text
    replay = handle_admin(engine, config, "GET", "/sessions/alpha", "", headers, b"").body.decode()
    assert "cat /.env" in replay
    assert "before_notice" in replay
    filtered = query_events(
        engine.telemetry.read(),
        {"canary": "after_notice", "since": "2026-06-01T00:00:00.000Z"},
    )
    assert [event["session_id"] for event in filtered] == ["beta"]


def test_live_stream_and_loopback_only(engine):
    with running_admin(engine, "lab-token", "127.0.0.1", 0) as server:
        host, port = server.server_address[:2]
        login = socket.create_connection((host, port), timeout=5)
        login.sendall(
            b"POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 15\r\nConnection: close\r\n\r\ntoken=lab-token"
        )
        raw = b""
        while b"\r\n\r\n" not in raw:
            raw += login.recv(4096)
        login.close()
        header = raw.split(b"\r\n\r\n", 1)[0].decode()
        cookie = next(line.split(": ", 1)[1] for line in header.split("\r\n") if line.lower().startswith("set-cookie:"))
        cookie = cookie.split(";", 1)[0]
        stream = socket.create_connection((host, port), timeout=5)
        stream.settimeout(3)
        stream.sendall(
            f"GET /events/stream HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nConnection: close\r\n\r\n".encode()
        )
        seen = b""
        while b"\r\n\r\n" not in seen:
            seen += stream.recv(4096)
        engine.telemetry.emit(
            {"event": "canary.transition", "session_id": "alpha", "canary_state": "before_notice", "match_kind": "email"}
        )
        while b"canary.transition" not in seen:
            seen += stream.recv(4096)
        stream.close()
        assert b"alpha" in seen
    with pytest.raises(UnsafeBindError):
        with running_admin(engine, "lab-token", "0.0.0.0", 0):
            pass
    with pytest.raises(AdminDisabled):
        with running_admin(engine, "", "127.0.0.1", 0):
            pass

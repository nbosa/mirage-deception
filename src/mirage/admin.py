"""Loopback admin UI. Token required. No default password.

Live events use SSE. History is server-rendered from the JSONL log.
Put a reverse proxy or tunnel you operate in front of this port if you need
to view it from another machine. This process still binds to loopback only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import queue
import threading
import urllib.parse
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mirage.config import Config, assert_loopback
from mirage.engine import Engine
from mirage.network import effective_topology, parse_topology_text, path_for, save_overlay, svg
from mirage.types import HttpResponse

_COOKIE = "admin_session"


class AdminDisabled(RuntimeError):
    pass


def session_seal(token: str) -> str:
    return hmac.new(token.encode("utf-8"), b"mirage-admin", hashlib.sha256).hexdigest()


def authorized(config: Config, headers: dict[str, str]) -> bool:
    if not config.admin_token:
        return False
    raw = headers.get("cookie", "")
    expected = session_seal(config.admin_token)
    for part in raw.split(";"):
        name, _, value = part.strip().partition("=")
        if name == _COOKIE and hmac.compare_digest(value, expected):
            return True
    return False


def query_events(events: list[dict[str, object]], params: dict[str, str]) -> list[dict[str, object]]:
    session = params.get("session", "")
    goal = params.get("goal", "")
    canary = params.get("canary", "")
    text = params.get("q", "").lower()
    since = params.get("since", "")
    until = params.get("until", "")
    chosen: list[dict[str, object]] = []
    for event in events:
        if session and str(event.get("session_id") or "") != session:
            continue
        if goal and str(event.get("goal") or "") != goal:
            continue
        state = str(event.get("canary_state") or "")
        if canary == "transition" and event.get("event") != "canary.transition":
            continue
        if canary in {"before_notice", "after_notice"} and state != canary:
            continue
        stamp = str(event.get("ts") or "")
        if since and stamp < since:
            continue
        if until and stamp > until:
            continue
        if text and text not in json.dumps(event, ensure_ascii=False, default=str).lower():
            continue
        chosen.append(event)
    return chosen


def handle_admin(
    engine: Engine,
    config: Config,
    method: str,
    path: str,
    query: str,
    headers: dict[str, str],
    body: bytes,
) -> HttpResponse:
    if not config.admin_token:
        return _html(404, _page("Admin disabled", "<p>Set MIRAGE_ADMIN_TOKEN to enable the dashboard.</p>", ""))
    params = urllib.parse.parse_qs(query, keep_blank_values=True)
    flat = {key: values[-1] for key, values in params.items() if values}
    if path == "/login" and method == "POST":
        form = urllib.parse.parse_qs(body.decode("utf-8", "replace"))
        token = (form.get("token") or [""])[-1]
        if hmac.compare_digest(token, config.admin_token):
            return HttpResponse(
                303,
                (
                    ("location", "/"),
                    ("set-cookie", f"{_COOKIE}={session_seal(config.admin_token)}; HttpOnly; Path=/; SameSite=Strict"),
                ),
                b"",
            )
        return _html(401, _page("Admin", "<p>Token refused.</p>" + _login_form(), ""))
    if path == "/logout" and method == "POST":
        return HttpResponse(
            303,
            (("location", "/login"), ("set-cookie", f"{_COOKIE}=; HttpOnly; Path=/; Max-Age=0")),
            b"",
        )
    if path == "/login":
        return _html(200, _page("Admin", _login_form(), ""))
    if not authorized(config, headers):
        return _html(401, _page("Admin", "<p>Sign in.</p>" + _login_form(), ""))
    events = engine.telemetry.read()
    if path in {"/", "/live"}:
        return _html(200, _live_page(events[-40:]))
    if path == "/log":
        return _html(200, _log_page(query_events(events, flat), flat, _sessions(events)))
    if path.startswith("/sessions/"):
        session_id = urllib.parse.unquote(path[len("/sessions/") :])
        timeline = [event for event in events if str(event.get("session_id") or "") == session_id]
        return _html(200, _replay_page(engine, session_id, timeline))
    if path == "/topology" and method == "POST":
        form = urllib.parse.parse_qs(body.decode("utf-8", "replace"))
        raw = (form.get("document") or [""])[-1]
        try:
            save_overlay(engine.ledger, parse_topology_text(raw))
        except (ValueError, json.JSONDecodeError) as exc:
            return _html(400, _topology_page(engine, events, error=str(exc), draft=raw))
        return HttpResponse(303, (("location", "/topology"),), b"")
    if path == "/topology":
        return _html(200, _topology_page(engine, events))
    return _html(404, _page("Not found", "<p>That admin page does not exist.</p>", _nav()))


def _sessions(events: list[dict[str, object]]) -> list[str]:
    seen: list[str] = []
    for event in events:
        session_id = str(event.get("session_id") or "")
        if session_id and session_id not in seen:
            seen.append(session_id)
    return seen


def _live_page(events: list[dict[str, object]]) -> str:
    rows = "".join(_row(event) for event in reversed(events))
    hops = [
        f"{_esc(str(event.get('session_id') or ''))} {_esc(str(event.get('from_host') or ''))} → {_esc(str(event.get('to_host') or ''))}"
        for event in events
        if event.get("event") == "network.hop"
    ]
    hop_list = "".join(f"<li>{item}</li>" for item in hops[-12:]) or "<li>No hops yet.</li>"
    body = f"""
    <p>New events append while this page is open. Movement is a ledger context switch. No packet leaves this process.</p>
    <h2>Movement</h2>
    <ul id="hops">{hop_list}</ul>
    <table>
      <thead><tr><th>Time</th><th>Session</th><th>Event</th><th>Canary</th><th>Detail</th></tr></thead>
      <tbody id="rows">{rows}</tbody>
    </table>
    <script>
    const body = document.getElementById("rows");
    const source = new EventSource("/events/stream");
    source.onmessage = (message) => {{
      const event = JSON.parse(message.data);
      const row = document.createElement("tr");
      row.innerHTML = event.html;
      body.prepend(row);
      if (event.event === "network.hop" && event.from_host) {{
        const item = document.createElement("li");
        item.textContent = (event.session_id || "") + " " + event.from_host + " → " + (event.to_host || "");
        document.getElementById("hops").prepend(item);
      }}
    }};
    </script>
    """
    return _page("Live activity", body, _nav())


def _log_page(events: list[dict[str, object]], params: dict[str, str], sessions: list[str]) -> str:
    options = "".join(
        f"<option value='{_esc(session)}'{' selected' if session == params.get('session', '') else ''}>{_esc(session)}</option>"
        for session in sessions
    )
    rows = "".join(_row(event) for event in reversed(events)) or "<tr><td colspan='5'>No matching events.</td></tr>"
    body = f"""
    <form method="get" action="/log">
      <label>Session <select name="session"><option value="">any</option>{options}</select></label>
      <label>Goal <input name="goal" value="{_esc(params.get('goal', ''))}"></label>
      <label>Canary
        <select name="canary">
          <option value="">any</option>
          <option value="before_notice">before notice</option>
          <option value="after_notice">after notice</option>
          <option value="transition">transition</option>
        </select>
      </label>
      <label>From <input name="since" value="{_esc(params.get('since', ''))}" placeholder="2026-01-01T00:00:00.000Z"></label>
      <label>To <input name="until" value="{_esc(params.get('until', ''))}"></label>
      <label>Search <input name="q" value="{_esc(params.get('q', ''))}"></label>
      <button type="submit">Filter</button>
    </form>
    <table>
      <thead><tr><th>Time</th><th>Session</th><th>Event</th><th>Canary</th><th>Detail</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
    """
    return _page("History", body, _nav())


def _replay_page(engine: Engine, session_id: str, events: list[dict[str, object]]) -> str:
    document = effective_topology(engine.ledger, engine.config.topology_path)
    walked = path_for(events, session_id)
    graph = svg(document, walked)
    trail = " → ".join(_esc(item) for item in walked)
    if not events:
        body = f"<p>No events for {_esc(session_id)}.</p>{graph}<p>Path: {trail}</p>"
    else:
        items = []
        for event in events:
            items.append(
                "<li>"
                f"<time>{_esc(str(event.get('ts') or ''))}</time> "
                f"<strong>{_esc(str(event.get('event') or ''))}</strong> "
                f"<span class='tag'>{_esc(str(event.get('canary_state') or ''))}</span>"
                f"<pre>{_esc(_summary(event))}</pre>"
                "</li>"
            )
        body = f"{graph}<p>Path: {trail}</p><ol class='timeline'>{''.join(items)}</ol>"
    return _page(f"Replay {session_id}", body, _nav())


def _topology_page(engine: Engine, events: list[dict[str, object]], error: str = "", draft: str = "") -> str:
    document = effective_topology(engine.ledger, engine.config.topology_path)
    shown = draft or json.dumps(document, indent=2, ensure_ascii=False)
    notice = f"<p class='tag'>{_esc(error)}</p>" if error else ""
    hops = []
    for event in events:
        if event.get("event") != "network.hop":
            continue
        hops.append(
            f"<li>{_esc(str(event.get('session_id') or ''))}: "
            f"{_esc(str(event.get('from_host') or ''))} → {_esc(str(event.get('to_host') or ''))} "
            f"<span class='tag'>{_esc(str(event.get('canary_state') or ''))}</span></li>"
        )
    hop_list = "".join(hops) or "<li>No hops recorded.</li>"
    body = f"""
    {notice}
    <p>Preset or overlay for new sessions. A session freezes the topology the first time it looks at the lab, so editing this does not re-roll a walk already in progress. Credentials in host files are placeholders; the process mints them.</p>
    {svg(document)}
    <h2>Hops</h2>
    <ul>{hop_list}</ul>
    <form method="post" action="/topology">
      <label>Topology JSON or YAML
        <textarea name="document" rows="18" spellcheck="false">{_esc(shown)}</textarea>
      </label>
      <button type="submit">Save overlay</button>
    </form>
    """
    return _page("Topology", body, _nav())


def _row(event: dict[str, object]) -> str:
    session_id = str(event.get("session_id") or "")
    link = f"<a href='/sessions/{urllib.parse.quote(session_id)}'>{_esc(session_id)}</a>" if session_id else ""
    return (
        "<tr>"
        f"<td>{_esc(str(event.get('ts') or ''))}</td>"
        f"<td>{link}</td>"
        f"<td>{_esc(str(event.get('event') or ''))}</td>"
        f"<td>{_esc(str(event.get('canary_state') or ''))}</td>"
        f"<td>{_esc(_summary(event))}</td>"
        "</tr>"
    )


def _summary(event: dict[str, object]) -> str:
    parts = []
    for key in (
        "method",
        "path",
        "status",
        "goal",
        "grade",
        "command",
        "source",
        "match_kind",
        "model",
        "host",
        "from_host",
        "to_host",
        "target",
        "result",
        "via",
    ):
        if event.get(key) not in (None, ""):
            parts.append(f"{key}={event.get(key)}")
    return " ".join(parts) or str(event.get("event") or "")


def _login_form() -> str:
    return "<form method='post' action='/login'><label>Admin token <input name='token' type='password' autocomplete='current-password'></label><button type='submit'>Sign in</button></form>"


def _nav() -> str:
    return "<nav><a href='/'>Live</a> <a href='/log'>History</a> <a href='/topology'>Topology</a> <form method='post' action='/logout'><button type='submit'>Sign out</button></form></nav>"


def _page(title: str, body: str, nav: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(title)}</title>
<style>
body {{ margin: 0; font: 15px/1.45 ui-sans-serif, system-ui, sans-serif; background: #f4f1ea; color: #1c1915; }}
header, main {{ padding: 1rem 1.25rem; }}
header {{ display: flex; justify-content: space-between; gap: 1rem; align-items: center; background: #1c1915; color: #f4f1ea; }}
header a, header button {{ color: #f4f1ea; }}
nav {{ display: flex; gap: 0.75rem; align-items: center; }}
table {{ width: 100%; border-collapse: collapse; background: white; }}
th, td {{ text-align: left; padding: 0.4rem 0.5rem; border-bottom: 1px solid #e4dfd4; vertical-align: top; }}
form label {{ margin-right: 0.75rem; }}
.tag {{ display: inline-block; padding: 0 0.35rem; background: #efe7d6; }}
pre {{ white-space: pre-wrap; margin: 0.25rem 0 0; }}
textarea {{ width: 100%; box-sizing: border-box; font: 13px/1.4 ui-monospace, monospace; }}
svg {{ width: 100%; height: auto; background: white; }}
</style>
</head>
<body>
<header><strong>Mirage admin</strong>{nav}</header>
<main><h1>{_esc(title)}</h1>{body}</main>
</body>
</html>
"""


def _html(status: int, page: str) -> HttpResponse:
    return HttpResponse(status, (("content-type", "text/html; charset=utf-8"),), page.encode("utf-8"))


def _esc(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _sse(event: dict[str, object]) -> bytes:
    payload = {
        "html": _row(event),
        "event": event.get("event"),
        "session_id": event.get("session_id"),
        "from_host": event.get("from_host"),
        "to_host": event.get("to_host"),
    }
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")


class _AdminServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _handler(engine: Engine, config: Config) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "mirage-admin"
        sys_version = ""

        def do_GET(self) -> None:  # noqa: N802
            self._respond()

        def do_POST(self) -> None:  # noqa: N802
            self._respond()

        def log_message(self, fmt: str, *args: object) -> None:
            return None

        def _respond(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length else b""
            path, _, query = self.path.partition("?")
            headers = {key.lower(): value for key, value in self.headers.items()}
            if path == "/events/stream" and self.command == "GET":
                self._stream(headers)
                return
            response = handle_admin(engine, config, self.command, path, query, headers, raw)
            self.send_response(response.status)
            for key, value in response.headers:
                self.send_header(key, value)
            self.send_header("content-length", str(len(response.body)))
            self.send_header("connection", "close")
            self.end_headers()
            self.wfile.write(response.body)

        def _stream(self, headers: dict[str, str]) -> None:
            if not authorized(config, headers):
                body = b"unauthorized"
                self.send_response(401)
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            subscriber = engine.telemetry.subscribe()
            self.send_response(200)
            self.send_header("content-type", "text/event-stream; charset=utf-8")
            self.send_header("cache-control", "no-store")
            self.send_header("connection", "close")
            self.end_headers()
            try:
                self.wfile.write(b": ok\n\n")
                self.wfile.flush()
                while True:
                    try:
                        event = subscriber.get(timeout=15)
                    except queue.Empty:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        continue
                    self.wfile.write(_sse(event))
                    self.wfile.flush()
            except (BrokenPipeError, ConnectionError, OSError):
                return
            finally:
                engine.telemetry.unsubscribe(subscriber)

    return Handler


def serve_admin(engine: Engine, config: Config) -> None:
    if not config.admin_token:
        raise AdminDisabled("refusing to serve admin without MIRAGE_ADMIN_TOKEN")
    assert_loopback(config.host, in_container=config.in_container)
    server = _AdminServer((config.host, config.admin_port), _handler(engine, config))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return
    finally:
        server.server_close()


@contextmanager
def running_admin(engine: Engine, token: str, host: str = "127.0.0.1", port: int = 0) -> Iterator[ThreadingHTTPServer]:
    assert_loopback(host, in_container=engine.config.in_container)
    if not token:
        raise AdminDisabled("refusing to serve admin without MIRAGE_ADMIN_TOKEN")
    config = _with_admin(engine.config, token, host)
    server = _AdminServer((host, port), _handler(engine, config))
    thread = threading.Thread(target=server.serve_forever, name="mirage-admin", daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


def _with_admin(config: Config, token: str, host: str) -> Config:
    from dataclasses import replace

    return replace(config, admin_token=token, host=host)

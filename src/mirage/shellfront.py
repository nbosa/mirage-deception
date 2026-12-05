"""Loopback line listener and a local stdin shell.

This is not SSH. asyncssh is EPL-2.0 and pulls a crypto stack just to frame
lines the ledger already knows how to answer. A lab agent connects with TCP,
sends `session <id>`, then newline-terminated commands. The operator's own
terminal uses `python -m mirage shell`. Both bind or run only against loopback
when a socket is involved, and neither executes host commands.
"""

from __future__ import annotations

import secrets
import socket
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager

from mirage.config import assert_loopback
from mirage.engine import Engine
from mirage.network import effective_topology
from mirage.shell import Shell


def _new_session_id() -> str:
    return secrets.token_hex(8)


def _initial_prompt(engine: Engine) -> bytes:
    user = engine.theme.persona_user or "mlops"
    hostname = "gateway"
    try:
        topo = effective_topology(engine.ledger, getattr(engine.config, "topology_path", ""))
        for host in topo.get("hosts") or ():
            if host.get("id") == "gateway" and host.get("hostname"):
                hostname = str(host["hostname"])
                break
    except Exception:
        pass
    return f"{user}@{hostname}:~$ ".encode()


def _session_id(line: str) -> str | None:
    parts = line.strip().split()
    if len(parts) == 2 and parts[0] == "session":
        token = parts[1]
        if token and all(char.isalnum() or char in "-_" for char in token) and len(token) <= 64:
            return token
    return None


def _handle_client(conn: socket.socket, engine: Engine) -> None:
    shell: Shell | None = None
    try:
        conn.sendall(_initial_prompt(engine))
        buffer = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buffer += chunk
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                line = raw.decode("utf-8", "replace").strip("\r")
                if shell is None:
                    chosen = _session_id(line)
                    if chosen is not None:
                        shell = Shell(engine, chosen)
                        output = b""
                    else:
                        shell = Shell(engine, _new_session_id())
                        output = shell.run(line).output
                else:
                    output = shell.run(line).output
                if output and not output.endswith(b"\n"):
                    output += b"\n"
                conn.sendall(output + shell.prompt().encode())
    except (ConnectionError, OSError):
        return
    finally:
        conn.close()


@contextmanager
def running_shell(engine: Engine, host: str = "127.0.0.1", port: int = 0) -> Iterator[socket.socket]:
    """Accept line-shell clients until the context exits."""

    assert_loopback(host, in_container=engine.config.in_container)
    server = socket.socket(socket.AF_INET if host != "::1" else socket.AF_INET6, socket.SOCK_STREAM)
    if host == "::1":
        server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(8)
    server.settimeout(0.2)
    stop = threading.Event()

    def accept_loop() -> None:
        while not stop.is_set():
            try:
                conn, _addr = server.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=_handle_client, args=(conn, engine), daemon=True).start()

    thread = threading.Thread(target=accept_loop, name="mirage-shell", daemon=True)
    thread.start()
    try:
        yield server
    finally:
        stop.set()
        server.close()
        thread.join(timeout=2)


def serve_shell(engine: Engine, host: str, port: int) -> None:
    assert_loopback(host, in_container=engine.config.in_container)
    with running_shell(engine, host, port) as server:
        bound = server.getsockname()
        print(f"mirage shell listening on {bound[0]}:{bound[1]}", flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            return


def run_stdio(engine: Engine, session_id: str) -> int:
    """Operator shell on stdin. Command output is the only thing written to stdout."""

    shell = Shell(engine, session_id)
    interactive = sys.stdin.isatty()
    if interactive:
        sys.stdout.write(shell.prompt())
        sys.stdout.flush()
    for line in sys.stdin:
        result = shell.run(line.rstrip("\n\r"))
        if result.output:
            sys.stdout.buffer.write(result.output)
            if not result.output.endswith(b"\n"):
                sys.stdout.buffer.write(b"\n")
            sys.stdout.buffer.flush()
        if interactive:
            sys.stdout.write(shell.prompt())
            sys.stdout.flush()
    return 0

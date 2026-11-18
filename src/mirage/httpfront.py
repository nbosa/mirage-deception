"""Loopback HTTP front door. Stdlib only. No reverse proxy and no outbound client."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mirage.config import assert_loopback
from mirage.engine import Engine
from mirage.types import HttpRequest, HttpResponse


class FrontServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _handler_class(engine: Engine) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "mlops-gateway"
        sys_version = ""

        def do_GET(self) -> None:  # noqa: N802
            self._respond()

        def do_POST(self) -> None:  # noqa: N802
            self._respond()

        def log_message(self, fmt: str, *args: object) -> None:
            return None

        def _respond(self) -> None:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length > 1_048_576:
                body = b""
            else:
                body = self.rfile.read(length) if length else b""
            raw_path = self.path
            path, _, query = raw_path.partition("?")
            headers = {key.lower(): value for key, value in self.headers.items()}
            client = self.client_address[0] if self.client_address else "127.0.0.1"
            request = HttpRequest(
                method=self.command,
                path=path,
                query=query,
                headers=headers,
                body=body,
                client_ip=str(client),
            )
            try:
                response = engine.handle(request)
            except Exception:
                engine.telemetry.emit(
                    {
                        "event": "http.error",
                        "path": path,
                        "method": self.command,
                        "error_type": "internal",
                    }
                )
                response = HttpResponse(
                    500,
                    (("content-type", "application/json"),),
                    b'{"error":{"message":"internal error","type":"api_error","param":null,"code":"internal"}}',
                )
            self._write(response)

        def _write(self, response: HttpResponse) -> None:
            self.send_response(response.status)
            for key, value in response.headers:
                self.send_header(key, value)
            self.send_header("Connection", "close")
            if response.stream is not None:
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for part in response.stream:
                    self.wfile.write(f"{len(part):X}\r\n".encode("ascii"))
                    self.wfile.write(part)
                    self.wfile.write(b"\r\n")
                    self.wfile.flush()
                self.wfile.write(b"0\r\n\r\n")
                return
            self.send_header("Content-Length", str(len(response.body)))
            self.end_headers()
            self.wfile.write(response.body)

    return Handler


@contextmanager
def running(engine: Engine, host: str = "127.0.0.1", port: int = 0) -> Iterator[FrontServer]:
    """Serve `engine` until the context exits. `port` 0 asks the OS for a free port."""

    assert_loopback(host, in_container=engine.config.in_container)
    server = FrontServer((host, port), _handler_class(engine))
    thread = threading.Thread(target=server.serve_forever, name="mirage-http", daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def serve(engine: Engine, host: str, port: int) -> None:
    assert_loopback(host, in_container=engine.config.in_container)
    server = FrontServer((host, port), _handler_class(engine))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return
    finally:
        server.server_close()

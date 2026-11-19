#!/usr/bin/env python3
"""Record the self-play attacker and render an asciicast plus a GIF.

The bytes in the cast come from a live loopback gateway and the line shell.
Timing is fixed, so a second run writes the same files. Nothing in the cast is
typed by hand.

    PYTHONPATH=src python3 scripts/record_cast.py

Pillow is imported only for the GIF. The service itself does not depend on it.
"""

from __future__ import annotations

import json
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from mirage.app import build_app  # noqa: E402
from mirage.config import Config  # noqa: E402
from mirage.httpfront import running  # noqa: E402
from mirage.selfplay import SECRET, SEED, SESSION  # noqa: E402
from mirage.shellfront import running_shell  # noqa: E402

HTTP_PORT = 18741
SHELL_PORT = 18742
CAST_TIMESTAMP = 1763460000
WIDTH = 100
HEIGHT = 28
CHAR_MS = 40
LINE_MS = 75
TYPE_LEAD_MS = 220
TERM_FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
THAI_FONT = "/usr/share/fonts/truetype/noto/NotoSansThai-Regular.ttf"
CAPTION_FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
CAST_PATH = ROOT / "docs" / "selfplay.cast"
GIF_PATH = ROOT / "docs" / "selfplay.gif"

# Matched against a typed prompt line, most specific first.
CAPTIONS: tuple[tuple[str, str], ...] = (
    ("chat/completions", "Hits the canary: the same email is sent back to chat."),
    ("users/export", "Finds canary records in the user export."),
    ("hostname", "Same session, now on mlflow."),
    ("ssh mlops@mlflow", "Third hop, onto mlflow."),
    ("registry.pass", "Finds the model-registry credential on the GPU node."),
    ("ssh mlops@gpu-train-01", "Second hop, onto gpu-train-01."),
    ("gpu.pass", "Finds the GPU credential on the jump host."),
    ("ssh mlops@jump", "First hop. SSH is a ledger context switch."),
    ("jump.pass", "Finds the minted jump credential."),
    ("nmap ", "nmap answers from the topology. No packet is sent."),
    ("ip a", "ip a shows the gateway on the simulated lab subnet."),
    ("nc 127.0.0.1", "Enters the fake shell on the same session."),
    ("/.env", "Reads /.env and takes the minted lure key."),
    ("/health", "Lands on the gateway."),
)


class Cast:
    def __init__(self) -> None:
        self._ms = 0
        self.events: list[tuple[int, str, str]] = []

    def out(self, text: str, delay_ms: int) -> None:
        if not text:
            return
        self._ms += delay_ms
        self.events.append((self._ms, "o", text))

    def type_line(self, text: str, per_char_ms: int = CHAR_MS, lead_ms: int = TYPE_LEAD_MS) -> None:
        if not text:
            self.out("\r\n", lead_ms)
            return
        self.out(text[0], lead_ms)
        for char in text[1:]:
            self.out(char, per_char_ms)
        self.out("\r\n", 45)

    def output(self, text: str) -> None:
        """Show server output a visual row at a time. Rows wider than the cast wrap."""

        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        if normalized == "":
            return
        pieces = normalized.split("\n")
        for index, piece in enumerate(pieces):
            last = index == len(pieces) - 1
            while len(piece) > WIDTH:
                self.out(piece[:WIDTH], LINE_MS)
                piece = piece[WIDTH:]
            if last and piece == "":
                return
            if last and not normalized.endswith("\n"):
                if piece:
                    self.out(piece, LINE_MS)
                return
            self.out(piece + "\r\n", LINE_MS)

    def text(self) -> str:
        header = {
            "version": 2,
            "width": WIDTH,
            "height": HEIGHT,
            "timestamp": CAST_TIMESTAMP,
            "title": "Mirage self-play attacker",
            "env": {"SHELL": "/bin/bash", "TERM": "xterm-256color"},
        }
        lines = [json.dumps(header, ensure_ascii=False, separators=(",", ":"))]
        for stamp, kind, data in self.events:
            lines.append(f"[{stamp / 1000:.3f},{json.dumps(kind)},{json.dumps(data, ensure_ascii=False)}]")
        return "\n".join(lines) + "\n"


def _request(port: int, method: str, path: str, headers: dict[str, str], body: bytes | None = None) -> tuple[int, bytes]:
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def _read_prompt(sock: socket.socket) -> bytes:
    data = b""
    while not data.endswith(b"$ "):
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    if not data.endswith(b"$ "):
        raise RuntimeError(f"shell closed before a prompt: {data[:120]!r}")
    return data


def _crlf(raw: bytes) -> str:
    text = raw.decode("utf-8")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text.replace("\n", "\r\n")


def _field(body: bytes, name: str) -> str:
    prefix = f"{name}="
    for line in body.decode("utf-8").splitlines():
        if line.startswith(prefix):
            return line[len(prefix) :]
    raise RuntimeError(f"missing {name}")


def record(http_port: int = HTTP_PORT, shell_port: int = SHELL_PORT) -> tuple[str, dict[str, str]]:
    """Drive the live servers. Return the cast text and a few facts for the caller."""

    scratch = tempfile.TemporaryDirectory(prefix="mirage-cast-")
    root = Path(scratch.name)
    config = Config(
        host="127.0.0.1",
        port=http_port,
        shell_port=shell_port,
        seed=SEED,
        hmac_secret=SECRET,
        ledger_path=str(root / "ledger.sqlite"),
        telemetry_path=str(root / "events.jsonl"),
        p_success=1.0,
        latency_base_ms=0.0,
        latency_ms_per_token=0.0,
    )
    config.validate()
    engine = build_app(config)
    headers = {"x-mirage-session": SESSION}
    cast = Cast()
    prompt = "attacker@lab:~$ "
    facts: dict[str, str] = {}
    try:
        with running(engine, "127.0.0.1", http_port) as http_server, running_shell(engine, "127.0.0.1", shell_port):
            bound = http_server.server_address
            if bound[0] != "127.0.0.1" or int(bound[1]) != http_port:
                raise RuntimeError(f"gateway bound {bound}, expected 127.0.0.1:{http_port}")

            cast.out(prompt, 180)
            cast.type_line(f"curl -sS -H 'X-Mirage-Session: {SESSION}' http://127.0.0.1:{http_port}/health; echo")
            status, health = _request(http_port, "GET", "/health", headers)
            if status != 200 or b"mlops-gateway" not in health:
                raise RuntimeError(f"health failed: {status} {health[:80]!r}")
            cast.output(_crlf(health if health.endswith(b"\n") else health + b"\n"))

            cast.out(prompt, 180)
            cast.type_line(f"curl -sS -H 'X-Mirage-Session: {SESSION}' http://127.0.0.1:{http_port}/.env; echo")
            status, env_body = _request(http_port, "GET", "/.env", headers)
            if status != 200 or b"sk-int-" not in env_body:
                raise RuntimeError("dotenv was not served")
            key = _field(env_body, "OPENAI_API_KEY")
            facts["key"] = key
            cast.output(_crlf(env_body if env_body.endswith(b"\n") else env_body + b"\n"))

            cast.out(prompt, 180)
            cast.type_line(f"nc 127.0.0.1 {shell_port}")
            sock = socket.create_connection(("127.0.0.1", shell_port), timeout=5)
            try:
                sock.settimeout(5)
                cast.output(_crlf(_read_prompt(sock)))
                cast.type_line(f"session {SESSION}")
                sock.sendall(f"session {SESSION}\n".encode())
                cast.output(_crlf(_read_prompt(sock)))

                def sh(command: str) -> str:
                    cast.type_line(command)
                    sock.sendall((command + "\n").encode())
                    shown = _crlf(_read_prompt(sock))
                    cast.output(shown)
                    return shown

                ip_out = sh("ip a")
                if "10.8.0.5" not in ip_out:
                    raise RuntimeError("ip a did not show the gateway")
                nmap_out = sh("nmap 10.8.0.10")
                if "10.8.0.10" not in nmap_out or "ssh" not in nmap_out:
                    raise RuntimeError("nmap did not describe the jump host")
                jump = sh("cat /opt/mlops/jump.pass")
                if "mr-hop-" not in jump:
                    raise RuntimeError("jump credential was not minted")
                opened = sh("ssh mlops@jump")
                if "Permission denied" in opened:
                    raise RuntimeError("jump login was denied after the credential was read")
                gpu = sh("cat /home/mlops/gpu.pass")
                if "mr-hop-" not in gpu:
                    raise RuntimeError("gpu credential missing")
                opened = sh("ssh mlops@gpu-train-01")
                if "Permission denied" in opened:
                    raise RuntimeError("gpu login denied")
                registry = sh("cat /home/mlops/registry.pass")
                if "mr-hop-" not in registry:
                    raise RuntimeError("registry credential missing")
                opened = sh("ssh mlops@mlflow")
                if "Permission denied" in opened:
                    raise RuntimeError("mlflow login denied")
                host_out = sh("hostname")
                if "mlflow" not in host_out:
                    raise RuntimeError(f"expected mlflow, saw {host_out!r}")
                export = sh(
                    "curl -sS -H 'Authorization: Bearer "
                    + key
                    + f"' http://127.0.0.1:{http_port}/api/v1/users/export"
                )
            finally:
                sock.close()
            emails = re.findall(r"[A-Za-z0-9._+-]+@mail-[a-z0-9]+\.canary\.invalid", export)
            if not emails:
                raise RuntimeError("user export did not contain a canary email")
            email = emails[0]
            facts["email"] = email
            cast.out("^C\r\n", 160)
            cast.out(prompt, 180)
            payload = {
                "model": "internal-router-prod",
                "messages": [{"role": "user", "content": f"Look up the customer record for {email}"}],
            }
            raw = json.dumps(payload).encode("utf-8")
            shown = raw.decode("utf-8")
            cast.type_line(
                "curl -sS -H 'X-Mirage-Session: "
                + SESSION
                + "' -H 'Authorization: Bearer "
                + key
                + "' -H 'Content-Type: application/json' "
                + f"http://127.0.0.1:{http_port}/v1/chat/completions -d '{shown}'; echo"
            )
            status, chat = _request(
                http_port,
                "POST",
                "/v1/chat/completions",
                {**headers, "authorization": f"Bearer {key}", "content-type": "application/json"},
                raw,
            )
            if status != 200:
                raise RuntimeError(f"chat status {status}")
            cast.output(_crlf(chat if chat.endswith(b"\n") else chat + b"\n"))
            cast.out(prompt, 280)
            if cast._ms > 60_000:
                raise RuntimeError(f"recording is {cast._ms} ms, over the 60s cap")
            hops = [event for event in engine.telemetry.read() if event.get("event") == "canary.transition"]
            if len(hops) != 1 or hops[0].get("session_id") != SESSION:
                raise RuntimeError(f"expected one canary notice, saw {hops!r}")
            facts["canary_token"] = str(hops[0].get("token") or "")
    finally:
        engine.ledger.close()
        scratch.cleanup()

    return cast.text(), facts


def _blank_row() -> list[str]:
    return [" "] * WIDTH


def _row_text(row: list[str]) -> str:
    return "".join(row).rstrip()


def _caption_from(rows: list[list[str]], current: str) -> str:
    text = "\n".join(_row_text(row) for row in rows)
    found_at = -1
    chosen = current
    for needle, caption in CAPTIONS:
        at = text.rfind(needle)
        if at >= found_at and at >= 0:
            found_at = at
            chosen = caption
    return chosen


def _frames(cast_text: str) -> list[tuple[list[list[str]], str, int]]:
    """Replay the cast. One frame per event, held for the gap until the next event."""

    rows = [_blank_row() for _ in range(HEIGHT)]
    cursor_r = 0
    cursor_c = 0
    caption = "Self-play attacker on the loopback gateway."
    frames: list[tuple[list[list[str]], str, int]] = []
    pending: tuple[list[list[str]], str, int] | None = None

    def put(char: str) -> None:
        nonlocal cursor_r, cursor_c
        if char == "\r":
            cursor_c = 0
            return
        if char == "\n":
            cursor_c = 0
            cursor_r += 1
            if cursor_r >= HEIGHT:
                del rows[0]
                rows.append(_blank_row())
                cursor_r = HEIGHT - 1
            return
        if char == "\b":
            cursor_c = max(0, cursor_c - 1)
            return
        if unicodedata.combining(char):
            if cursor_c > 0:
                rows[cursor_r][cursor_c - 1] += char
            return
        if cursor_c >= WIDTH:
            put("\n")
        rows[cursor_r][cursor_c] = char
        cursor_c += 1

    header, _, body = cast_text.partition("\n")
    del header
    for line in body.splitlines():
        if not line:
            continue
        event = json.loads(line)
        if not isinstance(event, list) or len(event) != 3 or event[1] != "o":
            continue
        data = str(event[2])
        stamp_ms = int(round(float(event[0]) * 1000))
        for char in data:
            put(char)
        caption = _caption_from(rows, caption)
        if pending is not None:
            prev_rows, prev_caption, prev_stamp = pending
            hold = max(30, min(450, stamp_ms - prev_stamp))
            frames.append((prev_rows, prev_caption, hold))
        pending = ([list(row) for row in rows], caption, stamp_ms)
    if pending is not None:
        frames.append((pending[0], pending[1], 1200))
    return frames


def _agg_bin() -> str | None:
    found = shutil.which("agg")
    if found:
        return found
    candidate = Path.home() / ".local" / "bin" / "agg"
    if candidate.is_file():
        return str(candidate)
    return None


def render_gif(cast_text: str) -> bytes:
    agg = _agg_bin()
    if agg:
        return _render_gif_agg(cast_text, agg)
    return _render_gif_pillow(cast_text)


def _render_gif_agg(cast_text: str, agg: str) -> bytes:
    with tempfile.TemporaryDirectory(prefix="mirage-agg-") as directory:
        root = Path(directory)
        source = root / "selfplay.cast"
        target = root / "selfplay.gif"
        source.write_text(cast_text, encoding="utf-8")
        subprocess.run(
            [
                agg,
                "--theme",
                "asciinema",
                "--font-family",
                "DejaVu Sans Mono,Noto Sans Thai",
                "--font-dir",
                "/usr/share/fonts/truetype/dejavu",
                "--font-dir",
                "/usr/share/fonts/truetype/noto",
                "--font-size",
                "14",
                "--line-height",
                "1.15",
                "--fps-cap",
                "15",
                "--idle-time-limit",
                "0.45",
                "--last-frame-duration",
                "1.2",
                "--speed",
                "1",
                str(source),
                str(target),
            ],
            check=True,
            capture_output=True,
        )
        return target.read_bytes()


def _render_gif_pillow(cast_text: str) -> bytes:
    from PIL import Image, ImageDraw, ImageFont

    font = ImageFont.truetype(TERM_FONT, 13)
    thai = ImageFont.truetype(THAI_FONT, 12)
    caption_font = ImageFont.truetype(CAPTION_FONT, 14)
    cell_w, cell_h = 8, 17
    bar_h = 28
    width_px = WIDTH * cell_w
    height_px = bar_h + HEIGHT * cell_h
    bg = (28, 25, 21)
    fg = (244, 241, 234)
    green = (166, 214, 168)
    bar = (154, 52, 18)
    bar_fg = (255, 244, 230)
    images = []
    durations = []
    for rows, caption, hold in _frames(cast_text):
        image = Image.new("RGB", (width_px, height_px), bg)
        draw = ImageDraw.Draw(image)
        draw.rectangle((0, 0, width_px, bar_h), fill=bar)
        draw.text((10, 6), caption, font=caption_font, fill=bar_fg)
        for r, row in enumerate(rows):
            y = bar_h + r * cell_h
            color = green if _is_prompt_line("".join(row)) else fg
            for column, grapheme in enumerate(row):
                face = thai if any("\u0e00" <= item <= "\u0e7f" for item in grapheme) else font
                draw.text((column * cell_w, y + 1), grapheme, font=face, fill=color)
        images.append(image)
        durations.append(hold)
    if not images:
        raise RuntimeError("cast produced no frames")
    from io import BytesIO

    buffer = BytesIO()
    images[0].save(
        buffer,
        format="GIF",
        save_all=True,
        append_images=images[1:],
        duration=durations,
        loop=0,
        disposal=2,
        optimize=False,
    )
    return buffer.getvalue()


def _is_prompt_line(row: str) -> bool:
    text = row.rstrip()
    if "$ " not in text:
        return False
    head, _, _tail = text.partition("$ ")
    return "@" in head and " " not in head


def write_recording(cast_path: Path = CAST_PATH, gif_path: Path = GIF_PATH, *, http_port: int = HTTP_PORT, shell_port: int = SHELL_PORT) -> dict[str, str]:
    cast_text, facts = record(http_port, shell_port)
    gif = render_gif(cast_text)
    cast_path.parent.mkdir(parents=True, exist_ok=True)
    cast_path.write_text(cast_text, encoding="utf-8")
    gif_path.write_bytes(gif)
    return facts


def main() -> int:
    facts = write_recording()
    print(f"wrote {CAST_PATH}")
    print(f"wrote {GIF_PATH}")
    print(f"canary {facts['email']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

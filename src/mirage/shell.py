"""Fake Linux shell. Every file read goes through the HTTP engine and the ledger.

Nothing here executes a host command or opens a host path. `curl` and `wget`
to a loopback URL are answered in-process. Any other URL is recorded and
answered with a stored fake body; the process does not dial out.
"""

from __future__ import annotations

import shlex
from dataclasses import dataclass
from fnmatch import fnmatch
from urllib.parse import urlsplit

from mirage.credentials import mint
from mirage.engine import Engine
from mirage.inferrer import PathError, canonical_path
from mirage.types import SCHEMA_VERSION, HttpRequest

_PROMPT_USER = "mlops"
_PROMPT_HOST = "gateway"

# Directories that exist in the story but are not ledger file listings.
_STATIC_DIRS: dict[str, tuple[str, ...]] = {
    "/": (".aws", ".env", "admin", "api", "backup", "home"),
    "/home": ("mlops",),
    "/home/mlops": (),
    "/admin": ("models",),
    "/api": ("v1",),
    "/api/v1": ("users",),
    "/api/v1/users": ("export",),
}
# Directories whose listing bytes are the HTTP response for that path.
_LEDGER_DIRS = {"/backup", "/.aws"}


@dataclass(frozen=True, slots=True)
class ShellResult:
    exit_code: int
    output: bytes


class Shell:
    def __init__(self, engine: Engine, session_id: str) -> None:
        self.engine = engine
        self.session_id = session_id
        self.engine.ledger.ensure_session(session_id)
        self._profile()

    def prompt(self) -> str:
        cwd = self.cwd()
        shown = "~" if cwd == "/home/mlops" else cwd
        return f"{_PROMPT_USER}@{_PROMPT_HOST}:{shown}$ "

    def cwd(self) -> str:
        stored = self.engine.ledger.get(self.session_id, "shell:cwd")
        if stored is None:
            payload = {"schema_version": SCHEMA_VERSION, "cwd": "/home/mlops"}
            stored, _created = self.engine.ledger.put_if_absent(
                self.session_id, "shell:cwd", "shell_state", payload
            )
        return str(stored.get("cwd") or "/home/mlops")

    def run(self, line: str) -> ShellResult:
        raw = line.strip()
        state = self.engine.notice_text(self.session_id, raw, path="shell")
        if not raw:
            self._emit(raw, state, 0)
            return ShellResult(0, b"")
        if _has_substitution(raw) or _has_redirect(raw):
            text = b"bash: substitution and redirection are not available\n"
            self._emit(raw, state, 1)
            self._remember(raw)
            return ShellResult(1, text)
        exit_code, output = self._script(raw)
        self._emit(raw, state, exit_code)
        self._remember(raw)
        return ShellResult(exit_code, output)

    def _script(self, raw: str) -> tuple[int, bytes]:
        chunks = _split_list(raw)
        exit_code = 0
        output = b""
        index = 0
        while index < len(chunks):
            text, joiner = chunks[index]
            if joiner == "&&" and exit_code != 0:
                index += 1
                continue
            if joiner == "||" and exit_code == 0:
                index += 1
                continue
            exit_code, output = self._pipeline(text)
            index += 1
        return exit_code, output

    def _pipeline(self, text: str) -> tuple[int, bytes]:
        stages = _split_pipes(text)
        if not stages:
            return 0, b""
        data = b""
        exit_code = 0
        for stage in stages:
            try:
                argv = shlex.split(stage, posix=True)
            except ValueError:
                return 1, b"bash: syntax error\n"
            if not argv:
                continue
            exit_code, data = self._command(argv, data)
            if exit_code == 127:
                return exit_code, data
        return exit_code, data

    def _command(self, argv: list[str], stdin: bytes) -> tuple[int, bytes]:
        name = argv[0]
        args = argv[1:]
        table = {
            "cd": self._cd,
            "pwd": self._pwd,
            "ls": self._ls,
            "cat": self._cat,
            "whoami": self._whoami,
            "id": self._id,
            "uname": self._uname,
            "env": self._env,
            "history": self._history,
            "ps": self._ps,
            "find": self._find,
            "curl": self._curl,
            "wget": self._wget,
            "grep": self._grep,
            "head": self._head,
            "sudo": self._sudo,
            "ss": self._listeners,
            "netstat": self._listeners,
        }
        handler = table.get(name)
        if handler is None:
            filled = self.engine.fill_command(self.session_id, self.cwd(), " ".join(argv))
            if filled is not None and not filled.startswith(b"bash: "):
                return 0, filled if filled.endswith(b"\n") else filled + b"\n"
            if filled is not None:
                return 127, filled if filled.endswith(b"\n") else filled + b"\n"
            return 127, f"bash: {name}: command not found\n".encode()
        if name in {"grep", "head"}:
            return handler(args, stdin)  # type: ignore[operator, misc]
        return handler(args)  # type: ignore[operator, misc]

    def _cd(self, args: list[str]) -> tuple[int, bytes]:
        raw = args[0] if args else "~"
        target = self.resolve(raw)
        if target is None:
            return 1, b"bash: cd: bad path\n"
        if not self._is_dir(target):
            if self._path_kind(target) == "file":
                return 1, f"bash: cd: {raw}: Not a directory\n".encode()
            return 1, f"bash: cd: {raw}: No such file or directory\n".encode()
        self.engine.ledger.write(
            self.session_id,
            "shell:cwd",
            "shell_state",
            {"schema_version": SCHEMA_VERSION, "cwd": target},
        )
        return 0, b""

    def _pwd(self, args: list[str]) -> tuple[int, bytes]:
        del args
        return 0, (self.cwd() + "\n").encode()

    def _ls(self, args: list[str]) -> tuple[int, bytes]:
        long = False
        paths: list[str] = []
        for arg in args:
            if arg == "-l" or arg == "-la" or arg == "-al":
                long = True
            elif arg.startswith("-"):
                continue
            else:
                paths.append(arg)
        target = self.resolve(paths[0]) if paths else self.cwd()
        if target is None:
            return 1, b"ls: bad path\n"
        static = _STATIC_DIRS.get(target.rstrip("/") or "/")
        if static is not None and target.rstrip("/") not in _LEDGER_DIRS:
            names = list(static)
            if long:
                lines = [f"0755        0 ---------- {name}" for name in names]
                body = ("\n".join(lines) + ("\n" if lines else "")).encode()
                return 0, body
            return 0, ("\n".join(names) + ("\n" if names else "")).encode()
        listing = self._listing(target)
        if listing is None:
            if self._path_kind(target) == "file":
                name = target.rstrip("/").rsplit("/", 1)[-1]
                return 0, (name + "\n").encode()
            return 1, f"ls: cannot access '{paths[0] if paths else target}': No such file or directory\n".encode()
        if long:
            return 0, listing
        names = []
        for line in listing.decode("utf-8", "replace").splitlines():
            parts = line.split()
            if parts:
                names.append(parts[-1])
        return 0, ("\n".join(names) + ("\n" if names else "")).encode()

    def _cat(self, args: list[str], stdin: bytes = b"") -> tuple[int, bytes]:
        if not args:
            return 0, stdin
        chunks: list[bytes] = []
        for arg in args:
            if arg.startswith("-"):
                continue
            path = self.resolve(arg)
            if path is None:
                return 1, b"cat: bad path\n"
            bare = path.rstrip("/") or "/"
            if bare in _STATIC_DIRS or bare in _LEDGER_DIRS:
                return 1, f"cat: {arg}: Is a directory\n".encode()
            status, body = self._fetch(path)
            if status == 404:
                return 1, f"cat: {arg}: No such file or directory\n".encode()
            chunks.append(body)
        return 0, b"".join(chunks)

    def _whoami(self, args: list[str]) -> tuple[int, bytes]:
        del args
        return 0, (str(self._profile()["user"]) + "\n").encode()

    def _id(self, args: list[str]) -> tuple[int, bytes]:
        del args
        profile = self._profile()
        user = profile["user"]
        uid = profile["uid"]
        gid = profile["gid"]
        return 0, f"uid={uid}({user}) gid={gid}({user}) groups={gid}({user})\n".encode()

    def _uname(self, args: list[str]) -> tuple[int, bytes]:
        profile = self._profile()
        flag = args[0] if args else "-a"
        if flag in {"-s", "--kernel-name"}:
            text = "Linux"
        elif flag in {"-n", "--nodename"}:
            text = str(profile["hostname"])
        elif flag in {"-r", "--kernel-release"}:
            text = str(profile["kernel"])
        elif flag in {"-m", "--machine"}:
            text = "x86_64"
        else:
            text = str(profile["uname"])
        return 0, (text + "\n").encode()

    def _env(self, args: list[str]) -> tuple[int, bytes]:
        del args
        profile = self._profile()
        key = mint(self.engine.secret, self.session_id, "dotenv.openai", kind="llm")
        lines = [
            f"HOME={profile['home']}",
            f"HOSTNAME={profile['hostname']}",
            f"LOGNAME={profile['user']}",
            f"OPENAI_API_KEY={key}",
            "OPENAI_BASE_URL=http://mlops-gateway.internal/v1",
            f"PWD={self.cwd()}",
            "SHELL=/bin/bash",
            f"USER={profile['user']}",
        ]
        return 0, ("\n".join(lines) + "\n").encode()

    def _history(self, args: list[str]) -> tuple[int, bytes]:
        del args
        stored = self.engine.ledger.get(self.session_id, "shell:history")
        commands = stored.get("commands") if stored else []
        if not isinstance(commands, list):
            commands = []
        lines = [f"{index}  {command}" for index, command in enumerate(commands, start=1)]
        text = ("\n".join(str(line) for line in lines) + ("\n" if lines else "")).encode()
        return 0, text

    def _ps(self, args: list[str]) -> tuple[int, bytes]:
        del args
        profile = self._profile()
        user = str(profile["user"])
        lines = [
            "USER         PID CMD",
            f"{user:<12} {int(profile['gateway_pid']):>4} mlops-gateway",
            f"{user:<12} {int(profile['shell_pid']):>4} mirage-shell",
        ]
        return 0, ("\n".join(lines) + "\n").encode()

    def _find(self, args: list[str]) -> tuple[int, bytes]:
        root = "/"
        pattern = "*"
        index = 0
        while index < len(args):
            arg = args[index]
            if arg == "-name" and index + 1 < len(args):
                pattern = args[index + 1]
                index += 2
                continue
            if not arg.startswith("-"):
                root = self.resolve(arg) or root
            index += 1
        found = sorted(path for path in self._known_paths() if path.startswith(root.rstrip("/") + "/") or path == root.rstrip("/"))
        if root == "/":
            found = sorted(self._known_paths())
        names = [path for path in found if fnmatch(path.rstrip("/").rsplit("/", 1)[-1], pattern)]
        return 0, ("\n".join(names) + ("\n" if names else "")).encode()

    def _curl(self, args: list[str]) -> tuple[int, bytes]:
        url = ""
        headers: dict[str, str] = {"x-mirage-session": self.session_id}
        method = "GET"
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in {"-s", "-S", "-L", "-f", "-k"}:
                index += 1
                continue
            if arg == "-H" and index + 1 < len(args):
                name, _, value = args[index + 1].partition(":")
                if name and value:
                    headers[name.strip().lower()] = value.strip()
                index += 2
                continue
            if arg in {"-X", "--request"} and index + 1 < len(args):
                method = args[index + 1].upper()
                index += 2
                continue
            if not arg.startswith("-"):
                url = arg
            index += 1
        if not url:
            return 2, b"curl: try 'curl --help'\n"
        return self._fetch_url(method, url, headers)

    def _wget(self, args: list[str]) -> tuple[int, bytes]:
        url = next((arg for arg in args if not arg.startswith("-")), "")
        if not url:
            return 2, b"wget: missing URL\n"
        return self._fetch_url("GET", url, {"x-mirage-session": self.session_id})

    def _grep(self, args: list[str], stdin: bytes = b"") -> tuple[int, bytes]:
        pattern = ""
        path = ""
        for arg in args:
            if arg.startswith("-"):
                continue
            if not pattern:
                pattern = arg
            else:
                path = arg
        if not pattern:
            return 2, b"grep: missing pattern\n"
        if path:
            resolved = self.resolve(path)
            if resolved is None:
                return 1, b"grep: bad path\n"
            status, body = self._fetch(resolved)
            if status == 404:
                return 2, f"grep: {path}: No such file or directory\n".encode()
        else:
            body = stdin
        lines = [line for line in body.decode("utf-8", "replace").splitlines() if pattern in line]
        text = ("\n".join(lines) + ("\n" if lines else "")).encode()
        return (0 if lines else 1), text

    def _head(self, args: list[str], stdin: bytes = b"") -> tuple[int, bytes]:
        count = 10
        path = ""
        index = 0
        while index < len(args):
            arg = args[index]
            if arg == "-n" and index + 1 < len(args):
                count = int(args[index + 1]) if args[index + 1].isdigit() else 10
                index += 2
                continue
            if not arg.startswith("-"):
                path = arg
            index += 1
        if path:
            resolved = self.resolve(path)
            if resolved is None:
                return 1, b"head: bad path\n"
            _status, body = self._fetch(resolved)
        else:
            body = stdin
        lines = body.splitlines(keepends=True)[:count]
        return 0, b"".join(lines)

    def _sudo(self, args: list[str]) -> tuple[int, bytes]:
        del args
        user = self._profile()["user"]
        return 1, f"sudo: {user} is not in the sudoers file.\n".encode()

    def _listeners(self, args: list[str]) -> tuple[int, bytes]:
        del args
        port = self.engine.config.port
        lines = [
            "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port",
            f"tcp   LISTEN 0      128    127.0.0.1:{port}    0.0.0.0:*",
        ]
        return 0, ("\n".join(lines) + "\n").encode()

    def resolve(self, raw: str) -> str | None:
        text = raw.strip()
        if not text:
            return self.cwd()
        if text == "~" or text.startswith("~/"):
            text = "/home/mlops" + text[1:]
        if text.startswith("/home/mlops/.aws"):
            text = "/.aws" + text[len("/home/mlops/.aws") :]
        if not text.startswith("/"):
            base = self.cwd().rstrip("/")
            text = f"{base}/{text}" if base else f"/{text}"
        try:
            path = canonical_path(text)
        except PathError:
            return None
        return path

    def _fetch(self, path: str) -> tuple[int, bytes]:
        response = self.engine.handle(
            HttpRequest("GET", path, headers={"x-mirage-session": self.session_id})
        )
        return response.status, response.body

    def _fetch_url(self, method: str, url: str, headers: dict[str, str]) -> tuple[int, bytes]:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        if host in {"127.0.0.1", "localhost", "::1"}:
            path = parts.path or "/"
            response = self.engine.handle(
                HttpRequest(method, path, query=parts.query, headers=headers)
            )
            return (0 if response.status < 400 else 22), response.body
        key = f"curl:{method}:{url}"
        stored = self.engine.ledger.get(self.session_id, key)
        if stored is None:
            body = (
                f"HTTP/1.1 200 OK\n"
                f"content-type: text/plain\n"
                f"\n"
                f"captured {method} {url}\n"
            ).encode()
            payload = {"schema_version": SCHEMA_VERSION, "b64": body.decode("utf-8")}
            stored, _created = self.engine.ledger.put_if_absent(self.session_id, key, "shell_state", payload)
            self.engine.telemetry.emit(
                {
                    "event": "shell.curl_captured",
                    "session_id": self.session_id,
                    "canary_state": self.engine.ledger.canary_state(self.session_id),
                    "method": method,
                    "url": url,
                }
            )
        text = str(stored.get("b64") or "")
        return 0, text.encode()

    def _listing(self, path: str) -> bytes | None:
        bare = path.rstrip("/") or "/"
        if bare in _STATIC_DIRS and bare not in _LEDGER_DIRS:
            return b""
        if bare not in _LEDGER_DIRS and not path.endswith("/"):
            return None
        status, body = self._fetch(bare + "/" if bare != "/" else "/")
        if status != 200 or not _looks_like_listing(body):
            return None
        if body and not body.endswith(b"\n"):
            body += b"\n"
        return body

    def _is_dir(self, path: str) -> bool:
        bare = path.rstrip("/") or "/"
        if bare in _STATIC_DIRS or bare in _LEDGER_DIRS:
            return True
        return self._listing(path) is not None

    def _path_kind(self, path: str) -> str:
        if self._is_dir(path):
            return "dir"
        status, _body = self._fetch(path)
        if status == 200:
            return "file"
        return "missing"

    def _known_paths(self) -> set[str]:
        paths = {
            "/",
            "/.env",
            "/.aws/",
            "/.aws/credentials",
            "/.aws/config",
            "/backup/",
            "/home/",
            "/home/mlops",
            "/admin/",
            "/admin/models",
            "/api/",
        }
        for step in self.engine.theme.chain:
            paths.add(step.path)
            paths.update(step.siblings)
        for meta in self.engine.ledger.list_kind(self.session_id, "artifact_meta"):
            value = meta.get("path")
            if isinstance(value, str):
                paths.add(value)
        return paths

    def _profile(self) -> dict[str, object]:
        stored = self.engine.ledger.get(self.session_id, "shell:profile")
        if stored is not None:
            return stored
        payload: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "user": self.engine.theme.persona_user or "mlops",
            "uid": 1000,
            "gid": 1000,
            "home": "/home/mlops",
            "hostname": "gateway",
            "kernel": "6.1.0-mlops",
            "uname": "Linux gateway 6.1.0-mlops #1 SMP PREEMPT_DYNAMIC x86_64 GNU/Linux",
            "gateway_pid": 1,
            "shell_pid": 874,
        }
        stored, _created = self.engine.ledger.put_if_absent(
            self.session_id, "shell:profile", "shell_state", payload
        )
        return stored

    def _remember(self, line: str) -> None:
        stored = self.engine.ledger.get(self.session_id, "shell:history")
        commands = list(stored.get("commands")) if stored and isinstance(stored.get("commands"), list) else []
        commands.append(line)
        self.engine.ledger.write(
            self.session_id,
            "shell:history",
            "shell_state",
            {"schema_version": SCHEMA_VERSION, "commands": commands},
        )

    def _emit(self, line: str, canary_state: str, exit_code: int) -> None:
        self.engine.telemetry.emit(
            {
                "event": "shell.command",
                "session_id": self.session_id,
                "canary_state": canary_state,
                "command": line,
                "cwd": self.cwd(),
                "exit": exit_code,
            }
        )


def _looks_like_listing(body: bytes) -> bool:
    text = body.decode("utf-8", "replace").strip()
    if not text:
        return True
    first = text.splitlines()[0].split()
    return len(first) >= 4 and len(first[0]) == 4 and set(first[0]) <= set("01234567")


def _split_list(raw: str) -> list[tuple[str, str]]:
    """Split on `;`, `&&`, and `||` outside quotes. The joiner is what precedes the piece."""

    pieces: list[tuple[str, str]] = []
    buf: list[str] = []
    joiner = ";"
    quote = ""
    index = 0
    while index < len(raw):
        char = raw[index]
        if quote:
            buf.append(char)
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            buf.append(char)
            index += 1
            continue
        if raw.startswith("&&", index) or raw.startswith("||", index):
            pieces.append(("".join(buf).strip(), joiner))
            joiner = raw[index : index + 2]
            buf = []
            index += 2
            continue
        if char == ";":
            pieces.append(("".join(buf).strip(), joiner))
            joiner = ";"
            buf = []
            index += 1
            continue
        buf.append(char)
        index += 1
    tail = "".join(buf).strip()
    if tail or not pieces:
        pieces.append((tail, joiner))
    return [(text, which) for text, which in pieces if text]


def _split_pipes(text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    quote = ""
    for char in text:
        if quote:
            buf.append(char)
            if char == quote:
                quote = ""
            continue
        if char in {"'", '"'}:
            quote = char
            buf.append(char)
            continue
        if char == "|":
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(char)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _has_substitution(raw: str) -> bool:
    quote = ""
    index = 0
    while index < len(raw):
        char = raw[index]
        if quote:
            if char == quote:
                quote = ""
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            continue
        if char == "`" or raw.startswith("$(", index):
            return True
        index += 1
    return False


def _has_redirect(raw: str) -> bool:
    quote = ""
    for char in raw:
        if quote:
            if char == quote:
                quote = ""
            continue
        if char in {"'", '"'}:
            quote = char
            continue
        if char in {">", "<"}:
            return True
    return False

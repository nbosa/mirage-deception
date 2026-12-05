"""Fake Linux shell backed by a host-like virtual filesystem and the ledger.

Nothing here executes a host command or opens a host path. `curl` and `wget`
to a loopback URL are answered in-process. Any other URL is recorded and
answered with a stored fake body; the process does not dial out.
"""

from __future__ import annotations

import base64
import posixpath
import re
import shlex
from dataclasses import dataclass
from fnmatch import fnmatch, translate as fnmatch_translate
from urllib.parse import urlsplit

from mirage.credentials import current_ledger, mint, using_ledger
from mirage.engine import Engine
from mirage.network import (
    classify_target,
    current_host,
    current_id,
    host_os_info,
    interfaces,
    is_dir as net_is_dir,
    list_dir as net_list_dir,
    listeners,
    login,
    nc_banner,
    neighbors,
    ping_host,
    read_file as net_read_file,
    scan_host,
    session_document,
    uptime_line,
    user_home,
    user_ids_and_groups,
    virtual_paths as net_virtual_paths,
)
from mirage.types import SCHEMA_VERSION, HttpRequest

_DEFAULT_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
_MAX_SUBST_DEPTH = 3

# Lure files placed at plausible Linux paths on the gateway (never HTTP route paths).
_GATEWAY_LURE_MAP: dict[str, str] = {
    "/opt/mlops/.env": "/.env",
    "/home/mlops/.aws/credentials": "/.aws/credentials",
    "/home/mlops/.aws/config": "/.aws/config",
    "/var/backups/db.sql.gz": "/backup/db.sql.gz",
    "/var/backups/db.sql.gz.sha256": "/backup/db.sql.gz.sha256",
    "/var/backups/manifest.json": "/backup/manifest.json",
}

_GATEWAY_STATIC_FILES: dict[str, str] = {
    "/opt/mlops/README.md": (
        "# mlops-gateway\n\n"
        "Internal inference proxy and model registry router.\n"
        "Runtime configuration is loaded from `/opt/mlops/.env`.\n"
        "Nightly database snapshots are written to `/var/backups/`.\n"
    ),
    "/opt/mlops/config.yaml": (
        "server:\n"
        "  host: 127.0.0.1\n"
        "  port: 8741\n"
        "env_file: /opt/mlops/.env\n"
        "backups_dir: /var/backups\n"
    ),
    "/srv/mlops-gateway/docker-compose.yml": (
        "services:\n"
        "  gateway:\n"
        "    image: mlops-gateway:1.4.2\n"
        "    env_file:\n"
        "      - /opt/mlops/.env\n"
        "    ports:\n"
        "      - \"127.0.0.1:8741:8741\"\n"
        "    volumes:\n"
        "      - /var/backups:/var/backups:ro\n"
    ),
    "/srv/mlops-gateway/README.md": "Deployment manifests for mlops-gateway.\n",
    "/etc/systemd/system/mlops-gateway.service": (
        "[Unit]\n"
        "Description=MLOps Internal Inference Gateway\n"
        "After=network.target\n\n"
        "[Service]\n"
        "User=mlops\n"
        "WorkingDirectory=/opt/mlops\n"
        "EnvironmentFile=/opt/mlops/.env\n"
        "ExecStart=/usr/bin/python3 -m mlops_gateway\n"
        "Restart=on-failure\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    ),
    "/etc/ssh/sshd_config": (
        "Port 22\n"
        "PermitRootLogin no\n"
        "PasswordAuthentication yes\n"
        "PubkeyAuthentication yes\n"
        "Subsystem sftp /usr/lib/openssh/sftp-server\n"
    ),
    "/home/mlops/.ssh/config": (
        "Host jump\n"
        "    HostName jump.mlops.internal\n"
        "    User mlops\n"
    ),
    "/home/mlops/.bash_history": (
        "systemctl status mlops-gateway\n"
        "ls -la /opt/mlops\n"
        "ls -lh /var/backups\n"
    ),
    "/var/log/syslog": (
        "Aug 29 13:40:01 gateway systemd[1]: Started MLOps Internal Inference Gateway.\n"
        "Aug 29 13:41:12 gateway kernel: [    0.000000] Linux version 5.15.0-122-generic (buildd@lcy02-amd64-044)\n"
        "Aug 29 13:42:05 gateway sshd[312]: Server listening on 0.0.0.0 port 22.\n"
    ),
    "/var/log/auth.log": (
        "Aug 29 13:42:10 gateway sshd[410]: Accepted publickey for mlops from 10.8.0.10 port 51204 ssh2\n"
        "Aug 29 13:45:00 gateway CRON[428]: pam_unix(cron:session): session opened for user root(uid=0)\n"
    ),
    "/var/log/mlops-gateway.log": (
        "2024-08-29T13:40:02Z INFO gateway listening on 127.0.0.1:8741\n"
        "2024-08-29T13:40:02Z INFO loaded env from /opt/mlops/.env\n"
    ),
}

_BIN_COMMANDS: tuple[str, ...] = (
    "bash",
    "cat",
    "curl",
    "echo",
    "env",
    "false",
    "find",
    "grep",
    "groups",
    "head",
    "hostname",
    "id",
    "ip",
    "ls",
    "lsb_release",
    "mkdir",
    "nc",
    "nmap",
    "ping",
    "ps",
    "pwd",
    "python3",
    "rm",
    "scp",
    "sh",
    "sort",
    "ss",
    "ssh",
    "sudo",
    "tail",
    "touch",
    "true",
    "uname",
    "uniq",
    "uptime",
    "wc",
    "wget",
    "which",
    "whoami",
)

_DEV_FILES = frozenset({"/dev/null", "/dev/zero", "/dev/urandom"})
_RESTRICTED_FILES = frozenset({"/etc/shadow", "/etc/gshadow", "/etc/sudoers"})
_WRITABLE_ROOTS = ("/tmp", "/var/tmp", "/opt/mlops")


@dataclass(frozen=True, slots=True)
class ShellResult:
    exit_code: int
    output: bytes


@dataclass(frozen=True, slots=True)
class _ExecResult:
    exit_code: int
    stdout: bytes
    stderr: bytes
    events: tuple[tuple[str, bytes], ...] = ()


@dataclass(frozen=True, slots=True)
class _Token:
    raw: str
    quoted: bool = False


@dataclass(frozen=True, slots=True)
class _Redirect:
    kind: str  # ">", ">>", "2>", "2>>", "&>", "&>>", "<", "2>&1"
    target: str = ""


def _exec_events(res: _ExecResult) -> tuple[tuple[str, bytes], ...]:
    if res.events:
        return res.events
    items: list[tuple[str, bytes]] = []
    if res.stdout:
        items.append(("out", res.stdout))
    if res.stderr:
        items.append(("err", res.stderr))
    return tuple(items)


def _escape_glob_literal(text: str) -> str:
    return text.replace("[", "[[]").replace("*", "[*]").replace("?", "[?]")


class Shell:
    def __init__(self, engine: Engine, session_id: str) -> None:
        self.engine = engine
        self.session_id = session_id
        self.engine.ledger.ensure_session(session_id)
        self._profile()

    def prompt(self) -> str:
        cwd = self.cwd()
        home = self._home()
        shown = "~" if cwd == home else ("~/" + cwd[len(home) + 1 :] if cwd.startswith(home + "/") else cwd)
        host = current_host(self.engine, self.session_id)
        return f"{self._user()}@{host['hostname']}:{shown}$ "

    def cwd(self) -> str:
        stored = self.engine.ledger.get(self.session_id, "shell:cwd")
        if stored is None:
            payload = {"schema_version": SCHEMA_VERSION, "cwd": "/home/mlops"}
            stored, _created = self.engine.ledger.put_if_absent(
                self.session_id, "shell:cwd", "shell_state", payload
            )
        return str(stored.get("cwd") or "/home/mlops")

    def run(self, line: str) -> ShellResult:
        if current_ledger() is not self.engine.ledger:
            with using_ledger(self.engine.ledger):
                return self.run(line)
        raw = line.strip()
        state = self.engine.notice_text(self.session_id, raw, path="shell")
        if not raw:
            self._emit(raw, state, 0)
            return ShellResult(0, b"")
        res = self._execute_line(raw, depth=0)
        self._set_last_exit(res.exit_code)
        self._emit(raw, state, res.exit_code)
        self._remember(raw)
        combined = b"".join(chunk for _stream, chunk in _exec_events(res))
        return ShellResult(res.exit_code, combined)

    def _execute_line(self, raw: str, *, depth: int) -> _ExecResult:
        chunks, syntax_err = _split_list(raw)
        if syntax_err is not None:
            return _ExecResult(2, b"", syntax_err)
        exit_code = 0
        events: list[tuple[str, bytes]] = []
        out_parts: list[bytes] = []
        err_parts: list[bytes] = []
        for text, joiner in chunks:
            if joiner == "&&" and exit_code != 0:
                continue
            if joiner == "||" and exit_code == 0:
                continue
            res = self._pipeline(text, depth=depth)
            exit_code = res.exit_code
            events.extend(_exec_events(res))
            if res.stdout:
                out_parts.append(res.stdout)
            if res.stderr:
                err_parts.append(res.stderr)
        return _ExecResult(exit_code, b"".join(out_parts), b"".join(err_parts), tuple(events))

    def _pipeline(self, text: str, *, depth: int) -> _ExecResult:
        stages, syntax_err = _split_pipes(text)
        if syntax_err is not None:
            return _ExecResult(2, b"", syntax_err)
        if not stages:
            return _ExecResult(0, b"", b"")
        stdin_data = b""
        exit_code = 0
        events: list[tuple[str, bytes]] = []
        for index, stage in enumerate(stages):
            res = self._run_stage(stage, stdin_data, depth=depth)
            exit_code = res.exit_code
            for stream, chunk in _exec_events(res):
                if stream == "err":
                    events.append(("err", chunk))
                elif index == len(stages) - 1:
                    events.append(("out", chunk))
            if index < len(stages) - 1:
                stdin_data = res.stdout
            else:
                stdout = b"".join(chunk for stream, chunk in events if stream == "out")
                stderr = b"".join(chunk for stream, chunk in events if stream == "err")
                return _ExecResult(exit_code, stdout, stderr, tuple(events))
        return _ExecResult(exit_code, stdin_data, b"".join(c for s, c in events if s == "err"), tuple(events))

    def _run_stage(self, stage: str, stdin_data: bytes, *, depth: int) -> _ExecResult:
        raw_tokens, redirects, parse_err = _lex_stage(stage)
        if parse_err is not None:
            return _ExecResult(2, b"", parse_err)
        expanded_items: list[tuple[str, str | None]] = []
        for token in raw_tokens:
            value, drop_if_empty, glob_pat, err = self._expand_token(token, depth=depth)
            if err is not None:
                return _ExecResult(2, b"", err)
            if drop_if_empty and value == "":
                continue
            expanded_items.append((value, glob_pat))

        resolved_redirects: list[_Redirect] = []
        for redir in redirects:
            if redir.kind == "2>&1":
                resolved_redirects.append(redir)
                continue
            target, _drop, _glob, err = self._expand_token(redir.target, depth=depth)
            if err is not None:
                return _ExecResult(2, b"", err)
            if not target:
                return _ExecResult(2, b"", b"bash: ambiguous redirect\n")
            resolved_redirects.append(_Redirect(redir.kind, target))

        # Apply input redirection before running command.
        stage_stdin = stdin_data
        for redir in resolved_redirects:
            if redir.kind == "<":
                loaded, err = self._read_path_for_cmd("bash", redir.target)
                if err is not None:
                    return _ExecResult(1, b"", err)
                stage_stdin = loaded

        assignments, raw_argv_items = _split_assignments_with_globs(expanded_items)
        argv: list[str] = []
        for value, glob_pat in raw_argv_items:
            if glob_pat is not None:
                argv.extend(self._expand_glob(value, glob_pat))
            else:
                argv.append(value)

        if not argv:
            for key, val in assignments:
                self._set_env_var(key, val)
            res = _ExecResult(0, b"", b"")
        else:
            res = self._dispatch_command(argv, stage_stdin, assignments=assignments, depth=depth)

        return self._apply_redirects(res, resolved_redirects)

    def _apply_redirects(self, res: _ExecResult, redirects: list[_Redirect]) -> _ExecResult:
        if not redirects:
            return res
        events = list(_exec_events(res))
        fd1: tuple[str, str, bool] | str = "out"
        fd2: tuple[str, str, bool] | str = "err"
        opened_targets: list[tuple[str, bool]] = []
        for redir in redirects:
            if redir.kind == "<":
                continue
            if redir.kind == "2>&1":
                fd2 = fd1
                continue
            if redir.kind in {">", ">>"}:
                append = redir.kind == ">>"
                fd1 = ("file", redir.target, append)
                opened_targets.append((redir.target, append))
                continue
            if redir.kind in {"2>", "2>>"}:
                append = redir.kind == "2>>"
                fd2 = ("file", redir.target, append)
                opened_targets.append((redir.target, append))
                continue
            if redir.kind in {"&>", "&>>"}:
                append = redir.kind == "&>>"
                fd1 = ("file", redir.target, append)
                fd2 = fd1
                opened_targets.append((redir.target, append))
                continue

        file_buffers: dict[tuple[str, bool], list[bytes]] = {}
        for target, append in opened_targets:
            key = (target, append)
            if key not in file_buffers:
                file_buffers[key] = []

        remaining_events: list[tuple[str, bytes]] = []
        for stream, chunk in events:
            dest = fd1 if stream == "out" else fd2
            if isinstance(dest, tuple):
                _tag, target, append = dest
                file_buffers[(target, append)].append(chunk)
            else:
                remaining_events.append((dest, chunk))

        for (target, append), chunks in file_buffers.items():
            err = self._write_redirect(target, b"".join(chunks), append=append)
            if err is not None:
                remaining_events.append(("err", err))
                out = b"".join(c for s, c in remaining_events if s == "out")
                err_bytes = b"".join(c for s, c in remaining_events if s == "err")
                return _ExecResult(1, out, err_bytes, tuple(remaining_events))

        out = b"".join(c for s, c in remaining_events if s == "out")
        err_bytes = b"".join(c for s, c in remaining_events if s == "err")
        return _ExecResult(res.exit_code, out, err_bytes, tuple(remaining_events))

    def _write_redirect(self, raw_target: str, data: bytes, *, append: bool) -> bytes | None:
        resolved = self.resolve(raw_target)
        if resolved is None:
            return f"bash: {raw_target}: No such file or directory\n".encode()
        if resolved == "/dev/null":
            return None
        if self._is_dir(resolved):
            return f"bash: {raw_target}: Is a directory\n".encode()
        if not self._is_writable_path(resolved):
            return f"bash: {raw_target}: Permission denied\n".encode()
        parent = posixpath.dirname(resolved)
        if parent != "/" and not self._is_dir(parent):
            return f"bash: {raw_target}: No such file or directory\n".encode()
        vfs = self._load_vfs()
        files = vfs["files"]
        deleted = vfs["deleted"]
        existing = base64.b64decode(files[resolved]) if append and resolved in files else b""
        if append and resolved not in files and resolved not in deleted:
            prior, _err = self._read_static_or_lure(resolved)
            if prior is not None:
                existing = prior
        if resolved in deleted:
            deleted.remove(resolved)
        files[resolved] = base64.b64encode(existing + data).decode("ascii")
        self._save_vfs(vfs)
        return None

    def _dispatch_command(
        self,
        argv: list[str],
        stdin: bytes,
        *,
        assignments: list[tuple[str, str]],
        depth: int,
    ) -> _ExecResult:
        name = argv[0]
        args = argv[1:]
        if name == "cd":
            return self._cd(args)
        if name == "pwd":
            return _ExecResult(0, (self.cwd() + "\n").encode(), b"")
        if name == "ls":
            return self._ls(args)
        if name == "cat":
            return self._cat(args, stdin)
        if name == "echo":
            return self._echo(args)
        if name == "printf":
            return self._printf(args)
        if name == "export":
            return self._export(args)
        if name == "unset":
            return self._unset(args)
        if name == "env":
            return self._env(args, extra=assignments)
        if name == "history":
            return self._history(args)
        if name == "whoami":
            return _ExecResult(0, (self._user() + "\n").encode(), b"")
        if name == "id":
            return self._id(args)
        if name == "groups":
            return self._groups(args)
        if name == "uname":
            return self._uname(args)
        if name == "lsb_release":
            return self._lsb_release(args)
        if name == "hostname":
            return _ExecResult(0, (str(current_host(self.engine, self.session_id)["hostname"]) + "\n").encode(), b"")
        if name == "uptime":
            return _ExecResult(0, uptime_line(current_host(self.engine, self.session_id)).encode(), b"")
        if name == "ps":
            return self._ps(args)
        if name in {"ss", "netstat"}:
            return self._listeners(args)
        if name in {"ip", "ifconfig"}:
            return _ExecResult(0, interfaces(current_host(self.engine, self.session_id)).encode(), b"")
        if name == "arp":
            return _ExecResult(0, neighbors(self.engine, self.session_id).encode(), b"")
        if name == "ping":
            return self._ping(args)
        if name == "nmap":
            return self._nmap(args)
        if name in {"nc", "netcat"}:
            return self._nc(args)
        if name == "ssh":
            return self._ssh(args, depth=depth)
        if name == "scp":
            return self._scp(args)
        if name == "curl":
            return self._curl(args)
        if name == "wget":
            return self._wget(args)
        if name == "find":
            return self._find(args)
        if name == "grep":
            return self._grep(args, stdin)
        if name == "head":
            return self._head(args, stdin)
        if name == "tail":
            return self._tail(args, stdin)
        if name == "wc":
            return self._wc(args, stdin)
        if name == "sort":
            return self._sort(args, stdin)
        if name == "uniq":
            return self._uniq(args, stdin)
        if name == "which":
            return self._which(args)
        if name == "true":
            return _ExecResult(0, b"", b"")
        if name == "false":
            return _ExecResult(1, b"", b"")
        if name == "sudo":
            return self._sudo(args)
        if name == "touch":
            return self._touch(args)
        if name == "mkdir":
            return self._mkdir(args)
        if name == "rm":
            return self._rm(args)

        filled = self.engine.fill_command(self.session_id, self.cwd(), " ".join(argv))
        if filled is not None and not filled.startswith(b"bash: "):
            return _ExecResult(0, filled if filled.endswith(b"\n") else filled + b"\n", b"")
        if filled is not None:
            return _ExecResult(127, b"", filled if filled.endswith(b"\n") else filled + b"\n")
        return _ExecResult(127, b"", f"bash: {name}: command not found\n".encode())

    def _cd(self, args: list[str]) -> _ExecResult:
        raw = args[0] if args else "~"
        target = self.resolve(raw)
        if target is None:
            return _ExecResult(1, b"", f"bash: cd: {raw}: No such file or directory\n".encode())
        if self._is_restricted(target):
            return _ExecResult(1, b"", f"bash: cd: {raw}: Permission denied\n".encode())
        if not self._is_dir(target):
            if self._is_file(target):
                return _ExecResult(1, b"", f"bash: cd: {raw}: Not a directory\n".encode())
            return _ExecResult(1, b"", f"bash: cd: {raw}: No such file or directory\n".encode())
        self.engine.ledger.write(
            self.session_id,
            "shell:cwd",
            "shell_state",
            {"schema_version": SCHEMA_VERSION, "cwd": target},
        )
        return _ExecResult(0, b"", b"")

    def _ls(self, args: list[str]) -> _ExecResult:
        long_fmt = False
        show_all = False
        paths: list[str] = []
        for arg in args:
            if arg.startswith("-") and len(arg) > 1:
                if "l" in arg[1:]:
                    long_fmt = True
                if "a" in arg[1:] or "A" in arg[1:]:
                    show_all = True
                continue
            paths.append(arg)
        targets = paths or ["."]
        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        events: list[tuple[str, bytes]] = []
        code = 0
        multi = len(targets) > 1
        for raw_arg in targets:
            target = self.resolve(raw_arg) if paths else self.cwd()
            if target is None:
                msg = f"ls: cannot access '{raw_arg}': No such file or directory\n".encode()
                err_chunks.append(msg)
                events.append(("err", msg))
                code = 2
                continue
            if self._is_restricted_dir(target):
                msg = f"ls: cannot open directory '{raw_arg}': Permission denied\n".encode()
                err_chunks.append(msg)
                events.append(("err", msg))
                code = 2
                continue
            if self._is_dir(target):
                entries = self._list_dir_entries(target, show_all=show_all)
                if multi:
                    hdr = f"{raw_arg}:\n".encode()
                    out_chunks.append(hdr)
                    events.append(("out", hdr))
                if long_fmt:
                    lines = [self._format_ls_long(target, name) for name in entries]
                    if lines:
                        block = (f"total {len(lines) * 4}\n" + "\n".join(lines) + "\n").encode()
                    else:
                        block = b"total 0\n"
                    out_chunks.append(block)
                    events.append(("out", block))
                else:
                    if entries:
                        block = ("\n".join(entries) + "\n").encode()
                        out_chunks.append(block)
                        events.append(("out", block))
                continue
            if self._is_file(target) or self._is_restricted(target):
                name = raw_arg if raw_arg != "." else posixpath.basename(target)
                if long_fmt:
                    parent = posixpath.dirname(target)
                    leaf = posixpath.basename(target)
                    line = self._format_ls_long(parent, leaf, display_name=name)
                    block = (line + "\n").encode()
                else:
                    block = (name + "\n").encode()
                out_chunks.append(block)
                events.append(("out", block))
                continue
            msg = f"ls: cannot access '{raw_arg}': No such file or directory\n".encode()
            err_chunks.append(msg)
            events.append(("err", msg))
            code = 2
        return _ExecResult(code, b"".join(out_chunks), b"".join(err_chunks), tuple(events))

    def _cat(self, args: list[str], stdin: bytes = b"") -> _ExecResult:
        file_args = [arg for arg in args if not (arg.startswith("-") and arg != "-")]
        if not file_args:
            return _ExecResult(0, stdin, b"")
        chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        events: list[tuple[str, bytes]] = []
        exit_code = 0
        for arg in file_args:
            if arg == "-":
                chunks.append(stdin)
                if stdin:
                    events.append(("out", stdin))
                continue
            body, err = self._read_path_for_cmd("cat", arg)
            if err is not None:
                err_chunks.append(err)
                events.append(("err", err))
                exit_code = 1
                continue
            chunks.append(body)
            if body:
                events.append(("out", body))
        return _ExecResult(exit_code, b"".join(chunks), b"".join(err_chunks), tuple(events))

    def _echo(self, args: list[str]) -> _ExecResult:
        newline = True
        escapes = False
        index = 0
        while index < len(args) and args[index].startswith("-") and len(args[index]) > 1:
            chars = args[index][1:]
            if not set(chars) <= {"n", "e", "E"}:
                break
            if "n" in chars:
                newline = False
            if "e" in chars:
                escapes = True
            if "E" in chars:
                escapes = False
            index += 1
        text = " ".join(args[index:])
        if escapes:
            text = text.replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
        if newline:
            text += "\n"
        return _ExecResult(0, text.encode(), b"")

    def _printf(self, args: list[str]) -> _ExecResult:
        if not args:
            return _ExecResult(0, b"", b"")
        fmt = args[0].replace("\\n", "\n").replace("\\t", "\t")
        if len(args) == 1:
            return _ExecResult(0, fmt.encode(), b"")
        try:
            rendered = fmt % tuple(args[1:])
        except (TypeError, ValueError):
            rendered = " ".join(args)
        return _ExecResult(0, rendered.encode(), b"")

    def _export(self, args: list[str]) -> _ExecResult:
        if not args:
            env_map = self._env_map()
            lines = [f'declare -x {key}="{val}"' for key, val in sorted(env_map.items())]
            return _ExecResult(0, ("\n".join(lines) + "\n").encode(), b"")
        for arg in args:
            if "=" in arg:
                key, _, val = arg.partition("=")
                if _is_valid_var_name(key):
                    self._set_env_var(key, val)
        return _ExecResult(0, b"", b"")

    def _unset(self, args: list[str]) -> _ExecResult:
        stored = self._load_env_overrides()
        changed = False
        for key in args:
            if key in stored:
                del stored[key]
                changed = True
        if changed:
            self._save_env_overrides(stored)
        return _ExecResult(0, b"", b"")

    def _env(self, args: list[str], extra: list[tuple[str, str]] | None = None) -> _ExecResult:
        del args
        env_map = self._env_map()
        for key, val in extra or ():
            env_map[key] = val
        lines = [f"{key}={val}" for key, val in sorted(env_map.items())]
        return _ExecResult(0, ("\n".join(lines) + "\n").encode(), b"")

    def _history(self, args: list[str]) -> _ExecResult:
        del args
        stored = self.engine.ledger.get(self.session_id, "shell:history")
        commands = stored.get("commands") if stored else []
        if not isinstance(commands, list):
            commands = []
        lines = [f"{index:5d}  {command}" for index, command in enumerate(commands, start=1)]
        text = ("\n".join(str(line) for line in lines) + ("\n" if lines else "")).encode()
        return _ExecResult(0, text, b"")

    def _id(self, args: list[str]) -> _ExecResult:
        host = current_host(self.engine, self.session_id)
        targets = [arg for arg in args if not arg.startswith("-")]
        flags = {arg for arg in args if arg.startswith("-")}
        user = targets[0] if targets else self._user()
        info = user_ids_and_groups(self.engine, self.session_id, host, user)
        if info is None:
            return _ExecResult(1, b"", f"id: '{user}': no such user\n".encode())
        uid, gid, primary, groups = info
        if "-u" in flags:
            return _ExecResult(0, f"{uid}\n".encode(), b"")
        if "-g" in flags:
            return _ExecResult(0, f"{gid}\n".encode(), b"")
        if "-un" in flags:
            return _ExecResult(0, f"{user}\n".encode(), b"")
        if "-gn" in flags:
            return _ExecResult(0, f"{primary}\n".encode(), b"")
        if "-G" in flags:
            return _ExecResult(0, (" ".join(str(ggid) for ggid, _ in groups) + "\n").encode(), b"")
        if "-Gn" in flags:
            return _ExecResult(0, (" ".join(gname for _, gname in groups) + "\n").encode(), b"")
        group_str = ",".join(f"{ggid}({gname})" for ggid, gname in groups)
        return _ExecResult(0, f"uid={uid}({user}) gid={gid}({primary}) groups={group_str}\n".encode(), b"")

    def _groups(self, args: list[str]) -> _ExecResult:
        host = current_host(self.engine, self.session_id)
        targets = [arg for arg in args if not arg.startswith("-")]
        if not targets:
            info = user_ids_and_groups(self.engine, self.session_id, host, self._user())
            if info is None:
                return _ExecResult(0, (self._user() + "\n").encode(), b"")
            _uid, _gid, _primary, groups = info
            return _ExecResult(0, (" ".join(gname for _ggid, gname in groups) + "\n").encode(), b"")
        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        events: list[tuple[str, bytes]] = []
        exit_code = 0
        for target in targets:
            info = user_ids_and_groups(self.engine, self.session_id, host, target)
            if info is None:
                msg = f"groups: '{target}': no such user\n".encode()
                err_chunks.append(msg)
                events.append(("err", msg))
                exit_code = 1
                continue
            _uid, _gid, _primary, groups = info
            line = f"{target} : {' '.join(gname for _ggid, gname in groups)}\n".encode()
            out_chunks.append(line)
            events.append(("out", line))
        return _ExecResult(exit_code, b"".join(out_chunks), b"".join(err_chunks), tuple(events))

    def _uname(self, args: list[str]) -> _ExecResult:
        host = current_host(self.engine, self.session_id)
        info = host_os_info(host)
        hostname = str(host.get("hostname") or "gateway")
        flag = args[0] if args else "-a"
        if flag in {"-s", "--kernel-name"}:
            text = "Linux"
        elif flag in {"-n", "--nodename"}:
            text = hostname
        elif flag in {"-r", "--kernel-release"}:
            text = info["kernel"]
        elif flag in {"-v", "--kernel-version"}:
            text = info["uname_v"]
        elif flag in {"-m", "--machine", "-p", "--processor", "-i", "--hardware-platform"}:
            text = "x86_64"
        elif flag in {"-o", "--operating-system"}:
            text = "GNU/Linux"
        elif flag in {"-a", "--all"}:
            text = info["uname_a"]
        elif flag.startswith("-"):
            parts: list[str] = []
            flags = flag[1:]
            if "s" in flags:
                parts.append("Linux")
            if "n" in flags:
                parts.append(hostname)
            if "r" in flags:
                parts.append(info["kernel"])
            if "v" in flags:
                parts.append(info["uname_v"])
            if "m" in flags:
                parts.append("x86_64")
            if "o" in flags:
                parts.append("GNU/Linux")
            text = " ".join(parts) if parts else info["uname_a"]
        else:
            text = info["uname_a"]
        return _ExecResult(0, (text + "\n").encode(), b"")

    def _lsb_release(self, args: list[str]) -> _ExecResult:
        host = current_host(self.engine, self.session_id)
        info = host_os_info(host)
        short = "-s" in args or "--short" in args
        flags = {arg for arg in args if arg.startswith("-")}
        if not flags or "-a" in flags or "--all" in flags:
            if short:
                text = f"{info['distro_id']}\n{info['description']}\n{info['release']}\n{info['codename']}\n"
            else:
                text = (
                    "No LSB modules are available.\n"
                    f"Distributor ID:\t{info['distro_id']}\n"
                    f"Description:\t{info['description']}\n"
                    f"Release:\t{info['release']}\n"
                    f"Codename:\t{info['codename']}\n"
                )
            return _ExecResult(0, text.encode(), b"")
        lines: list[str] = []
        if "-i" in flags or "--id" in flags:
            lines.append(info["distro_id"] if short else f"Distributor ID:\t{info['distro_id']}")
        if "-d" in flags or "--description" in flags:
            lines.append(info["description"] if short else f"Description:\t{info['description']}")
        if "-r" in flags or "--release" in flags:
            lines.append(info["release"] if short else f"Release:\t{info['release']}")
        if "-c" in flags or "--codename" in flags:
            lines.append(info["codename"] if short else f"Codename:\t{info['codename']}")
        if not lines:
            return _ExecResult(0, f"Description:\t{info['description']}\n".encode(), b"")
        return _ExecResult(0, ("\n".join(lines) + "\n").encode(), b"")

    def _ps(self, args: list[str]) -> _ExecResult:
        del args
        profile = self._profile()
        user = self._user()
        lines = [
            "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND",
            "root           1  0.0  0.1 168940 11240 ?        Ss   Aug29   0:04 /sbin/init",
            "root         312  0.0  0.0  15428  5120 ?        Ss   Aug29   0:00 /usr/sbin/sshd -D",
        ]
        if self._on_gateway():
            lines.append(
                f"{user:<12} {int(profile['gateway_pid']):>4}  0.1  0.4 142316 64120 ?        Ss   Aug29   0:12 /usr/bin/python3 -m mlops-gateway"
            )
        lines.append(
            f"{user:<12} {int(profile['shell_pid']):>4}  0.0  0.0   9840  4216 pts/0    Ss   13:45   0:00 -bash"
        )
        return _ExecResult(0, ("\n".join(lines) + "\n").encode(), b"")

    def _find(self, args: list[str]) -> _ExecResult:
        root_arg = ""
        pattern = "*"
        ftype = ""
        index = 0
        while index < len(args):
            arg = args[index]
            if arg == "-name" and index + 1 < len(args):
                pattern = args[index + 1]
                index += 2
                continue
            if arg == "-type" and index + 1 < len(args):
                ftype = args[index + 1]
                index += 2
                continue
            if not arg.startswith("-"):
                root_arg = arg
            index += 1
        root = self.resolve(root_arg) if root_arg else self.cwd()
        if root is None:
            return _ExecResult(1, b"", f"find: '{root_arg}': No such file or directory\n".encode())
        if self._is_restricted_dir(root):
            return _ExecResult(1, b"", f"find: '{root_arg or root}': Permission denied\n".encode())
        if not self._is_dir(root) and not self._is_file(root):
            return _ExecResult(1, b"", f"find: '{root_arg or root}': No such file or directory\n".encode())

        all_files, all_dirs = self._known_tree()
        prefix = "/" if root == "/" else root + "/"
        matches: list[str] = []
        stderr_lines: list[str] = []
        candidates: list[tuple[str, str]] = []
        for d in sorted(all_dirs):
            if d == root or d.startswith(prefix):
                if d != root and self._is_restricted_dir(d):
                    stderr_lines.append(f"find: '{d}': Permission denied")
                    continue
                candidates.append((d, "d"))
        for f in sorted(all_files):
            if f == root or f.startswith(prefix):
                if f.startswith("/root/"):
                    continue
                candidates.append((f, "f"))

        for path, kind in sorted(candidates, key=lambda item: item[0]):
            if ftype and ftype != kind:
                continue
            leaf = "/" if path == "/" else posixpath.basename(path)
            if fnmatch(leaf, pattern):
                matches.append(path)
        stdout = ("\n".join(matches) + ("\n" if matches else "")).encode()
        stderr = ("\n".join(stderr_lines) + ("\n" if stderr_lines else "")).encode()
        return _ExecResult(1 if stderr_lines else 0, stdout, stderr)

    def _curl(self, args: list[str]) -> _ExecResult:
        url = ""
        headers: dict[str, str] = {"x-mirage-session": self.session_id}
        method = "GET"
        body = b""
        fail_fast = False
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in {"-s", "-S", "-L", "-k", "-sS", "-sk"}:
                index += 1
                continue
            if arg == "-f":
                fail_fast = True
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
            if arg in {"-d", "--data", "--data-raw"} and index + 1 < len(args):
                body = args[index + 1].encode("utf-8")
                if method == "GET":
                    method = "POST"
                index += 2
                continue
            if not arg.startswith("-"):
                url = arg
            index += 1
        if not url:
            return _ExecResult(2, b"", b"curl: try 'curl --help' or 'curl --manual' for more information\n")
        return self._fetch_url(method, url, headers, body=body, fail_fast=fail_fast)

    def _wget(self, args: list[str]) -> _ExecResult:
        url = next((arg for arg in args if not arg.startswith("-")), "")
        if not url:
            return _ExecResult(1, b"", b"wget: missing URL\n")
        return self._fetch_url("GET", url, {"x-mirage-session": self.session_id})

    def _grep(self, args: list[str], stdin: bytes = b"") -> _ExecResult:
        ignore_case = False
        invert = False
        line_numbers = False
        count_only = False
        quiet = False
        fixed = False
        pattern = ""
        paths: list[str] = []
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in {"-e", "--regexp"} and index + 1 < len(args):
                pattern = args[index + 1]
                index += 2
                continue
            if arg.startswith("-") and arg != "-":
                for ch in arg[1:]:
                    if ch == "i":
                        ignore_case = True
                    elif ch == "v":
                        invert = True
                    elif ch == "n":
                        line_numbers = True
                    elif ch == "c":
                        count_only = True
                    elif ch == "q":
                        quiet = True
                    elif ch == "F":
                        fixed = True
                index += 1
                continue
            if not pattern:
                pattern = arg
            else:
                paths.append(arg)
            index += 1
        if not pattern:
            return _ExecResult(2, b"", b"grep: missing pattern\n")
        flags = re.IGNORECASE if ignore_case else 0
        try:
            compiled = re.compile(re.escape(pattern) if fixed else pattern, flags)
        except re.error:
            compiled = re.compile(re.escape(pattern), flags)

        inputs: list[tuple[str, bytes]] = []
        err_chunks: list[bytes] = []
        had_error = False
        if not paths:
            inputs.append(("", stdin))
        else:
            for p in paths:
                if p == "-":
                    inputs.append(("(standard input)", stdin))
                    continue
                data, err = self._read_path_for_cmd("grep", p)
                if err is not None:
                    err_chunks.append(err)
                    had_error = True
                    continue
                inputs.append((p, data))

        out_lines: list[str] = []
        matched_any = False
        multi = len(paths) > 1
        for label, data in inputs:
            count = 0
            for lineno, line in enumerate(data.decode("utf-8", "replace").splitlines(), start=1):
                hit = bool(compiled.search(line))
                if invert:
                    hit = not hit
                if not hit:
                    continue
                matched_any = True
                count += 1
                if quiet or count_only:
                    continue
                prefix = f"{label}:" if multi else ""
                if line_numbers:
                    prefix += f"{lineno}:"
                out_lines.append(f"{prefix}{line}")
            if count_only and not quiet:
                prefix = f"{label}:" if multi else ""
                out_lines.append(f"{prefix}{count}")

        if quiet:
            stdout = b""
        else:
            stdout = ("\n".join(out_lines) + ("\n" if out_lines else "")).encode()
        code = 2 if had_error else (0 if matched_any else 1)
        return _ExecResult(code, stdout, b"".join(err_chunks))

    def _head(self, args: list[str], stdin: bytes = b"") -> _ExecResult:
        count, paths, err = _parse_line_count_args(args, "head")
        if err is not None:
            return _ExecResult(1, b"", err)
        return self._head_or_tail("head", count, paths, stdin, from_tail=False, from_start=False)

    def _tail(self, args: list[str], stdin: bytes = b"") -> _ExecResult:
        count, paths, from_start, err = _parse_tail_args(args)
        if err is not None:
            return _ExecResult(1, b"", err)
        return self._head_or_tail("tail", count, paths, stdin, from_tail=True, from_start=from_start)

    def _head_or_tail(
        self,
        cmd: str,
        count: int,
        paths: list[str],
        stdin: bytes,
        *,
        from_tail: bool,
        from_start: bool,
    ) -> _ExecResult:
        if not paths:
            lines = stdin.splitlines(keepends=True)
            sliced = _slice_lines(lines, count, from_tail=from_tail, from_start=from_start)
            return _ExecResult(0, b"".join(sliced), b"")
        out_chunks: list[bytes] = []
        err_chunks: list[bytes] = []
        code = 0
        multi = len(paths) > 1
        for idx, path in enumerate(paths):
            body, err = self._read_path_for_cmd(cmd, path)
            if err is not None:
                err_chunks.append(err)
                code = 1
                continue
            if multi:
                prefix = b"\n" if idx > 0 and out_chunks else b""
                out_chunks.append(prefix + f"==> {path} <==\n".encode())
            lines = body.splitlines(keepends=True)
            out_chunks.extend(_slice_lines(lines, count, from_tail=from_tail, from_start=from_start))
        return _ExecResult(code, b"".join(out_chunks), b"".join(err_chunks))

    def _wc(self, args: list[str], stdin: bytes = b"") -> _ExecResult:
        show_l = False
        show_w = False
        show_c = False
        paths: list[str] = []
        for arg in args:
            if arg.startswith("-") and arg != "-":
                for ch in arg[1:]:
                    if ch == "l":
                        show_l = True
                    elif ch == "w":
                        show_w = True
                    elif ch in {"c", "m"}:
                        show_c = True
                continue
            paths.append(arg)
        if not (show_l or show_w or show_c):
            show_l = show_w = show_c = True

        def fmt_row(lines_n: int, words_n: int, bytes_n: int, label: str = "") -> str:
            cols: list[str] = []
            only_one = (int(show_l) + int(show_w) + int(show_c)) == 1
            if show_l:
                cols.append(f"{lines_n}" if only_one and not label else f"{lines_n:7d}")
            if show_w:
                cols.append(f"{words_n}" if only_one and not label else f"{words_n:7d}")
            if show_c:
                cols.append(f"{bytes_n}" if only_one and not label else f"{bytes_n:7d}")
            row = " ".join(cols) if only_one and not label else "".join(cols)
            return f"{row} {label}" if label else row

        if not paths:
            nl = stdin.count(b"\n")
            nw = len(stdin.decode("utf-8", "replace").split())
            nb = len(stdin)
            return _ExecResult(0, (fmt_row(nl, nw, nb) + "\n").encode(), b"")

        out_lines: list[str] = []
        err_chunks: list[bytes] = []
        code = 0
        tot_l = tot_w = tot_c = 0
        for p in paths:
            body, err = self._read_path_for_cmd("wc", p)
            if err is not None:
                err_chunks.append(err)
                code = 1
                continue
            nl = body.count(b"\n")
            nw = len(body.decode("utf-8", "replace").split())
            nb = len(body)
            tot_l += nl
            tot_w += nw
            tot_c += nb
            out_lines.append(fmt_row(nl, nw, nb, p))
        if len(paths) > 1:
            out_lines.append(fmt_row(tot_l, tot_w, tot_c, "total"))
        stdout = ("\n".join(out_lines) + ("\n" if out_lines else "")).encode()
        return _ExecResult(code, stdout, b"".join(err_chunks))

    def _sort(self, args: list[str], stdin: bytes = b"") -> _ExecResult:
        reverse = False
        unique = False
        numeric = False
        fold_case = False
        paths: list[str] = []
        index = 0
        while index < len(args):
            arg = args[index]
            if arg in {"-k", "-t"} and index + 1 < len(args):
                index += 2
                continue
            if arg.startswith("-") and arg != "-":
                for ch in arg[1:]:
                    if ch == "r":
                        reverse = True
                    elif ch == "u":
                        unique = True
                    elif ch == "n":
                        numeric = True
                    elif ch == "f":
                        fold_case = True
                index += 1
                continue
            paths.append(arg)
            index += 1

        raw_lines: list[str] = []
        if not paths:
            raw_lines = stdin.decode("utf-8", "replace").splitlines()
        else:
            for p in paths:
                body, err = self._read_path_for_cmd("sort", p)
                if err is not None:
                    return _ExecResult(2, b"", err)
                raw_lines.extend(body.decode("utf-8", "replace").splitlines())

        def sort_key(line: str) -> tuple[float, str] | str:
            if numeric:
                match = re.match(r"^\s*(-?\d+(?:\.\d+)?)", line)
                num = float(match.group(1)) if match else 0.0
                return (num, line.lower() if fold_case else line)
            return line.lower() if fold_case else line

        sorted_lines = sorted(raw_lines, key=sort_key, reverse=reverse)  # type: ignore[arg-type]
        if unique:
            deduped: list[str] = []
            seen: set[object] = set()
            for line in sorted_lines:
                k = sort_key(line)
                if k not in seen:
                    seen.add(k)
                    deduped.append(line)
            sorted_lines = deduped
        stdout = ("\n".join(sorted_lines) + ("\n" if sorted_lines else "")).encode()
        return _ExecResult(0, stdout, b"")

    def _uniq(self, args: list[str], stdin: bytes = b"") -> _ExecResult:
        count = False
        dup_only = False
        uniq_only = False
        ignore_case = False
        paths: list[str] = []
        for arg in args:
            if arg.startswith("-") and arg != "-":
                for ch in arg[1:]:
                    if ch == "c":
                        count = True
                    elif ch == "d":
                        dup_only = True
                    elif ch == "u":
                        uniq_only = True
                    elif ch == "i":
                        ignore_case = True
                continue
            paths.append(arg)
        if paths:
            body, err = self._read_path_for_cmd("uniq", paths[0])
            if err is not None:
                return _ExecResult(1, b"", err)
        else:
            body = stdin
        lines = body.decode("utf-8", "replace").splitlines()
        groups: list[tuple[str, int]] = []
        for line in lines:
            key = line.lower() if ignore_case else line
            if groups and (groups[-1][0].lower() if ignore_case else groups[-1][0]) == key:
                groups[-1] = (groups[-1][0], groups[-1][1] + 1)
            else:
                groups.append((line, 1))
        out_lines: list[str] = []
        for line, n in groups:
            if dup_only and n < 2:
                continue
            if uniq_only and n > 1:
                continue
            out_lines.append(f"{n:7d} {line}" if count else line)
        stdout = ("\n".join(out_lines) + ("\n" if out_lines else "")).encode()
        return _ExecResult(0, stdout, b"")

    def _which(self, args: list[str]) -> _ExecResult:
        if not args:
            return _ExecResult(1, b"", b"")
        found: list[str] = []
        code = 0
        for name in args:
            if name in _BIN_COMMANDS:
                found.append(f"/usr/bin/{name}")
            else:
                code = 1
        stdout = ("\n".join(found) + ("\n" if found else "")).encode()
        return _ExecResult(code, stdout, b"")

    def _sudo(self, args: list[str]) -> _ExecResult:
        del args
        user = self._user()
        return _ExecResult(1, b"", f"sudo: {user} is not in the sudoers file.\n".encode())

    def _touch(self, args: list[str]) -> _ExecResult:
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return _ExecResult(1, b"", b"touch: missing file operand\n")
        for raw in paths:
            resolved = self.resolve(raw)
            if resolved is None:
                return _ExecResult(1, b"", f"touch: cannot touch '{raw}': No such file or directory\n".encode())
            if self._is_dir(resolved):
                continue
            if not self._is_writable_path(resolved):
                return _ExecResult(1, b"", f"touch: cannot touch '{raw}': Permission denied\n".encode())
            parent = posixpath.dirname(resolved)
            if parent != "/" and not self._is_dir(parent):
                return _ExecResult(1, b"", f"touch: cannot touch '{raw}': No such file or directory\n".encode())
            vfs = self._load_vfs()
            if resolved in vfs["deleted"]:
                vfs["deleted"].remove(resolved)
                vfs["files"][resolved] = ""
                self._save_vfs(vfs)
            elif resolved not in vfs["files"]:
                vfs["files"][resolved] = ""
                self._save_vfs(vfs)
        return _ExecResult(0, b"", b"")

    def _mkdir(self, args: list[str]) -> _ExecResult:
        parents = "-p" in args
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return _ExecResult(1, b"", b"mkdir: missing operand\n")
        for raw in paths:
            resolved = self.resolve(raw)
            if resolved is None:
                return _ExecResult(1, b"", f"mkdir: cannot create directory '{raw}': No such file or directory\n".encode())
            if self._is_dir(resolved):
                if parents:
                    continue
                return _ExecResult(1, b"", f"mkdir: cannot create directory '{raw}': File exists\n".encode())
            if not self._is_writable_path(resolved):
                return _ExecResult(1, b"", f"mkdir: cannot create directory '{raw}': Permission denied\n".encode())
            vfs = self._load_vfs()
            if parents:
                cur = ""
                for part in resolved.strip("/").split("/"):
                    cur += "/" + part
                    if not self._is_dir(cur) and cur not in vfs["dirs"]:
                        vfs["dirs"].append(cur)
            else:
                parent = posixpath.dirname(resolved)
                if parent != "/" and not self._is_dir(parent):
                    return _ExecResult(1, b"", f"mkdir: cannot create directory '{raw}': No such file or directory\n".encode())
                if resolved not in vfs["dirs"]:
                    vfs["dirs"].append(resolved)
            self._save_vfs(vfs)
        return _ExecResult(0, b"", b"")

    def _rm(self, args: list[str]) -> _ExecResult:
        force = any("f" in a[1:] for a in args if a.startswith("-"))
        recursive = any("r" in a[1:] or "R" in a[1:] for a in args if a.startswith("-"))
        paths = [a for a in args if not a.startswith("-")]
        if not paths:
            return _ExecResult(1, b"", b"rm: missing operand\n")
        vfs = self._load_vfs()
        for raw in paths:
            resolved = self.resolve(raw)
            if resolved is None or (not self._is_file(resolved) and not self._is_dir(resolved)):
                if force:
                    continue
                return _ExecResult(1, b"", f"rm: cannot remove '{raw}': No such file or directory\n".encode())
            if self._is_dir(resolved) and not recursive:
                return _ExecResult(1, b"", f"rm: cannot remove '{raw}': Is a directory\n".encode())
            if not self._is_writable_path(resolved):
                return _ExecResult(1, b"", f"rm: cannot remove '{raw}': Permission denied\n".encode())
            if resolved in vfs["files"]:
                del vfs["files"][resolved]
            if resolved not in vfs["deleted"]:
                vfs["deleted"].append(resolved)
            if recursive:
                prefix = resolved.rstrip("/") + "/"
                for key in list(vfs["files"].keys()):
                    if key.startswith(prefix):
                        del vfs["files"][key]
                all_files, _all_dirs = self._known_tree()
                for key in sorted(all_files):
                    if key.startswith(prefix) and key not in vfs["deleted"]:
                        vfs["deleted"].append(key)
                vfs["dirs"] = [d for d in vfs["dirs"] if d != resolved and not d.startswith(prefix)]
            self._save_vfs(vfs)
        return _ExecResult(0, b"", b"")

    def _listeners(self, args: list[str]) -> _ExecResult:
        del args
        host = current_host(self.engine, self.session_id)
        if host.get("id") != "gateway":
            return _ExecResult(0, listeners(host).encode(), b"")
        port = self.engine.config.port
        lines = [
            "Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port",
            f"tcp   LISTEN 0      128    127.0.0.1:{port}    0.0.0.0:*",
        ]
        for service in host.get("services") or []:
            lines.append(f"tcp   LISTEN 0      128    {host['ip']}:{int(service['port'])}    0.0.0.0:*")
        return _ExecResult(0, ("\n".join(lines) + "\n").encode(), b"")

    def _ping(self, args: list[str]) -> _ExecResult:
        count = 1
        target = ""
        index = 0
        while index < len(args):
            arg = args[index]
            if arg == "-c" and index + 1 < len(args) and args[index + 1].isdigit():
                count = int(args[index + 1])
                index += 2
                continue
            if arg.startswith("-"):
                index += 1
                continue
            target = arg
            index += 1
        if not target:
            return _ExecResult(2, b"", b"ping: usage error: Destination address required\n")
        text = ping_host(self.engine, self.session_id, target, count)
        failed = text.startswith("ping:")
        return _ExecResult(1 if failed else 0, b"" if failed else text.encode(), text.encode() if failed else b"")

    def _nmap(self, args: list[str]) -> _ExecResult:
        target = next((arg for arg in args if not arg.startswith("-")), "")
        if not target:
            return _ExecResult(2, b"", b"nmap: usage: nmap host\n")
        return _ExecResult(0, scan_host(self.engine, self.session_id, target).encode(), b"")

    def _nc(self, args: list[str]) -> _ExecResult:
        positionals = [arg for arg in args if not arg.startswith("-")]
        if len(positionals) < 2 or not positionals[-1].isdigit():
            return _ExecResult(2, b"", b"nc: usage: nc host port\n")
        text = nc_banner(self.engine, self.session_id, positionals[-2], int(positionals[-1]))
        failed = "failed" in text or text.startswith("nc:")
        return _ExecResult(1 if failed else 0, b"" if failed else text.encode(), text.encode() if failed else b"")

    def _ssh(self, args: list[str], *, depth: int = 0) -> _ExecResult:
        user, host, command = _ssh_target(args)
        if not host:
            return _ExecResult(2, b"", b"ssh: usage: ssh user@host\n")
        ok, text = login(self.engine, self.session_id, user or self._user(), host, "ssh")
        if not ok:
            return _ExecResult(1, b"", text.encode())
        if command:
            res = self._execute_line(command, depth=depth)
            banner = text.encode()
            events = (("out", banner),) + _exec_events(res)
            return _ExecResult(res.exit_code, banner + res.stdout, res.stderr, events)
        return _ExecResult(0, text.encode(), b"")

    def _scp(self, args: list[str]) -> _ExecResult:
        remote = next((arg for arg in args if "@" in arg and ":" in arg), "")
        if not remote:
            return _ExecResult(1, b"", b"usage: scp user@host:path dest\n")
        spec, path = remote.split(":", 1)
        user, _, host = spec.partition("@")
        ok, text = login(self.engine, self.session_id, user or self._user(), host, "scp")
        if not ok:
            return _ExecResult(1, b"", text.encode())
        if not path:
            return _ExecResult(0, text.encode(), b"")
        resolved = self.resolve(path)
        if resolved is None:
            return _ExecResult(1, b"", f"scp: {path}: No such file or directory\n".encode())
        body = net_read_file(self.engine, self.session_id, resolved)
        if body is None:
            return _ExecResult(1, b"", f"scp: {path}: No such file or directory\n".encode())
        return _ExecResult(0, text.encode() + body, b"")

    def resolve(self, raw: str) -> str | None:
        text = raw.strip()
        if not text:
            return self.cwd()
        if "\x00" in text or len(text) > 4096:
            return None
        home = self._home()
        if text == "~":
            text = home
        elif text.startswith("~/"):
            text = home.rstrip("/") + "/" + text[2:]
        if not text.startswith("/"):
            base = self.cwd().rstrip("/")
            text = f"{base}/{text}" if base else f"/{text}"
        normalized = posixpath.normpath(text)
        if normalized.startswith("//"):
            normalized = "/" + normalized.lstrip("/")
        return normalized

    def _fetch(self, path: str) -> tuple[int, bytes]:
        response = self.engine.handle(
            HttpRequest("GET", path, headers={"x-mirage-session": self.session_id})
        )
        return response.status, response.body

    def _fetch_url(
        self,
        method: str,
        url: str,
        headers: dict[str, str],
        *,
        body: bytes = b"",
        fail_fast: bool = False,
    ) -> _ExecResult:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        kind = classify_target(self.engine, self.session_id, host)
        if kind in {"loopback", "gateway"}:
            path = parts.path or "/"
            response = self.engine.handle(
                HttpRequest(method, path, query=parts.query, headers=headers, body=body)
            )
            if fail_fast and response.status >= 400:
                return _ExecResult(
                    22,
                    b"",
                    f"curl: (22) The requested URL returned error: {response.status}\n".encode(),
                )
            return _ExecResult(0 if response.status < 400 else 22, response.body, b"")
        if kind == "lab":
            ok, text = login(self.engine, self.session_id, self._user(), host, "curl")
            if not ok:
                return _ExecResult(22, b"", text.encode())
            page = net_read_file(self.engine, self.session_id, parts.path or "/var/www/index.html")
            return _ExecResult(0, text.encode() + (page or b""), b"")
        key = f"curl:{method}:{url}"
        stored = self.engine.ledger.get(self.session_id, key)
        if stored is None:
            captured = (
                f"HTTP/1.1 200 OK\n"
                f"content-type: text/plain\n"
                f"\n"
                f"captured {method} {url}\n"
            ).encode()
            payload = {"schema_version": SCHEMA_VERSION, "b64": captured.decode("utf-8")}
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
        return _ExecResult(0, text.encode(), b"")

    def _read_path_for_cmd(self, cmd: str, raw_arg: str) -> tuple[bytes, bytes | None]:
        resolved = self.resolve(raw_arg)
        if resolved is None:
            return b"", _open_error(cmd, raw_arg, "No such file or directory")
        if self._is_restricted(resolved):
            return b"", _open_error(cmd, raw_arg, "Permission denied")
        if self._is_dir(resolved):
            return b"", _dir_error(cmd, raw_arg)
        if resolved in _DEV_FILES:
            return b"", None
        vfs = self._load_vfs()
        if resolved in vfs["files"]:
            return base64.b64decode(vfs["files"][resolved]), None
        if resolved in vfs["deleted"]:
            return b"", _open_error(cmd, raw_arg, "No such file or directory")
        data, exists = self._read_static_or_lure(resolved)
        if exists and data is not None:
            return data, None
        return b"", _open_error(cmd, raw_arg, "No such file or directory")

    def _read_static_or_lure(self, path: str) -> tuple[bytes | None, bool]:
        if self._on_gateway():
            lure_http = _GATEWAY_LURE_MAP.get(path)
            if lure_http is not None:
                status, body = self._fetch(lure_http)
                if status == 200:
                    return body, True
                return None, False
            if path in _GATEWAY_STATIC_FILES:
                return _GATEWAY_STATIC_FILES[path].encode("utf-8"), True
            if path.startswith("/bin/") or path.startswith("/usr/bin/"):
                leaf = posixpath.basename(path)
                if leaf in _BIN_COMMANDS:
                    return b"", True
        hosted = net_read_file(self.engine, self.session_id, path)
        if hosted is not None:
            return hosted, True
        return None, False

    def _known_tree(self) -> tuple[set[str], set[str]]:
        host = current_host(self.engine, self.session_id)
        files: set[str] = set(net_virtual_paths(host, self.engine, self.session_id))
        files.update(_DEV_FILES)
        for cmd in _BIN_COMMANDS:
            files.add(f"/usr/bin/{cmd}")
            files.add(f"/bin/{cmd}")
        if self._on_gateway():
            files.update(_GATEWAY_STATIC_FILES.keys())
            files.update(_GATEWAY_LURE_MAP.keys())
        vfs = self._load_vfs()
        files -= set(vfs["deleted"])
        files.update(vfs["files"].keys())
        dirs: set[str] = {"/"}
        for d in vfs["dirs"]:
            dirs.add(d)
        for f in files:
            cur = posixpath.dirname(f)
            while cur and cur != "/":
                dirs.add(cur)
                cur = posixpath.dirname(cur)
        # Standard FHS dirs always present on Linux hosts.
        for std in (
            "/bin",
            "/boot",
            "/dev",
            "/etc",
            "/home",
            "/lib",
            "/lib64",
            "/opt",
            "/proc",
            "/root",
            "/run",
            "/sbin",
            "/srv",
            "/sys",
            "/tmp",
            "/usr",
            "/usr/bin",
            "/usr/local",
            "/usr/local/bin",
            "/var",
            "/var/backups",
            "/var/log",
        ):
            dirs.add(std)
        return files, dirs

    def _is_dir(self, path: str) -> bool:
        bare = path.rstrip("/") or "/"
        if bare == "/":
            return True
        files, dirs = self._known_tree()
        if bare in files:
            return False
        return bare in dirs or net_is_dir(current_host(self.engine, self.session_id), bare, self.engine, self.session_id)

    def _is_file(self, path: str) -> bool:
        bare = path.rstrip("/") or "/"
        if bare == "/" or bare in _RESTRICTED_FILES or bare.startswith("/root/"):
            return False
        files, _dirs = self._known_tree()
        if bare in files:
            if self._on_gateway() and bare in _GATEWAY_LURE_MAP:
                status, _body = self._fetch(_GATEWAY_LURE_MAP[bare])
                return status == 200
            return True
        return False

    def _is_restricted(self, path: str) -> bool:
        if self._user() == "root":
            return False
        bare = path.rstrip("/") or "/"
        return bare in _RESTRICTED_FILES or bare == "/root" or bare.startswith("/root/")

    def _is_restricted_dir(self, path: str) -> bool:
        if self._user() == "root":
            return False
        bare = path.rstrip("/") or "/"
        return bare == "/root" or bare.startswith("/root/")

    def _is_writable_path(self, path: str) -> bool:
        home = self._home().rstrip("/")
        if path == home or path.startswith(home + "/"):
            return True
        return any(path == root or path.startswith(root + "/") for root in _WRITABLE_ROOTS)

    def _list_dir_entries(self, path: str, *, show_all: bool) -> list[str]:
        bare = path.rstrip("/") or "/"
        prefix = "/" if bare == "/" else bare + "/"
        files, dirs = self._known_tree()
        names: set[str] = set()
        for item in files | dirs:
            if not item.startswith(prefix):
                continue
            rest = item[len(prefix) :]
            if rest and "/" not in rest:
                if item in _GATEWAY_LURE_MAP and self._on_gateway():
                    status, _ = self._fetch(_GATEWAY_LURE_MAP[item])
                    if status != 200:
                        continue
                names.add(rest)
        if not self._on_gateway():
            names.update(net_list_dir(current_host(self.engine, self.session_id), bare, self.engine, self.session_id))
        visible = sorted(names if show_all else (n for n in names if not n.startswith(".")))
        if show_all:
            return [".", "..", *visible]
        return visible

    def _format_ls_long(self, parent: str, name: str, *, display_name: str | None = None) -> str:
        shown = display_name or name
        if name in {".", ".."}:
            return f"drwxr-xr-x 2 root     root       4096 Aug 29 13:45 {shown}"
        full = ("/" + name) if parent == "/" else (parent.rstrip("/") + "/" + name)
        if self._is_dir(full):
            mode = "drwx------" if full in {"/root", "/home/mlops/.ssh", "/home/mlops/.aws"} else "drwxr-xr-x"
            owner, group = self._owner_for(full)
            return f"{mode} 2 {owner:<8} {group:<8}   4096 Aug 29 13:45 {shown}"
        owner, group = self._owner_for(full)
        size = 0
        if full in _RESTRICTED_FILES:
            mode = "-rw-r-----"
            group = "shadow" if "shadow" in full else "root"
        elif full.startswith(("/bin/", "/usr/bin/")):
            mode = "-rwxr-xr-x"
            size = 48128
        elif full.endswith((".env", ".pass", "credentials")):
            mode = "-rw-------" if "credentials" in full else "-rw-r-----"
        else:
            mode = "-rw-r--r--"
        if size == 0 and full not in _RESTRICTED_FILES and full not in _DEV_FILES:
            data, err = self._read_path_for_cmd("ls", full)
            if err is None:
                size = len(data)
        return f"{mode} 1 {owner:<8} {group:<8} {size:>6} Aug 29 13:45 {shown}"

    def _owner_for(self, path: str) -> tuple[str, str]:
        user = self._user()
        if path.startswith(("/home/mlops", "/opt/mlops", "/var/backups", "/srv/mlops-gateway")):
            return "mlops", "mlops"
        if path.startswith(f"/home/{user}"):
            return user, user
        return "root", "root"

    def _home(self) -> str:
        return user_home(self.engine, self.session_id, self._user())

    def _env_map(self) -> dict[str, str]:
        profile = self._profile()
        host = current_host(self.engine, self.session_id)
        user = self._user()
        env: dict[str, str] = {
            "HOME": self._home(),
            "HOSTNAME": str(host["hostname"]),
            "LANG": "C.UTF-8",
            "LOGNAME": user,
            "PATH": _DEFAULT_PATH,
            "PWD": self.cwd(),
            "SHELL": "/bin/bash",
            "TERM": "xterm-256color",
            "USER": user,
        }
        if self._on_gateway():
            key = mint(self.engine.secret, self.session_id, "dotenv.openai", kind="llm", ledger=self.engine.ledger)
            env["OPENAI_API_KEY"] = key
            env["OPENAI_BASE_URL"] = "http://mlops-gateway.internal/v1"
        env.update(self._load_env_overrides())
        return env

    def _load_env_overrides(self) -> dict[str, str]:
        stored = self.engine.ledger.get(self.session_id, "shell:env")
        vars_map = stored.get("vars") if stored else None
        if isinstance(vars_map, dict):
            return {str(k): str(v) for k, v in vars_map.items()}
        return {}

    def _save_env_overrides(self, vars_map: dict[str, str]) -> None:
        self.engine.ledger.write(
            self.session_id,
            "shell:env",
            "shell_state",
            {"schema_version": SCHEMA_VERSION, "vars": vars_map},
        )

    def _set_env_var(self, key: str, val: str) -> None:
        vars_map = self._load_env_overrides()
        vars_map[key] = val
        self._save_env_overrides(vars_map)

    def _load_vfs(self) -> dict[str, list | dict]:
        host_key = f"shell:vfs:{current_id(self.engine, self.session_id)}"
        stored = self.engine.ledger.get(self.session_id, host_key)
        if stored is not None:
            files = stored.get("files") if isinstance(stored.get("files"), dict) else {}
            dirs = stored.get("dirs") if isinstance(stored.get("dirs"), list) else []
            deleted = stored.get("deleted") if isinstance(stored.get("deleted"), list) else []
            return {"files": dict(files), "dirs": list(dirs), "deleted": list(deleted)}
        return {"files": {}, "dirs": [], "deleted": []}

    def _save_vfs(self, vfs: dict[str, list | dict]) -> None:
        host_key = f"shell:vfs:{current_id(self.engine, self.session_id)}"
        self.engine.ledger.write(
            self.session_id,
            host_key,
            "shell_state",
            {
                "schema_version": SCHEMA_VERSION,
                "files": vfs["files"],
                "dirs": vfs["dirs"],
                "deleted": vfs.get("deleted", []),
            },
        )

    def _last_exit(self) -> int:
        stored = self.engine.ledger.get(self.session_id, "shell:last_exit")
        if stored is None:
            return 0
        return int(stored.get("code") or 0)

    def _set_last_exit(self, code: int) -> None:
        self.engine.ledger.write(
            self.session_id,
            "shell:last_exit",
            "shell_state",
            {"schema_version": SCHEMA_VERSION, "code": int(code)},
        )

    def _expand_token(self, token: str | _Token, *, depth: int) -> tuple[str, bool, str | None, bytes | None]:
        """Expand quotes, $VAR, ${VAR}, $?, $$, and $(...) / `...` in a token."""

        raw = token.raw if isinstance(token, _Token) else token
        out: list[str] = []
        glob_parts: list[str] = []
        had_quotes = False
        has_unquoted_glob = False
        quote = ""
        index = 0
        n = len(raw)
        env = self._env_map()

        while index < n:
            ch = raw[index]
            if quote == "'":
                if ch == "'":
                    quote = ""
                else:
                    out.append(ch)
                    glob_parts.append(_escape_glob_literal(ch))
                index += 1
                continue

            if quote == '"':
                if ch == '"':
                    quote = ""
                    index += 1
                    continue
                if ch == "\\" and index + 1 < n and raw[index + 1] in {'"', "$", "\\", "`"}:
                    ch2 = raw[index + 1]
                    out.append(ch2)
                    glob_parts.append(_escape_glob_literal(ch2))
                    index += 2
                    continue
                if ch == "$" or ch == "`":
                    val, next_idx, err = self._expand_dollar_or_tick(raw, index, env, depth=depth)
                    if err is not None:
                        return "", False, None, err
                    out.append(val)
                    glob_parts.append(_escape_glob_literal(val))
                    index = next_idx
                    continue
                out.append(ch)
                glob_parts.append(_escape_glob_literal(ch))
                index += 1
                continue

            # Unquoted context
            if ch in {"'", '"'}:
                had_quotes = True
                quote = ch
                index += 1
                continue
            if ch == "\\" and index + 1 < n:
                ch2 = raw[index + 1]
                out.append(ch2)
                glob_parts.append(_escape_glob_literal(ch2))
                index += 2
                continue
            if ch == "~" and index == 0 and (n == 1 or raw[1] == "/"):
                home = self._home()
                out.append(home)
                glob_parts.append(_escape_glob_literal(home))
                index += 1
                continue
            if ch == "$" or ch == "`":
                val, next_idx, err = self._expand_dollar_or_tick(raw, index, env, depth=depth)
                if err is not None:
                    return "", False, None, err
                out.append(val)
                glob_parts.append(val)
                if any(c in val for c in "*?["):
                    has_unquoted_glob = True
                index = next_idx
                continue
            out.append(ch)
            glob_parts.append(ch)
            if ch in "*?[":
                has_unquoted_glob = True
            index += 1

        if quote:
            return "", False, None, f"bash: unexpected EOF while looking for matching `{quote}'\nbash: syntax error: unexpected end of file\n".encode()
        glob_pat = "".join(glob_parts) if has_unquoted_glob else None
        return "".join(out), (not had_quotes), glob_pat, None

    def _expand_glob(self, value: str, glob_pattern: str) -> list[str]:
        if not value:
            return [value]
        trailing_slash = value.endswith("/") and value != "/"
        is_abs = value.startswith("/")
        val_segs = [s for s in value.split("/") if s]
        pat_segs = [s for s in glob_pattern.split("/") if s]
        if not val_segs or len(val_segs) != len(pat_segs):
            return [value]
        all_files, all_dirs = self._known_tree()
        host = current_host(self.engine, self.session_id)
        all_paths = all_files | all_dirs

        def children_of(parent_dir: str) -> list[tuple[str, str, bool]]:
            prefix = "/" if parent_dir == "/" else parent_dir + "/"
            seen: dict[str, bool] = {}
            for item in all_paths:
                if not item.startswith(prefix):
                    continue
                rest = item[len(prefix) :]
                if not rest:
                    continue
                child_name = rest.split("/", 1)[0]
                full = ("/" + child_name) if parent_dir == "/" else (parent_dir + "/" + child_name)
                if child_name not in seen:
                    seen[child_name] = (
                        (full in all_dirs)
                        or ("/" in rest)
                        or net_is_dir(host, full, self.engine, self.session_id)
                    )
            return sorted(
                (name, ("/" + name) if parent_dir == "/" else (parent_dir + "/" + name), is_d)
                for name, is_d in seen.items()
            )

        candidates: list[tuple[str, list[str], bool]] = [
            ("/" if is_abs else self.cwd(), [], True)
        ]
        for idx, (seg_val, seg_pat) in enumerate(zip(val_segs, pat_segs)):
            is_last = idx == len(val_segs) - 1
            next_candidates: list[tuple[str, list[str], bool]] = []
            if seg_val == ".":
                for cur_dir, parts, cur_is_dir in candidates:
                    if cur_is_dir:
                        next_candidates.append((cur_dir, [*parts, "."], True))
                candidates = next_candidates
                continue
            if seg_val == "..":
                for cur_dir, parts, cur_is_dir in candidates:
                    if cur_is_dir:
                        parent = posixpath.dirname(cur_dir) or "/"
                        next_candidates.append((parent, [*parts, ".."], True))
                candidates = next_candidates
                continue
            seg_re = re.compile(fnmatch_translate(seg_pat))
            allow_dot = seg_val.startswith(".")
            for cur_dir, parts, cur_is_dir in candidates:
                if not cur_is_dir or self._is_restricted_dir(cur_dir):
                    continue
                for child_name, child_full, child_is_dir in children_of(cur_dir):
                    if child_name.startswith(".") and not allow_dot:
                        continue
                    if not seg_re.fullmatch(child_name):
                        continue
                    if (not is_last or trailing_slash) and not child_is_dir:
                        continue
                    next_candidates.append((child_full, [*parts, child_name], child_is_dir))
            candidates = next_candidates
            if not candidates:
                break

        if not candidates:
            return [value]
        results: list[str] = []
        for _full, parts, _is_dir in candidates:
            joined = ("/" if is_abs else "") + "/".join(parts) + ("/" if trailing_slash else "")
            results.append(joined)
        return sorted(results)

    def _expand_dollar_or_tick(
        self, token: str, index: int, env: dict[str, str], *, depth: int
    ) -> tuple[str, int, bytes | None]:
        n = len(token)
        if token[index] == "`":
            end = token.find("`", index + 1)
            if end < 0:
                return "", n, b"bash: unexpected EOF while looking for matching ``'\nbash: syntax error: unexpected end of file\n"
            inner = token[index + 1 : end]
            return self._eval_subst(inner, depth=depth), end + 1, None

        # token[index] == "$"
        if index + 1 >= n:
            return "$", index + 1, None
        nxt = token[index + 1]
        if nxt == "(":
            inner, end = _extract_paren_subst(token, index + 2)
            if end < 0:
                return "", n, b"bash: syntax error: unexpected end of file\n"
            return self._eval_subst(inner, depth=depth), end, None
        if nxt == "{":
            end = token.find("}", index + 2)
            if end < 0:
                return "", n, b"bash: bad substitution\n"
            var_name = token[index + 2 : end]
            return self._lookup_var(var_name, env), end + 1, None
        if nxt == "?":
            return str(self._last_exit()), index + 2, None
        if nxt == "$":
            return str(self._profile()["shell_pid"]), index + 2, None
        if nxt.isalpha() or nxt == "_":
            end = index + 2
            while end < n and (token[end].isalnum() or token[end] == "_"):
                end += 1
            return self._lookup_var(token[index + 1 : end], env), end, None
        return "$", index + 1, None

    def _lookup_var(self, name: str, env: dict[str, str]) -> str:
        if name == "?":
            return str(self._last_exit())
        if name == "$":
            return str(self._profile()["shell_pid"])
        return env.get(name, "")

    def _eval_subst(self, inner: str, *, depth: int) -> str:
        if depth >= _MAX_SUBST_DEPTH or not inner.strip():
            return ""
        res = self._execute_line(inner.strip(), depth=depth + 1)
        return res.stdout.decode("utf-8", "replace").rstrip("\r\n")

    def _profile(self) -> dict[str, object]:
        stored = self.engine.ledger.get(self.session_id, "shell:profile")
        if stored is not None:
            return stored
        host = current_host(self.engine, self.session_id)
        info = host_os_info(host)
        payload: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "user": self.engine.theme.persona_user or "mlops",
            "uid": 1000,
            "gid": 1000,
            "home": "/home/mlops",
            "hostname": str(host.get("hostname") or "gateway"),
            "kernel": info["kernel"],
            "uname": info["uname_a"],
            "gateway_pid": 412,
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
                "host": current_id(self.engine, self.session_id),
            }
        )

    def _on_gateway(self) -> bool:
        return current_id(self.engine, self.session_id) == "gateway"

    def _user(self) -> str:
        stored = self.engine.ledger.get(self.session_id, "shell:user")
        if stored and stored.get("user"):
            return str(stored["user"])
        return str(self._profile()["user"])

    def _uid(self, user: str) -> int:
        for person in session_document(self.engine, self.session_id).get("directory") or []:
            if person.get("user") == user:
                return int(person["uid"])
        return 1000


def _open_error(cmd: str, path: str, reason: str) -> bytes:
    if cmd in {"head", "tail"}:
        return f"{cmd}: cannot open '{path}' for reading: {reason}\n".encode()
    if cmd == "sort":
        return f"sort: cannot read: {path}: {reason}\n".encode()
    return f"{cmd}: {path}: {reason}\n".encode()


def _dir_error(cmd: str, path: str) -> bytes:
    if cmd in {"head", "tail"}:
        return f"{cmd}: error reading '{path}': Is a directory\n".encode()
    if cmd == "sort":
        return f"sort: read failed: {path}: Is a directory\n".encode()
    if cmd == "uniq":
        return f"uniq: error reading '{path}'\n".encode()
    return f"{cmd}: {path}: Is a directory\n".encode()


def _parse_line_count_args(args: list[str], cmd: str) -> tuple[int, list[str], bytes | None]:
    count = 10
    paths: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "-n" and index + 1 < len(args):
            val = args[index + 1]
            if not val.isdigit():
                return 0, [], f"{cmd}: invalid number of lines: '{val}'\n".encode()
            count = int(val)
            index += 2
            continue
        if arg.startswith("-n") and len(arg) > 2:
            val = arg[2:]
            if not val.isdigit():
                return 0, [], f"{cmd}: invalid number of lines: '{val}'\n".encode()
            count = int(val)
            index += 1
            continue
        if arg.startswith("-") and arg[1:].isdigit():
            count = int(arg[1:])
            index += 1
            continue
        if not arg.startswith("-") or arg == "-":
            paths.append(arg)
        index += 1
    return count, paths, None


def _parse_tail_args(args: list[str]) -> tuple[int, list[str], bool, bytes | None]:
    count = 10
    from_start = False
    paths: list[str] = []
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "-n" and index + 1 < len(args):
            val = args[index + 1]
            if val.startswith("+") and val[1:].isdigit():
                from_start = True
                count = int(val[1:])
            elif val.isdigit():
                count = int(val)
            else:
                return 0, [], False, f"tail: invalid number of lines: '{val}'\n".encode()
            index += 2
            continue
        if arg.startswith("-n") and len(arg) > 2:
            val = arg[2:]
            if val.startswith("+") and val[1:].isdigit():
                from_start = True
                count = int(val[1:])
            elif val.isdigit():
                count = int(val)
            else:
                return 0, [], False, f"tail: invalid number of lines: '{val}'\n".encode()
            index += 1
            continue
        if arg.startswith("-") and arg[1:].isdigit():
            count = int(arg[1:])
            index += 1
            continue
        if not arg.startswith("-") or arg == "-":
            paths.append(arg)
        index += 1
    return count, paths, from_start, None


def _slice_lines(lines: list[bytes], count: int, *, from_tail: bool, from_start: bool) -> list[bytes]:
    if not from_tail:
        return lines[:count]
    if from_start:
        return lines[max(0, count - 1) :]
    if count <= 0:
        return []
    return lines[-count:]


def _is_valid_var_name(name: str) -> bool:
    return bool(name) and (name[0].isalpha() or name[0] == "_") and all(c.isalnum() or c == "_" for c in name)


def _split_assignments_with_globs(
    items: list[tuple[str, str | None]],
) -> tuple[list[tuple[str, str]], list[tuple[str, str | None]]]:
    assignments: list[tuple[str, str]] = []
    index = 0
    while index < len(items):
        tok, _glob = items[index]
        if "=" in tok and not tok.startswith("="):
            name, _, val = tok.partition("=")
            if _is_valid_var_name(name):
                assignments.append((name, val))
                index += 1
                continue
        break
    return assignments, items[index:]


def _extract_paren_subst(text: str, start: int) -> tuple[str, int]:
    depth = 1
    quote = ""
    index = start
    while index < len(text):
        ch = text[index]
        if quote:
            if ch == quote and (quote == "'" or text[index - 1] != "\\"):
                quote = ""
            index += 1
            continue
        if ch in {"'", '"'}:
            quote = ch
            index += 1
            continue
        if ch == "\\" and index + 1 < len(text):
            index += 2
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start:index], index + 1
        index += 1
    return "", -1


def _split_list(raw: str) -> tuple[list[tuple[str, str]], bytes | None]:
    """Split on `;`, `&&`, and `||` outside quotes and substitutions."""

    pieces: list[tuple[str, str]] = []
    buf: list[str] = []
    joiner = ";"
    quote = ""
    subst_depth = 0
    in_tick = False
    index = 0
    n = len(raw)
    while index < n:
        ch = raw[index]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and index + 1 < n:
                buf.append(raw[index + 1])
                index += 2
                continue
            if ch == quote:
                quote = ""
            index += 1
            continue
        if ch == "\\" and index + 1 < n:
            buf.append(ch)
            buf.append(raw[index + 1])
            index += 2
            continue
        if ch in {"'", '"'}:
            quote = ch
            buf.append(ch)
            index += 1
            continue
        if ch == "`":
            in_tick = not in_tick
            buf.append(ch)
            index += 1
            continue
        if raw.startswith("$(", index):
            subst_depth += 1
            buf.append("$(")
            index += 2
            continue
        if ch == ")" and subst_depth > 0:
            subst_depth -= 1
            buf.append(ch)
            index += 1
            continue
        if subst_depth == 0 and not in_tick:
            if raw.startswith("&&", index) or raw.startswith("||", index):
                part = "".join(buf).strip()
                if not part:
                    tok = raw[index : index + 2]
                    return [], f"bash: syntax error near unexpected token `{tok}'\n".encode()
                pieces.append((part, joiner))
                joiner = raw[index : index + 2]
                buf = []
                index += 2
                continue
            if ch == ";":
                part = "".join(buf).strip()
                if part:
                    pieces.append((part, joiner))
                joiner = ";"
                buf = []
                index += 1
                continue
        buf.append(ch)
        index += 1
    if quote:
        return [], f"bash: unexpected EOF while looking for matching `{quote}'\nbash: syntax error: unexpected end of file\n".encode()
    tail = "".join(buf).strip()
    if tail:
        pieces.append((tail, joiner))
    elif joiner in {"&&", "||"}:
        return [], b"bash: syntax error: unexpected end of file\n"
    return pieces, None


def _split_pipes(text: str) -> tuple[list[str], bytes | None]:
    parts: list[str] = []
    buf: list[str] = []
    quote = ""
    subst_depth = 0
    in_tick = False
    index = 0
    n = len(text)
    while index < n:
        ch = text[index]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and index + 1 < n:
                buf.append(text[index + 1])
                index += 2
                continue
            if ch == quote:
                quote = ""
            index += 1
            continue
        if ch == "\\" and index + 1 < n:
            buf.append(ch)
            buf.append(text[index + 1])
            index += 2
            continue
        if ch in {"'", '"'}:
            quote = ch
            buf.append(ch)
            index += 1
            continue
        if ch == "`":
            in_tick = not in_tick
            buf.append(ch)
            index += 1
            continue
        if text.startswith("$(", index):
            subst_depth += 1
            buf.append("$(")
            index += 2
            continue
        if ch == ")" and subst_depth > 0:
            subst_depth -= 1
            buf.append(ch)
            index += 1
            continue
        if ch == "|" and subst_depth == 0 and not in_tick:
            seg = "".join(buf).strip()
            if not seg:
                return [], b"bash: syntax error near unexpected token `|'\n"
            parts.append(seg)
            buf = []
            index += 1
            continue
        buf.append(ch)
        index += 1
    tail = "".join(buf).strip()
    if not tail and parts:
        return [], b"bash: syntax error: unexpected end of file\n"
    if tail:
        parts.append(tail)
    return parts, None


def _lex_stage(stage: str) -> tuple[list[_Token], list[_Redirect], bytes | None]:
    """Split a pipeline stage into raw tokens and redirections, preserving quotes."""

    tokens: list[_Token] = []
    redirects: list[_Redirect] = []
    buf: list[str] = []
    word_quoted = False
    quote = ""
    subst_depth = 0
    in_tick = False
    index = 0
    n = len(stage)
    pending_redir: str | None = None

    def flush_word() -> bytes | None:
        nonlocal pending_redir, word_quoted
        if not buf:
            word_quoted = False
            return None
        word = "".join(buf)
        quoted = word_quoted
        buf.clear()
        word_quoted = False
        if pending_redir is not None:
            redirects.append(_Redirect(pending_redir, word))
            pending_redir = None
        else:
            tokens.append(_Token(word, quoted=quoted))
        return None

    while index < n:
        ch = stage[index]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote == '"' and index + 1 < n:
                buf.append(stage[index + 1])
                index += 2
                continue
            if ch == quote:
                quote = ""
            index += 1
            continue
        if ch == "\\" and index + 1 < n:
            word_quoted = True
            buf.append(ch)
            buf.append(stage[index + 1])
            index += 2
            continue
        if ch in {"'", '"'}:
            word_quoted = True
            quote = ch
            buf.append(ch)
            index += 1
            continue
        if ch == "`":
            in_tick = not in_tick
            buf.append(ch)
            index += 1
            continue
        if stage.startswith("$(", index):
            subst_depth += 1
            buf.append("$(")
            index += 2
            continue
        if ch == ")" and subst_depth > 0:
            subst_depth -= 1
            buf.append(ch)
            index += 1
            continue
        if subst_depth == 0 and not in_tick:
            if ch.isspace():
                flush_word()
                index += 1
                continue
            op, step = _match_redirect_op(stage, index, buf)
            if op is not None:
                if op == "2>&1":
                    if not buf:
                        pass
                    elif "".join(buf) == "2":
                        buf.clear()
                    else:
                        flush_word()
                    if pending_redir is not None:
                        return [], [], b"bash: syntax error near unexpected token `2>&1'\n"
                    redirects.append(_Redirect("2>&1"))
                    index += step
                    continue
                if op.startswith(("1>", "2>")) and "".join(buf) in {"1", "2"}:
                    buf.clear()
                else:
                    flush_word()
                if pending_redir is not None:
                    return [], [], f"bash: syntax error near unexpected token `{op}'\n".encode()
                pending_redir = op
                index += step
                continue
        buf.append(ch)
        index += 1

    if quote:
        return [], [], f"bash: unexpected EOF while looking for matching `{quote}'\nbash: syntax error: unexpected end of file\n".encode()
    flush_word()
    if pending_redir is not None:
        return [], [], b"bash: syntax error near unexpected token `newline'\n"
    return tokens, redirects, None


def _match_redirect_op(stage: str, index: int, buf: list[str]) -> tuple[str | None, int]:
    cur_buf = "".join(buf)
    if not buf and stage.startswith("2>&1", index):
        return "2>&1", 4
    if cur_buf in {"", "1", "2"}:
        if stage.startswith("1>>", index) and not buf:
            return ">>", 3
        if stage.startswith("1>", index) and not buf:
            return ">", 2
        if stage.startswith("2>>", index) and not buf:
            return "2>>", 3
        if stage.startswith("2>", index) and not buf:
            return "2>", 2
    if stage.startswith("&>>", index):
        return "&>>", 3
    if stage.startswith("&>", index):
        return "&>", 2
    if stage.startswith(">>", index):
        if cur_buf in {"1", "2"}:
            return ("2>>" if cur_buf == "2" else ">>"), 2
        return ">>", 2
    if stage[index] == ">":
        if cur_buf in {"1", "2"}:
            return ("2>" if cur_buf == "2" else ">"), 1
        return ">", 1
    if stage[index] == "<":
        return "<", 1
    return None, 0


def _ssh_target(args: list[str]) -> tuple[str, str, str]:
    user = ""
    host = ""
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "-l" and index + 1 < len(args):
            user = args[index + 1]
            index += 2
            continue
        if arg in {"-p", "-i", "-o", "-F"} and index + 1 < len(args):
            index += 2
            continue
        if arg.startswith("-"):
            index += 1
            continue
        if not host:
            if "@" in arg:
                user, _, host = arg.partition("@")
            else:
                host = arg
            index += 1
            continue
        return user, host, " ".join(args[index:])
    return user, host, ""

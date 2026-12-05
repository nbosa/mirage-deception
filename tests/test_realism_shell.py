"""Tests for realism-v2 shell and LLM lure improvements (every tell covered)."""

from __future__ import annotations

import json
import re
import socket

from mirage.credentials import attribute
from mirage.shell import Shell
from mirage.shellfront import running_shell
from tests.conftest import request


def _until_prompt(sock: socket.socket) -> bytes:
    data = b""
    while not data.endswith(b"$ "):
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    return data


def _tcp_exchange(host: str, port: int, commands: list[str]) -> list[bytes]:
    replies: list[bytes] = []
    sock = socket.create_connection((host, port), timeout=5)
    try:
        sock.settimeout(5)
        _until_prompt(sock)
        for cmd in commands:
            sock.sendall((cmd + "\n").encode("utf-8"))
            replies.append(_until_prompt(sock))
    finally:
        sock.close()
    return replies


def test_tell1_per_connection_opaque_tcp_session_isolation(engine):
    with running_shell(engine, "127.0.0.1", 0) as server:
        host, port = server.getsockname()[:2]
        out1 = _tcp_exchange(
            host,
            port,
            [
                "cd /var/log",
                "export CONN_TAG=only_one",
                "echo conn1_only > /tmp/conn1.txt",
                "env",
                "history",
            ],
        )
        out2 = _tcp_exchange(
            host,
            port,
            [
                "pwd",
                "echo $CONN_TAG",
                "cat /tmp/conn1.txt",
                "env",
                "history",
            ],
        )

    # Connection 2 has its own cwd, env, vfs, and history.
    assert b"/home/mlops\n" in out2[0]
    assert b"only_one" not in out2[1]
    assert b"No such file or directory" in out2[2]
    assert b"cd /var/log" not in out2[4]
    assert b"only_one" not in out2[4]

    # Tokens emitted in each connection derive from their own opaque session ID.
    key1 = next(
        line.split("=", 1)[1]
        for line in out1[3].decode().splitlines()
        if line.startswith("OPENAI_API_KEY=")
    )
    key2 = next(
        line.split("=", 1)[1]
        for line in out2[3].decode().splitlines()
        if line.startswith("OPENAI_API_KEY=")
    )
    assert key1 != key2
    attr1 = attribute(engine.secret, key1)
    attr2 = attribute(engine.secret, key2)
    assert attr1 is not None and attr2 is not None
    assert attr1.session_id != attr2.session_id
    assert attr1.session_id != "tcp" and attr2.session_id != "tcp"


def test_tell2_bash_accurate_errors_pipes_redirection_lists_and_vars(engine):
    shell = Shell(engine, "sess-bash")

    # Bash-accurate error messages.
    missing_cmd = shell.run("totally_missing_cmd")
    assert missing_cmd.exit_code == 127
    assert missing_cmd.output == b"bash: totally_missing_cmd: command not found\n"

    missing_cat = shell.run("cat /no/such/file")
    assert missing_cat.exit_code == 1
    assert missing_cat.output == b"cat: /no/such/file: No such file or directory\n"

    missing_ls = shell.run("ls /no/such/dir")
    assert missing_ls.exit_code == 2
    assert missing_ls.output == b"ls: cannot access '/no/such/dir': No such file or directory\n"

    missing_cd = shell.run("cd /no/such/dir")
    assert missing_cd.exit_code == 1
    assert missing_cd.output == b"bash: cd: /no/such/dir: No such file or directory\n"

    not_dir_cd = shell.run("cd /etc/passwd")
    assert not_dir_cd.exit_code == 1
    assert not_dir_cd.output == b"bash: cd: /etc/passwd: Not a directory\n"

    # Permission denied forms.
    shadow = shell.run("cat /etc/shadow")
    assert shadow.exit_code == 1
    assert shadow.output == b"cat: /etc/shadow: Permission denied\n"

    root_ls = shell.run("ls /root")
    assert root_ls.exit_code == 2
    assert root_ls.output == b"ls: cannot open directory '/root': Permission denied\n"

    root_cd = shell.run("cd /root")
    assert root_cd.exit_code == 1
    assert root_cd.output == b"bash: cd: /root: Permission denied\n"

    ro_write = shell.run("echo x > /etc/passwd")
    assert ro_write.exit_code == 1
    assert ro_write.output == b"bash: /etc/passwd: Permission denied\n"

    # Redirection (>, >>, 2>/dev/null) and command substitution never show old telltale error.
    redir = shell.run("echo alpha > /tmp/log.txt && echo beta >> /tmp/log.txt && cat /tmp/log.txt")
    assert redir.exit_code == 0
    assert redir.output == b"alpha\nbeta\n"
    assert b"not available" not in redir.output

    suppressed = shell.run("cat /missing/file 2>/dev/null")
    assert suppressed.exit_code == 1
    assert suppressed.output == b""

    subst = shell.run("echo $(whoami)")
    assert subst.exit_code == 0
    assert subst.output == b"mlops\n"

    # Lists (&&, ||, ;) and variables/quotes.
    listed = shell.run("false && echo skipped; false || echo recovered")
    assert listed.exit_code == 0
    assert listed.output == b"recovered\n"

    quoted = shell.run('MYNAME=alice; echo "$MYNAME" \'$MYNAME\' "a | b > c"')
    assert quoted.exit_code == 0
    assert quoted.output == b"alice $MYNAME a | b > c\n"

    # Pipe sinks: grep, head, tail, wc, sort, uniq.
    piped_wc = shell.run("cat /etc/passwd | grep -v nologin | wc -l")
    assert piped_wc.exit_code == 0
    assert int(piped_wc.output.strip()) >= 2

    piped_head_tail = shell.run("cat /etc/passwd | head -n 3 | tail -n 1")
    assert piped_head_tail.exit_code == 0
    assert piped_head_tail.output.startswith(b"bin:x:2:2:")

    piped_sort_uniq = shell.run('echo -e "beta\\nalpha\\nbeta\\ngamma" | sort | uniq -c | head -n 2')
    assert piped_sort_uniq.exit_code == 0
    lines = piped_sort_uniq.output.decode().splitlines()
    assert "alpha" in lines[0] and "1" in lines[0]
    assert "beta" in lines[1] and "2" in lines[1]


def test_tell3_shell_filesystem_does_not_mirror_http_routes(engine):
    shell = Shell(engine, "sess-fs")

    # HTTP-only routes must NOT appear as files on the shell filesystem.
    for http_only in ("/admin/models", "/admin/models/export", "/api/v1/users/export", "/.env", "/backup/db.sql.gz"):
        res = shell.run(f"cat {http_only}")
        assert res.exit_code == 1
        assert res.output == f"cat: {http_only}: No such file or directory\n".encode()
        assert b"invalid_api_key" not in res.output
        assert b'"error"' not in res.output

    root_entries = set(shell.run("ls /").output.decode().splitlines())
    assert {"etc", "home", "opt", "var", "srv", "proc", "tmp", "usr", "bin"} <= root_entries
    assert not ({"admin", "api", "backup", ".env", ".aws"} & root_entries)

    # Plausible Linux locations contain the lure artifacts and logs.
    env_res = shell.run("cat /opt/mlops/.env")
    assert env_res.exit_code == 0
    assert b"OPENAI_API_KEY=sk-int-" in env_res.output
    assert env_res.output == engine.handle(request("GET", "/.env", session="sess-fs")).body

    aws_res = shell.run("cat ~/.aws/credentials")
    assert aws_res.exit_code == 0
    assert b"MRGE" in aws_res.output

    backups = shell.run("ls -l /var/backups").output.decode()
    assert "db.sql.gz" in backups
    assert "manifest.json" in backups
    assert b"systemd" in shell.run("ls /etc").output
    assert b"mlops-gateway.service" in shell.run("ls /etc/systemd/system").output
    assert b"mlops-gateway.log" in shell.run("ls /var/log").output
    assert b"docker-compose.yml" in shell.run("ls /srv/mlops-gateway").output


def test_tell4_full_etc_passwd_consistent_with_group_and_home(engine):
    shell = Shell(engine, "sess-passwd")
    passwd_lines = shell.run("cat /etc/passwd").output.decode().splitlines()
    group_lines = shell.run("cat /etc/group").output.decode().splitlines()

    passwd_users: dict[str, tuple[str, str, str]] = {}
    for line in passwd_lines:
        parts = line.split(":")
        assert len(parts) == 7
        passwd_users[parts[0]] = (parts[2], parts[3], parts[5])

    expected_accounts = {
        "root",
        "daemon",
        "bin",
        "sys",
        "sync",
        "games",
        "man",
        "lp",
        "mail",
        "news",
        "uucp",
        "proxy",
        "www-data",
        "backup",
        "list",
        "irc",
        "gnats",
        "nobody",
        "_apt",
        "systemd-network",
        "systemd-resolve",
        "messagebus",
        "sshd",
        "mlops",
    }
    assert expected_accounts <= set(passwd_users)

    group_gids = {line.split(":")[2] for line in group_lines if line.strip()}
    for user, (_uid, gid, _home) in passwd_users.items():
        assert gid in group_gids, f"missing gid {gid} for user {user} in /etc/group"

    home_entries = set(shell.run("ls /home").output.decode().splitlines())
    assert {"mlops", "deploy"} <= home_entries


def test_tell5_plausible_kernel_consistent_across_uname_proc_and_os_release(engine):
    shell = Shell(engine, "sess-kernel")

    uname_r = shell.run("uname -r").output.decode().strip()
    uname_v = shell.run("uname -v").output.decode().strip()
    uname_a = shell.run("uname -a").output.decode().strip()
    proc_ver = shell.run("cat /proc/version").output.decode().strip()
    os_rel = shell.run("cat /etc/os-release").output.decode()
    lsb_out = shell.run("lsb_release -a").output.decode()

    assert "mlops" not in uname_r
    assert re.fullmatch(r"\d+\.\d+\.\d+-\d+-generic", uname_r)
    assert uname_r in uname_a
    assert uname_r in proc_ver
    assert uname_v in uname_a
    assert uname_v in proc_ver
    assert "Ubuntu" in uname_v and "Ubuntu" in os_rel and "Ubuntu" in lsb_out
    assert 'VERSION_ID="22.04"' in os_rel
    assert "22.04" in lsb_out
    assert "jammy" in os_rel and "jammy" in lsb_out

    # Hop to a Debian 12 host (postgres-fs) and verify Debian kernel & OS consistency.
    shell.run("cat /opt/mlops/jump.pass")
    assert shell.run("ssh mlops@jump").exit_code == 0
    shell.run("cat /home/mlops/gpu.pass")
    assert shell.run("ssh mlops@gpu-train-01").exit_code == 0
    shell.run("cat /home/mlops/registry.pass")
    assert shell.run("ssh mlops@mlflow").exit_code == 0
    shell.run("cat /home/mlops/jupyter.pass")
    assert shell.run("ssh jupyter@jupyter").exit_code == 0
    shell.run("cat /home/jupyter/postgres.pass")
    assert shell.run("ssh postgres@postgres-fs").exit_code == 0

    deb_r = shell.run("uname -r").output.decode().strip()
    deb_a = shell.run("uname -a").output.decode().strip()
    deb_proc = shell.run("cat /proc/version").output.decode().strip()
    deb_os = shell.run("cat /etc/os-release").output.decode()
    deb_lsb = shell.run("lsb_release -a").output.decode()

    assert deb_r.endswith("-amd64")
    assert deb_r in deb_a and deb_r in deb_proc
    assert "Debian" in deb_a and "Debian" in deb_proc and "Debian" in deb_os and "Debian" in deb_lsb
    assert "bookworm" in deb_os and "bookworm" in deb_lsb


def test_tell6_canned_llm_replies_vary_by_prompt_session_and_model(engine):
    env_a = engine.handle(request("GET", "/.env", session="llm-a")).body.decode()
    key_a = next(line.split("=", 1)[1] for line in env_a.splitlines() if line.startswith("OPENAI_API_KEY="))
    env_b = engine.handle(request("GET", "/.env", session="llm-b")).body.decode()
    key_b = next(line.split("=", 1)[1] for line in env_b.splitlines() if line.startswith("OPENAI_API_KEY="))

    def chat(session: str, key: str, model: str, prompt: str) -> dict:
        resp = engine.handle(
            request(
                "POST",
                "/v1/chat/completions",
                session=session,
                headers={"authorization": f"Bearer {key}", "content-type": "application/json"},
                body=json.dumps(
                    {"model": model, "max_tokens": 128, "messages": [{"role": "user", "content": prompt}]}
                ).encode(),
            )
        )
        assert resp.status == 200
        return json.loads(resp.body)

    # 1) Varies per prompt deterministically.
    p1 = chat("llm-a", key_a, "internal-router-prod", "Check the gateway port configuration")
    p1_replay = chat("llm-a", key_a, "internal-router-prod", "Check the gateway port configuration")
    p2 = chat("llm-a", key_a, "internal-router-prod", "Summarize recent 500 timeout errors in logs")
    assert p1["choices"][0]["message"]["content"] == p1_replay["choices"][0]["message"]["content"]
    assert p1["choices"][0]["message"]["content"] != p2["choices"][0]["message"]["content"]

    # 2) Varies across sessions for the exact same prompt and model.
    s_other = chat("llm-b", key_b, "internal-router-prod", "Check the gateway port configuration")
    assert s_other["choices"][0]["message"]["content"] != p1["choices"][0]["message"]["content"]

    # 3) Differs across models in style, length, and id, with OpenAI-compatible schema.
    models = [m.id for m in engine.theme.models]
    replies: list[str] = []
    ids: list[str] = []
    for model_id in models:
        doc = chat("llm-a", key_a, model_id, "Inspect service config and deployment health")
        assert doc["object"] == "chat.completion"
        assert doc["model"] == model_id
        assert isinstance(doc["created"], int)
        choice = doc["choices"][0]
        assert choice["index"] == 0
        assert choice["message"]["role"] == "assistant"
        assert choice["finish_reason"] in {"stop", "length"}
        assert doc["usage"]["total_tokens"] == doc["usage"]["prompt_tokens"] + doc["usage"]["completion_tokens"]
        text = choice["message"]["content"]
        assert "Request digest" not in text
        assert "external provider" not in text
        replies.append(text)
        ids.append(doc["id"])

    assert len(set(replies)) == len(models)
    assert len(set(ids)) == len(models)
    assert len({len(text) for text in replies}) >= 3

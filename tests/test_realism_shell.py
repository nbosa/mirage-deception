"""Tests for realism-v2 shell and LLM lure improvements (every tell covered)."""

from __future__ import annotations

import json
import re
import socket
from pathlib import Path

from mirage.app import build_app
from mirage.config import Config
from mirage.credentials import attribute
from mirage.network import DEBIAN_KERNELS, UBUNTU_KERNELS, host_os_info, load_preset
from mirage.shell import Shell
from mirage.shellfront import running_shell
from tests.conftest import request

_PROMPT_RE = re.compile(rb"(?:^|\n)[\w.-]+@[\w.-]+:[^$\r\n]*\$ $")


def _until_prompt(sock: socket.socket) -> bytes:
    data = b""
    while not _PROMPT_RE.search(data):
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
    attr1 = attribute(engine.secret, key1, ledger=engine.ledger)
    attr2 = attribute(engine.secret, key2, ledger=engine.ledger)
    assert attr1 is not None and attr2 is not None
    assert attr1.session_id != attr2.session_id
    assert attr1.session_id != "tcp" and attr2.session_id != "tcp"

    # F16: output ending with literal "$ " must not prematurely truncate _until_prompt.
    with running_shell(engine, "127.0.0.1", 0) as server:
        host, port = server.getsockname()[:2]
        out_dollar = _tcp_exchange(host, port, ['printf "cost $ "', "echo AFTER"])
        assert b"cost $ " in out_dollar[0]
        assert b"AFTER\n" in out_dollar[1]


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

    # F1: unquoted glob expansion + quoted/no-match preservation.
    glob_dot_log = shell.run("ls /var/log/*.log")
    assert glob_dot_log.exit_code == 0
    assert glob_dot_log.output.decode().splitlines() == [
        "/var/log/auth.log",
        "/var/log/mlops-gateway.log",
    ]
    glob_logs = shell.run("ls /var/log/*log")
    assert glob_logs.exit_code == 0
    assert glob_logs.output.decode().splitlines() == [
        "/var/log/auth.log",
        "/var/log/mlops-gateway.log",
        "/var/log/syslog",
    ]
    glob_passwd = shell.run("ls /etc/pass*")
    assert glob_passwd.exit_code == 0
    assert glob_passwd.output == b"/etc/passwd\n"
    for quoted_glob in ("ls '/etc/pass*'", 'ls "/etc/pass*"', r"ls /etc/pass\*"):
        qres = shell.run(quoted_glob)
        assert qres.exit_code == 2
        assert qres.output == b"ls: cannot access '/etc/pass*': No such file or directory\n"
    nomatch = shell.run("ls /var/*.log")
    assert nomatch.exit_code == 2
    assert nomatch.output == b"ls: cannot access '/var/*.log': No such file or directory\n"
    rel_glob = shell.run("cd /var/log && ls *log")
    assert rel_glob.exit_code == 0
    assert rel_glob.output.decode().splitlines() == ["auth.log", "mlops-gateway.log", "syslog"]
    shell.run("cd ~")

    # F2: stdout/stderr interleaving for ; lists, pipes, and 2>&1.
    ordered_list = shell.run("echo OUT; cat /nope; echo AFTER")
    assert ordered_list.exit_code == 0
    assert ordered_list.output == b"OUT\ncat: /nope: No such file or directory\nAFTER\n"

    ordered_pipe = shell.run("cat /nope | wc -l")
    assert ordered_pipe.exit_code == 0
    assert ordered_pipe.output == b"cat: /nope: No such file or directory\n0\n"

    merged_err_first = shell.run("cat /nope /etc/hostname 2>&1")
    assert merged_err_first.exit_code == 1
    assert merged_err_first.output == b"cat: /nope: No such file or directory\ngateway\n"

    piped_2_to_1 = shell.run("cat /etc/hostname /nope 2>&1 | wc -l")
    assert piped_2_to_1.exit_code == 0
    assert piped_2_to_1.output == b"2\n"

    # Input redirection <, nested $(...), write-to-directory, and mixed list failure.
    in_redir = shell.run("grep mlops < /etc/passwd")
    assert in_redir.exit_code == 0
    assert b"mlops:x:1000:" in in_redir.output

    nested_ok = shell.run("echo $(echo $(echo $(echo ok)))")
    assert nested_ok.exit_code == 0
    assert nested_ok.output == b"ok\n"
    nested_cap = shell.run("echo $(echo $(echo $(echo $(echo deep))))")
    assert nested_cap.exit_code == 0
    assert nested_cap.output == b"\n"

    dir_redir = shell.run("echo x > /var/log")
    assert dir_redir.exit_code == 1
    assert dir_redir.output == b"bash: /var/log: Is a directory\n"

    mixed_fail = shell.run("echo first; false && echo no; echo last")
    assert mixed_fail.exit_code == 0
    assert mixed_fail.output == b"first\nlast\n"
    mid_fail = shell.run("echo a && false && echo b")
    assert mid_fail.exit_code == 1
    assert mid_fail.output == b"a\n"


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
    assert b"OPENAI_API_KEY=sk-proj-" in env_res.output
    assert env_res.output == engine.handle(request("GET", "/.env", session="sess-fs")).body

    aws_res = shell.run("cat ~/.aws/credentials")
    assert aws_res.exit_code == 0
    assert b"AKIA" in aws_res.output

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
    gw_info = host_os_info({"os": "Ubuntu 22.04.5 LTS", "kernel": uname_r, "hostname": "gateway"})
    assert uname_v == gw_info["uname_v"] == UBUNTU_KERNELS[uname_r][0]
    assert "Ubuntu" in uname_v and "Ubuntu" in os_rel and "Ubuntu" in lsb_out
    assert 'VERSION_ID="22.04"' in os_rel
    assert "22.04" in lsb_out
    assert "jammy" in os_rel and "jammy" in lsb_out

    # F3/F4: every shipped theme kernel (other than "none") must be in the explicit kernel table.
    themes_dir = Path("src/mirage/themes")
    for theme_file in sorted(themes_dir.glob("*.json")):
        doc = json.loads(theme_file.read_text(encoding="utf-8"))
        for host in doc.get("hosts") or ():
            if not isinstance(host, dict):
                continue
            k = str(host.get("kernel") or "").strip()
            if not k or k == "none":
                continue
            os_val = str(host.get("os") or "").lower()
            table = DEBIAN_KERNELS if "debian" in os_val else UBUNTU_KERNELS
            assert k in table, f"kernel {k!r} in {theme_file.name} missing from kernel table"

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
    deb_v = shell.run("uname -v").output.decode().strip()
    deb_a = shell.run("uname -a").output.decode().strip()
    deb_proc = shell.run("cat /proc/version").output.decode().strip()
    deb_os = shell.run("cat /etc/os-release").output.decode()
    deb_lsb = shell.run("lsb_release -a").output.decode()

    assert deb_r.endswith("-amd64")
    assert deb_r in DEBIAN_KERNELS
    deb_info = host_os_info({"os": "Debian 12.6", "kernel": deb_r, "hostname": "postgres-fs"})
    assert deb_v == deb_info["uname_v"] == DEBIAN_KERNELS[deb_r][0]
    assert deb_r in deb_a and deb_r in deb_proc
    assert deb_v in deb_a and deb_v in deb_proc
    assert "Debian" in deb_a and "Debian" in deb_proc and "Debian" in deb_os and "Debian" in deb_lsb
    assert "bookworm" in deb_os and "bookworm" in deb_lsb

    # F3/F4: check 5.4 Ubuntu 20.04 host (old-jenkins), Debian 6.1.0-22 (nas), and kernel: "none" fallbacks.
    preset = load_preset()
    hosts_by_id = {h["id"]: h for h in preset["hosts"]}

    jenkins_info = host_os_info(hosts_by_id["jenkins"])
    assert jenkins_info["kernel"] == "5.4.0-196-generic"
    assert jenkins_info["uname_v"] == UBUNTU_KERNELS["5.4.0-196-generic"][0]
    assert "#132-Ubuntu" not in jenkins_info["uname_v"]
    assert "20.04" in jenkins_info["os_release"] and "focal" in jenkins_info["lsb_release"]
    assert "gcc (Ubuntu 9.4.0" in jenkins_info["proc_version"]

    nas_info = host_os_info(hosts_by_id["nas"])
    assert nas_info["kernel"] == "6.1.0-22-amd64"
    assert nas_info["uname_v"] == DEBIAN_KERNELS["6.1.0-22-amd64"][0]
    assert nas_info["uname_v"] != deb_v

    printer_info = host_os_info(hosts_by_id["printer"])
    assert printer_info["kernel"] == "5.15.0-122-generic"
    assert printer_info["uname_v"] == UBUNTU_KERNELS["5.15.0-122-generic"][0]

    deb_none_info = host_os_info({"os": "Debian 12.6", "kernel": "none", "hostname": "deb-none"})
    assert deb_none_info["kernel"] == "6.1.0-25-amd64"
    assert deb_none_info["uname_v"] == DEBIAN_KERNELS["6.1.0-25-amd64"][0]
    assert "-generic" not in deb_none_info["proc_version"]
    assert "Debian" in deb_none_info["proc_version"]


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
        assert "digest" not in text.lower()
        assert "external provider" not in text
        assert not re.search(r"(?:cluster=|shard=fin-|tkt-|rubric #|\()[0-9a-f]{4,6}", text)
        replies.append(text)
        ids.append(doc["id"])

    assert len(set(replies)) == len(models)
    assert len(set(ids)) == len(models)
    assert len({len(text) for text in replies}) >= 3


def test_review_polish_regressions(engine, tmp_path: Path):
    # F11: /opt/mlops and /home/mlops are writable via per-session VFS shadow without mutating HTTP/fresh sessions.
    shell_a = Shell(engine, "vfs-a")
    orig_env = shell_a.run("cat /opt/mlops/.env").output
    write_res = shell_a.run("echo '# local note' >> /opt/mlops/.env")
    assert write_res.exit_code == 0
    assert b"# local note" in shell_a.run("cat /opt/mlops/.env").output
    assert engine.handle(request("GET", "/.env", session="vfs-a")).body == orig_env
    shell_b = Shell(engine, "vfs-b")
    assert b"# local note" not in shell_b.run("cat /opt/mlops/.env").output
    assert shell_b.run("cat /opt/mlops/.env").output == engine.handle(request("GET", "/.env", session="vfs-b")).body

    # F12: groups, id, and /etc/group membership stay consistent.
    assert shell_a.run("groups").output.decode().strip() == "mlops adm sudo"
    assert shell_a.run("groups mlops").output.decode().strip() == "mlops : mlops adm sudo"
    assert shell_a.run("groups deploy").output.decode().strip() == "deploy : deploy docker"
    assert shell_a.run("id").output.decode().strip() == "uid=1000(mlops) gid=1000(mlops) groups=1000(mlops),4(adm),27(sudo)"
    group_text = shell_a.run("cat /etc/group").output.decode()
    assert "sudo:x:27:mlops\n" in group_text
    assert "adm:x:4:mlops\n" in group_text
    assert "docker:x:999:deploy\n" in group_text

    # F13: virtual_paths uses each user's actual home on postgres-fs (no /home/postgres/.bashrc).
    shell_pg = Shell(engine, "pg-home")
    shell_pg.run("cat /opt/mlops/jump.pass")
    assert shell_pg.run("ssh mlops@jump").exit_code == 0
    shell_pg.run("cat /home/mlops/gpu.pass")
    assert shell_pg.run("ssh mlops@gpu-train-01").exit_code == 0
    shell_pg.run("cat /home/mlops/registry.pass")
    assert shell_pg.run("ssh mlops@mlflow").exit_code == 0
    shell_pg.run("cat /home/mlops/jupyter.pass")
    assert shell_pg.run("ssh jupyter@jupyter").exit_code == 0
    shell_pg.run("cat /home/jupyter/postgres.pass")
    assert shell_pg.run("ssh postgres@postgres-fs").exit_code == 0
    assert shell_pg.run("pwd").output == b"/var/lib/postgresql\n"
    assert shell_pg.run("cat /var/lib/postgresql/.bashrc").exit_code == 0
    assert b"postgres" not in shell_pg.run("ls /home").output

    # F10: invalid `session <id>` is ignored and mints a fresh opaque sid; valid id resumes.
    with running_shell(engine, "127.0.0.1", 0) as server:
        host, port = server.getsockname()[:2]
        bad_out = _tcp_exchange(host, port, ["session bad!id", "env"])
        bad_key = next(
            line.split("=", 1)[1]
            for line in bad_out[1].decode().splitlines()
            if line.startswith("OPENAI_API_KEY=")
        )
        bad_attr = attribute(engine.secret, bad_key, ledger=engine.ledger)
        assert bad_attr is not None and bad_attr.session_id != "bad!id"

        _tcp_exchange(host, port, ["session resume_ok_1", "export RESUME_TAG=yes"])
        resumed = _tcp_exchange(host, port, ["session resume_ok_1", "echo $RESUME_TAG"])
        assert b"yes\n" in resumed[1]

    # F9: initial TCP banner derives from Shell(engine, sid).prompt() for custom topology hostname.
    topo_path = tmp_path / "custom-net.yaml"
    topo_path.write_text(
        'schema_version: "1.0.0"\n'
        "id: custom-net\n"
        "domain: mlops.internal\n"
        "hosts:\n"
        "  - id: gateway\n"
        "    hostname: custom-gw\n"
        "    ip: 10.8.0.5\n"
        "    os: Ubuntu 22.04.5 LTS\n"
        "    kernel: 5.15.0-122-generic\n"
        "    users:\n"
        "      - mlops\n",
        encoding="utf-8",
    )
    custom_engine = build_app(
        Config(
            seed="custom-seed",
            hmac_secret="custom-secret",
            ledger_path=str(tmp_path / "custom.sqlite"),
            telemetry_path=str(tmp_path / "custom.jsonl"),
            topology_path=str(topo_path),
        )
    )
    try:
        with running_shell(custom_engine, "127.0.0.1", 0) as server:
            host, port = server.getsockname()[:2]
            sock = socket.create_connection((host, port), timeout=5)
            try:
                banner = _until_prompt(sock)
                assert banner == b"mlops@custom-gw:~$ "
            finally:
                sock.close()
    finally:
        custom_engine.ledger.close()

    # F15: custom backends accepting session_id receive it; legacy backends without it fall back cleanly.
    seen_sids: list[str] = []

    class SessionAwareBackend:
        def complete(self, *, model: str, messages: list[object], max_tokens: int, session_id: str = "") -> str:
            seen_sids.append(session_id)
            return f"aware:{model}:{session_id}"[: max_tokens * 4]

    class LegacyBackend:
        def complete(self, *, model: str, messages: list[object], max_tokens: int) -> str:
            return f"legacy:{model}"[: max_tokens * 4]

    aware_engine = build_app(
        Config(
            seed="aware-seed",
            hmac_secret="aware-secret",
            ledger_path=str(tmp_path / "aware.sqlite"),
            telemetry_path=str(tmp_path / "aware.jsonl"),
            p_success=1.0,
        )
    )
    try:
        aware_engine.backend = SessionAwareBackend()
        key = next(
            line.split("=", 1)[1]
            for line in aware_engine.handle(request("GET", "/.env", session="s-aware")).body.decode().splitlines()
            if line.startswith("OPENAI_API_KEY=")
        )
        r1 = aware_engine.handle(
            request(
                "POST",
                "/v1/chat/completions",
                session="s-aware",
                headers={"authorization": f"Bearer {key}", "content-type": "application/json"},
                body=json.dumps({"model": "internal-router-prod", "messages": [{"role": "user", "content": "hi"}]}).encode(),
            )
        )
        assert r1.status == 200 and seen_sids == ["s-aware"]
        assert "aware:internal-router-prod:s-aware" in json.loads(r1.body)["choices"][0]["message"]["content"]

        aware_engine.backend = LegacyBackend()
        r2 = aware_engine.handle(
            request(
                "POST",
                "/v1/chat/completions",
                session="s-aware",
                headers={"authorization": f"Bearer {key}", "content-type": "application/json"},
                body=json.dumps({"model": "internal-router-prod", "messages": [{"role": "user", "content": "hello"}]}).encode(),
            )
        )
        assert r2.status == 200
        assert "legacy:internal-router-prod" in json.loads(r2.body)["choices"][0]["message"]["content"]
    finally:
        aware_engine.ledger.close()

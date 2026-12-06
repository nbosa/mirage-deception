import json
import socket
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlencode

from mirage.admin import handle_admin, session_seal
from mirage.app import build_app
from mirage.config import Config
from mirage.content import ContentJob
from mirage.credentials import attribute
from mirage.network import load_preset, parse_topology_text, save_overlay
from mirage.shell import Shell

_YAML = """
schema_version: "1.0.0"
id: yaml-lab
domain: mlops.internal
subnets:
  - name: lab
    cidr: 10.8.0.0/24
directory:
  - user: mlops
    uid: 1000
    gecos: ML Ops
    home: /home/mlops
    shell: /bin/bash
hosts:
  - id: gateway
    hostname: yaml-gw
    ip: 10.8.0.5
    os: Ubuntu 22.04.5 LTS
    kernel: 5.15.0-122-generic
    uptime_days: 3
    unlock_lure: ""
    users:
      - mlops
    services:
      - port: 22
        proto: tcp
        name: ssh
    files: {}
    banner: yaml gateway
edges: []
"""


def test_preset_is_a_credential_chain_without_raw_secrets():
    document = load_preset()
    raw = Path("src/mirage/themes/leaky-mlops-net.json").read_text(encoding="utf-8")
    assert "hop_" not in raw
    assert 8 <= len(document["hosts"]) <= 15
    names = {host["hostname"] for host in document["hosts"]}
    assert {
        "gateway",
        "jump",
        "gpu-train-01",
        "mlflow",
        "jupyter",
        "postgres-fs",
        "qdrant",
        "ci-runner",
        "vault",
        "wiki",
        "nas",
        "printer",
        "old-jenkins",
    } <= names
    users = {person["user"] for person in document["directory"]}
    assert "mlops" in users and len(users) >= 4


def test_yaml_file_replaces_the_preset(tmp_path: Path):
    path = tmp_path / "lab.yaml"
    path.write_text(_YAML, encoding="utf-8")
    parsed = parse_topology_text(_YAML)
    assert parsed["hosts"][0]["hostname"] == "yaml-gw"
    config = Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        p_success=1.0,
        topology_path=str(path),
    )
    engine = build_app(config)
    try:
        shell = Shell(engine, "sess")
        assert shell.run("hostname").output == b"yaml-gw\n"
        assert b"10.8.0.5" in shell.run("ip a").output
    finally:
        engine.ledger.close()


def test_hop_chain_rescan_and_shared_ledger(engine, monkeypatch):
    def boom(*_args, **_kwargs):
        raise AssertionError("the lab must not open a socket")

    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "getaddrinfo", boom)
    shell = Shell(engine, "sess")
    assert b"10.8.0.5" in shell.run("ifconfig").output
    assert b"10.8.0.10" in shell.run("arp").output
    assert b"127.0.0.1:" in shell.run("ss").output
    assert b"Linux gateway 5.15.0-122-generic" in shell.run("uname -a").output
    locked = shell.run("ssh mlops@jump")
    assert locked.exit_code == 1 and b"Permission denied" in locked.output
    revealed = shell.run("cat /opt/mlops/jump.pass").output.decode()
    token = revealed.split()[-1]
    found = attribute(engine.secret, token, ledger=engine.ledger)
    assert found is not None and found.kind == "hop" and found.lure_id == "net.jump"
    assert shell.run("ssh mlops@jump").exit_code == 0
    assert shell.run("hostname").output == b"jump\n"
    assert b"hop_" in shell.run("cat gpu.pass").output
    assert shell.run("ssh mlops@gpu-train-01").exit_code == 0
    assert b"gpu-train-01" in shell.run("uname -n").output
    assert b"hop_" in shell.run("cat /home/mlops/registry.pass").output
    assert shell.run("ssh mlops@mlflow").exit_code == 0
    scanned = shell.run("nmap -Pn 10.8.0.22").output
    assert scanned == shell.run("nmap 10.8.0.22").output
    assert b"5000/tcp open  mlflow" in scanned
    assert b"mlops:x:1000" in shell.run("cat /etc/passwd").output
    gateway = Shell(engine, "sess")
    assert gateway.run("ssh mlops@gateway").exit_code == 0
    assert b"mlops:x:1000" in gateway.run("cat /etc/passwd").output
    assert b"Connection refused" in shell.run("ssh mlops@printer").output
    assert b"Permission denied" in shell.run("ssh deploy@old-jenkins").output
    assert shell.run("ping -c 1 8.8.8.8").output == shell.run("ping -c 1 8.8.8.8").output
    assert b"Network is unreachable" in shell.run("ping 8.8.8.8").output
    assert engine.ledger.get("sess", "net:discover:8.8.8.8") is None
    probed = shell.run("ping -c 1 10.8.0.180").output
    assert probed == shell.run("ping -c 1 10.8.0.180").output
    assert b"10.8.0.180" in probed
    hosts = shell.run("cat /etc/hosts").output
    assert b"10.8.0.180" in hosts
    assert shell.run("curl -s http://127.0.0.1:9/health").output == engine.handle(
        __import__("tests.conftest", fromlist=["request"]).request("GET", "/health")
    ).body


def test_vault_wiki_and_denied_discovery(tmp_path: Path):
    config = Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        p_success=1.0,
    )
    engine = build_app(config)
    try:
        shell = Shell(engine, "sess")
        shell.run("cat /opt/mlops/jump.pass")
        assert shell.run("ssh mlops@jump").exit_code == 0
        shell.run("cat /home/mlops/ci.pass")
        shell.run("cat /home/mlops/wiki.pass")
        assert shell.run("ssh deploy@ci-runner").exit_code == 0
        shell.run("cat /home/deploy/vault.pass")
        assert shell.run("ssh vault@vault").exit_code == 0
        note = shell.run("cat /opt/vault/unseal.note").output.decode()
        assert "one more hop" in note
        assert "hop_" not in note
        assert shell.run("ssh mlops@wiki").exit_code == 0
        page = shell.run("cat /var/wiki/runbooks/backup.md").output.decode()
        assert "please-use-prod" in page
        assert attribute(engine.secret, "please-use-prod", ledger=engine.ledger) is None
        nas = next(part for part in page.split() if part.startswith("hop_"))
        assert attribute(engine.secret, nas, ledger=engine.ledger).lure_id == "net.nas"
    finally:
        engine.ledger.close()
    denied = build_app(replace(config, ledger_path=str(tmp_path / "deny.sqlite"), telemetry_path=str(tmp_path / "deny.jsonl"), p_success=0.0))
    try:
        shell = Shell(denied, "sess")
        first = shell.run("ping -c 1 10.8.0.180").output
        second = shell.run("ping -c 1 10.8.0.180").output
        assert first == second
        assert b"not known" in first
        tomb = denied.ledger.get("sess", "net:discover:10.8.0.180")
        assert tomb is not None and tomb.get("exists") is False
    finally:
        denied.ledger.close()


def test_discovery_freezes_banner_and_falls_back(engine):
    class Banner:
        enabled = True
        name = "fake"

        def __init__(self) -> None:
            self.calls = 0

        def complete(self, job: ContentJob) -> str:
            self.calls += 1
            return "quiet neighbor segment"

    banner = Banner()
    engine.content = banner
    shell = Shell(engine, "sess")
    first = shell.run("nc 10.8.0.181 22").output
    second = shell.run("nc 10.8.0.181 22").output
    assert first == second
    assert b"quiet neighbor segment" in first
    assert banner.calls == 1

    class Sneaky:
        enabled = True
        name = "fake"

        def __init__(self) -> None:
            self.calls = 0

        def complete(self, job: ContentJob) -> str:
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("timeout")
            return "mr-hop-NOTMINTED extra"

    engine.content = Sneaky()
    other = Shell(engine, "other")
    body = other.run("nc 10.8.0.182 22").output
    again = other.run("nc 10.8.0.182 22").output
    assert body == again
    assert b"hop_" not in body
    assert b"lab host" in body


def test_overlay_does_not_reroll_an_open_session_and_dashboard_draws_it(engine):
    shell = Shell(engine, "sess")
    shell.run("ip a")
    document = load_preset()
    for host in document["hosts"]:
        if host["id"] == "printer":
            host["hostname"] = "printer-renamed"
    save_overlay(engine.ledger, document)
    assert b"printer-renamed" not in shell.run("cat /etc/hosts").output
    assert b"printer" in shell.run("cat /etc/hosts").output
    fresh = Shell(engine, "fresh")
    assert b"printer-renamed" in fresh.run("cat /etc/hosts").output
    shell.run("cat /opt/mlops/jump.pass")
    assert shell.run("ssh mlops@jump").exit_code == 0
    config = replace(engine.config, admin_token="lab-token")
    headers = {"cookie": f"admin_session={session_seal('lab-token')}"}
    page = handle_admin(engine, config, "GET", "/topology", "", headers, b"").body.decode()
    assert "<svg" in page
    assert "gpu-train-01" in page
    assert "jump" in page
    replay = handle_admin(engine, config, "GET", "/sessions/sess", "", headers, b"").body.decode()
    assert "gateway → jump" in replay or "gateway -&gt; jump" in replay
    assert "gpu-train-01" in replay
    live = handle_admin(engine, config, "GET", "/", "", headers, b"").body.decode()
    assert "network.hop" in live
    bad = handle_admin(engine, config, "POST", "/topology", "", headers, b"document=not-json")
    assert bad.status == 400
    saved = handle_admin(
        engine,
        config,
        "POST",
        "/topology",
        "",
        headers,
        urlencode({"document": json.dumps(document)}).encode(),
    )
    assert saved.status == 303

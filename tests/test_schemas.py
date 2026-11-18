import json
from pathlib import Path

from mirage.sshfront import SshExecExchange, SshFrontDoor
from mirage.theme import load_theme, packaged_theme_path
from mirage.types import SCHEMA_VERSION

ROOT = Path(__file__).resolve().parents[1]


def test_theme_pack_matches_schema_required_keys():
    schema = json.loads((ROOT / "docs" / "schemas" / "theme-pack.v1.json").read_text(encoding="utf-8"))
    document = json.loads(packaged_theme_path().read_text(encoding="utf-8"))
    assert schema["properties"]["schema_version"]["const"] == SCHEMA_VERSION
    for key in schema["required"]:
        assert key in document
    theme = load_theme()
    assert theme.id == "leaky-mlops"
    assert theme.p_success_default == 0.7
    assert theme.goals["recon.unknown"] == 0.15
    raw = packaged_theme_path().read_text(encoding="utf-8")
    assert "sk-int-" not in raw
    assert "AKIA" not in raw
    assert "mr-db-" not in raw


def test_ledger_schema_describes_the_record_kinds():
    schema = json.loads((ROOT / "docs" / "schemas" / "world-state-ledger.v1.json").read_text(encoding="utf-8"))
    assert schema["properties"]["schema_version"]["const"] == SCHEMA_VERSION
    kinds = set(schema["properties"]["kind"]["enum"])
    assert {"goal_decision", "artifact_meta", "artifact_body", "http_response", "identity_set"} <= kinds


def test_ssh_adapter_is_an_interface_only():
    source = (ROOT / "src" / "mirage" / "sshfront.py").read_text(encoding="utf-8")
    assert "import cowrie" not in source.lower()
    assert "subprocess" not in source
    assert "import socket" not in source
    exchange = SshExecExchange(session_id="sess", command="ls")
    assert exchange.command == "ls"

    class Door:
        def handle_exec(self, item: SshExecExchange) -> str:
            return item.session_id

    door: SshFrontDoor = Door()
    assert door.handle_exec(exchange) == "sess"

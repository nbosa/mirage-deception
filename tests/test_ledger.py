import pytest

from mirage.ledger import Ledger, LedgerMismatch
from mirage.types import SCHEMA_VERSION


def test_put_if_absent_returns_the_first_value(tmp_path):
    ledger = Ledger(tmp_path / "ledger.sqlite", seed="seed", hmac_secret="secret")
    try:
        first, created = ledger.put_if_absent("sess", "goal:demo", "goal_decision", {"n": 1})
        second, again = ledger.put_if_absent("sess", "goal:demo", "goal_decision", {"n": 2})
        assert created is True and again is False
        assert first == second == {"n": 1}
        assert ledger.get("sess", "goal:demo")["n"] == 1
    finally:
        ledger.close()


def test_session_seed_is_frozen_and_canary_flag_flips_once(tmp_path):
    ledger = Ledger(tmp_path / "ledger.sqlite", seed="seed", hmac_secret="secret")
    try:
        session = ledger.ensure_session("sess")
        assert session["seed"] == "seed"
        assert session["canary_state"] == "before_notice"
        assert ledger.mark_canary_noticed("sess") == "before_notice"
        assert ledger.canary_state("sess") == "after_notice"
        assert ledger.mark_canary_noticed("sess") == "after_notice"
    finally:
        ledger.close()


def test_reopen_rejects_a_different_secret(tmp_path):
    path = tmp_path / "ledger.sqlite"
    ledger = Ledger(path, seed="seed", hmac_secret="secret")
    ledger.close()
    with pytest.raises(LedgerMismatch):
        Ledger(path, seed="seed", hmac_secret="other")
    again = Ledger(path, seed="seed", hmac_secret="secret")
    try:
        assert again.get("missing", "nope") is None
    finally:
        again.close()


def test_schema_version_constant():
    assert SCHEMA_VERSION == "1.0.0"

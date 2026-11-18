from pathlib import Path

import pytest

from mirage.config import Config, UnsafeBindError, assert_loopback

ROOT = Path(__file__).resolve().parents[1]


def test_zero_address_requires_the_container_flag():
    with pytest.raises(UnsafeBindError):
        assert_loopback("0.0.0.0")
    with pytest.raises(UnsafeBindError):
        Config(host="0.0.0.0").validate()
    assert_loopback("0.0.0.0", in_container=True)
    Config(host="0.0.0.0", in_container=True).validate()
    with pytest.raises(UnsafeBindError):
        assert_loopback("10.1.2.3", in_container=True)


def test_compose_publishes_loopback_only():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert '127.0.0.1:8741:8741' in text
    assert '127.0.0.1:8742:8742' in text
    assert '127.0.0.1:8743:8743' in text
    assert "0.0.0.0:" not in text
    assert "MIRAGE_IN_CONTAINER" in text
    assert "MIRAGE_ADMIN_TOKEN" in text
    assert "MIRAGE_LLM_API_KEY" in text
    assert "template" in text
    assert "read_only: true" in text
    assert "USER" not in dockerfile or "useradd" in dockerfile
    assert "MIRAGE_ADMIN_TOKEN=" not in dockerfile
    assert "MIRAGE_LLM_API_KEY=" not in dockerfile
    assert "HEALTHCHECK" in dockerfile

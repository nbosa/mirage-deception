from mirage.credentials import (
    REAL_PROVIDER_PATTERNS,
    attribute,
    mint,
    provider_name,
    scan,
)

SECRET = "test-hmac-secret"


def test_round_trip_and_stability():
    key = mint(SECRET, "sess", "dotenv.openai", kind="llm")
    again = mint(SECRET, "sess", "dotenv.openai", kind="llm")
    assert key == again
    assert key.startswith("sk-int-")
    attr = attribute(SECRET, key)
    assert attr is not None
    assert attr.session_id == "sess"
    assert attr.lure_id == "dotenv.openai"
    assert attr.kind == "llm"


def test_session_and_lure_change_the_key():
    base = mint(SECRET, "sess", "dotenv.openai")
    assert base != mint(SECRET, "other", "dotenv.openai")
    assert base != mint(SECRET, "sess", "other.lure")


def test_wrong_secret_does_not_attribute():
    key = mint(SECRET, "sess", "dotenv.openai")
    assert attribute("other-secret", key) is None


def test_namespace_is_not_a_real_provider_format():
    samples = [
        mint(SECRET, "sess", "dotenv.openai", kind="llm"),
        mint(SECRET, "sess", "admin.database", kind="database"),
        mint(SECRET, "sess", "aws.secret", kind="aws_secret"),
        mint(SECRET, "sess", "aws.access", kind="aws_access_key"),
        mint(SECRET, "sess", "record.1", kind="record"),
    ]
    for key in samples:
        assert provider_name(key) == "mirage"
        for _name, pattern in REAL_PROVIDER_PATTERNS:
            assert pattern.search(key) is None


def test_real_shapes_are_not_ours():
    assert attribute(SECRET, "sk-proj-" + "a" * 40) is None
    assert provider_name("sk-proj-" + "a" * 40) == "openai_project"
    assert provider_name("AKIAIOSFODNN7EXAMPLE") == "aws_access_key"
    assert provider_name("sk-ant-api03-" + "a" * 20) == "anthropic"


def test_scan_finds_a_key_in_prose():
    key = mint(SECRET, "sess", "dotenv.openai")
    found = scan(SECRET, f"please use {key} for the gateway")
    assert [item.key for item in found] == [key]
    assert found[0].lure_id == "dotenv.openai"

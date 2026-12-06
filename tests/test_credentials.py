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
    assert key.startswith("sk-proj-")
    assert len(key) == len("sk-proj-") + 48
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


def test_tell1_tokens_are_opaque_and_look_like_real_formats():
    llm = mint(SECRET, "sess", "dotenv.openai", kind="llm")
    access = mint(SECRET, "sess", "aws.access", kind="aws_access_key")
    secret = mint(SECRET, "sess", "aws.secret", kind="aws_secret")
    record = mint(SECRET, "sess", "record.1", kind="record")
    database = mint(SECRET, "sess", "admin.database", kind="database")
    assert provider_name(llm) == "openai_project"
    assert provider_name(access) == "aws_access_key"
    assert access.startswith("AKIA") and len(access) == 20
    assert len(secret) == 40 and secret.isalnum()
    assert record.startswith("rtk_")
    assert database.startswith("dbk_")
    for key in (llm, access, secret, record, database):
        assert "sess" not in key
        assert "dotenv" not in key.lower()
    assert attribute(SECRET, llm).session_id == "sess"
    assert attribute(SECRET, access).kind == "aws_access_key"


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


def test_scan_finds_a_key_glued_to_underscore_or_dash():
    key = mint(SECRET, "sess", "dotenv.openai")
    assert [item.key for item in scan(SECRET, f"key_{key} ready")] == [key]
    assert [item.key for item in scan(SECRET, f"my-{key}")] == [key]


def test_secret_kind_uses_sec_prefix():
    key = mint(SECRET, "sess", "generic.secret", kind="secret")
    assert key.startswith("sec_")
    assert attribute(SECRET, key).kind == "secret"

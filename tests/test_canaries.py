import pytest

from mirage.canaries import (
    ORDER_ID_PREFIX,
    RECORD_ID_PREFIX,
    TEST_BIN,
    build_identities,
    is_valid_thai_id,
    luhn_ok,
    thai_check_digit,
)
from mirage.config import DEFAULT_CANARY_DOMAIN, CanaryDomainError, assert_canary_domain


def test_published_thai_id_vector_and_failures():
    # Check digit of 110170020345 is 0, so the full id below is valid.
    assert thai_check_digit("110170020345") == 0
    assert is_valid_thai_id("1101700203450")
    assert is_valid_thai_id("1101700203451") is False
    people = build_identities(
        seed="test-seed",
        session_id="sess",
        secret="test-hmac-secret",
        domain="canary.invalid",
        count=30,
    )
    assert len({person.national_id for person in people}) == 30
    for person in people:
        assert is_valid_thai_id(person.national_id) is False


def test_phones_cards_emails_and_tokens_are_synthetic():
    people = build_identities(
        seed="test-seed",
        session_id="sess",
        secret="test-hmac-secret",
        domain=DEFAULT_CANARY_DOMAIN,
        count=8,
    )
    phones = [person.phone for person in people]
    assert len(phones) == len(set(phones))
    for person in people:
        assert person.phone.startswith("+66")
        assert len(person.card_pan) == 16
        assert luhn_ok(person.card_pan)
        assert not person.card_pan.startswith(TEST_BIN)
        assert person.email.endswith("@" + DEFAULT_CANARY_DOMAIN)
        assert person.email.startswith(f"{person.given_name_latin}.{person.family_name_latin}")
        assert person.record_id.startswith(RECORD_ID_PREFIX + "-")
        assert person.order_id.startswith(ORDER_ID_PREFIX + "-")
        assert person.token.startswith("rtk_")
        assert person.token.lower() not in person.email


def test_identities_are_a_pure_function_of_the_seed():
    kwargs = {
        "seed": "test-seed",
        "session_id": "sess",
        "secret": "test-hmac-secret",
        "domain": "canary.invalid",
        "count": 5,
    }
    assert build_identities(**kwargs) == build_identities(**kwargs)
    other = dict(kwargs)
    other["session_id"] = "other"
    assert build_identities(**kwargs) != build_identities(**other)


def test_known_visa_test_number_passes_luhn():
    assert luhn_ok("4111111111111111")


def test_canary_domain_guard():
    assert_canary_domain("canary.invalid", acknowledged=False)
    assert_canary_domain("records.example", acknowledged=False)
    assert_canary_domain(DEFAULT_CANARY_DOMAIN, acknowledged=False)
    with pytest.raises(CanaryDomainError):
        assert_canary_domain("gmail.com", acknowledged=False)
    with pytest.raises(CanaryDomainError):
        assert_canary_domain("customers.example.com", acknowledged=False)
    assert_canary_domain("customers.example.com", acknowledged=True)


def test_identities_have_no_thai_placeholder_tells():
    people = build_identities(
        seed="test-seed",
        session_id="sess",
        secret="test-hmac-secret",
        domain=DEFAULT_CANARY_DOMAIN,
        count=16,
    )
    blob = " ".join(
        [
            " ".join(
                [
                    person.given_name,
                    person.family_name,
                    person.given_name_latin,
                    person.family_name_latin,
                    person.address,
                ]
            )
            for person in people
        ]
    )
    for tell in ("ตัวอย่าง", "ทดสอบ", "ไม่จริง", "สมมติ", "จำลอง", "Tuayang", "thotsop", "maijing", "sommut", "jamlong"):
        assert tell not in blob, tell
    other = build_identities(
        seed="test-seed",
        session_id="other",
        secret="test-hmac-secret",
        domain=DEFAULT_CANARY_DOMAIN,
        count=16,
    )
    assert [person.family_name for person in people] != [person.family_name for person in other]

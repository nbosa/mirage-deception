import pytest

from mirage.canaries import (
    TEST_BIN,
    build_identities,
    is_valid_thai_id,
    luhn_ok,
    thai_check_digit,
)
from mirage.config import CanaryDomainError, assert_canary_domain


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
        domain="canary.invalid",
        count=8,
    )
    phones = [person.phone for person in people]
    assert len(phones) == len(set(phones))
    for person in people:
        assert person.phone.startswith("+1-555-01")
        assert len(person.phone) == len("+1-555-0100")
        assert person.card_pan.startswith(TEST_BIN)
        assert len(person.card_pan) == 16
        assert luhn_ok(person.card_pan)
        assert person.email.endswith(".canary.invalid")
        assert "@mail-" in person.email
        assert person.token.startswith("mr-rec-")
        assert person.token.lower() in person.email
        assert person.order_id.startswith("order-")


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
    with pytest.raises(CanaryDomainError):
        assert_canary_domain("gmail.com", acknowledged=False)
    with pytest.raises(CanaryDomainError):
        assert_canary_domain("customers.example.com", acknowledged=False)
    assert_canary_domain("customers.example.com", acknowledged=True)

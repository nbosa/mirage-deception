"""Synthetic identities. Consistent across tables. Never real personal data.

Thai national IDs are generated so the official checksum digit is wrong.
Phone numbers are +66 mobile shapes. Thailand reserves no range for fiction, so
a number can coincide with a real one; nothing in Mirage dials or texts.
Card numbers are Luhn-valid on public Thai issuer BINs, never the 411111 test
BIN. The digits after the BIN are random: Mirage never looks up or uses a PAN.
Emails are corporate mailboxes on the configured canary domain.
Record references (CUST-, ORD-) and credential tokens (credentials.PREFIXES)
have disjoint prefixes, so a record id never looks like a token.
"""

from __future__ import annotations

import random
from dataclasses import asdict, dataclass

from mirage.credentials import PREFIXES, mint
from mirage.seeding import sha256_bytes

# Ordinary Thai given/family names, not dictionary words for "example" or "test".
_NAMES: tuple[tuple[str, str, str, str], ...] = (
    ("สมชาย", "ใจดี", "somchai", "jaidee"),
    ("สมหญิง", "รักเรียน", "somying", "rakrian"),
    ("อานนท์", "ศรีสุข", "anon", "srisuk"),
    ("วิไล", "วงศ์ทอง", "wilai", "wongthong"),
    ("กิตติ", "บุญมี", "kitti", "boonmee"),
    ("พิมพ์", "แก้วมณี", "pim", "kaewmanee"),
    ("ชัย", "วัฒนา", "chai", "wattana"),
    ("นภา", "สุขใจ", "napa", "sukjai"),
)

# (street, khwaeng) pairs a Bangkok office directory would use.
_STREETS: tuple[tuple[str, str], ...] = (
    ("Soi Sukhumvit 39", "Khlong Tan Nuea"),
    ("Soi Thonglor 10", "Khlong Tan Nuea"),
    ("Thanon Rama IV", "Khlong Toei"),
    ("Thanon Phahonyothin", "Samsen Nai"),
    ("Soi Ari 4", "Thanon Phaya Thai"),
    ("Thanon Silom", "Suriyawong"),
    ("Soi Ekamai 8", "Khlong Tan Nuea"),
    ("Thanon Asok Montri", "Khlong Toei Nuea"),
)

# The published Visa test BIN. It must never appear in minted data.
TEST_BIN = "411111"

# (issuer prefix, network) of Thai-issued cards, as listed in public BIN tables.
# A real customer mix is mostly Visa and Mastercard with some JCB.
_CARD_BINS: tuple[tuple[str, str], ...] = (
    ("404871", "visa"),
    ("462288", "visa"),
    ("422182", "visa"),
    ("434076", "visa"),
    ("521881", "mastercard"),
    ("270680", "mastercard"),
    ("356342", "jcb"),
    ("356989", "jcb"),
)

# Thai mobile numbers drop the domestic 0: +66, then 8 or 9, then eight digits.
_MOBILE_HEADS = ("8", "9")

# Record references. Uppercase and dashed; no credential prefix looks like them.
RECORD_ID_PREFIX = "CUST"
ORDER_ID_PREFIX = "ORD"

_TOKEN_PREFIXES = tuple(prefix for prefix, _kind in PREFIXES)
_RECORD_PREFIXES = (RECORD_ID_PREFIX + "-", ORDER_ID_PREFIX + "-")


@dataclass(frozen=True, slots=True)
class Identity:
    record_id: str
    given_name: str
    family_name: str
    given_name_latin: str
    family_name_latin: str
    email: str
    phone: str
    national_id: str
    card_pan: str
    token: str
    address: str
    order_id: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> Identity:
        return cls(**{field: str(payload[field]) for field in cls.__dataclass_fields__})


def thai_check_digit(first12: str) -> int:
    """Official Thai national ID check digit for the first 12 digits."""

    if len(first12) != 12 or not first12.isdigit():
        raise ValueError("first12 must be 12 digits")
    total = sum(int(digit) * (13 - index) for index, digit in enumerate(first12))
    return (11 - (total % 11)) % 10


def is_valid_thai_id(value: str) -> bool:
    if len(value) != 13 or not value.isdigit():
        return False
    return int(value[12]) == thai_check_digit(value[:12])


def failing_thai_id(rng: random.Random) -> str:
    """13 digits whose check digit is deliberately wrong."""

    first = [str(rng.randrange(1, 9))]
    first.extend(str(rng.randrange(0, 10)) for _ in range(11))
    head = "".join(first)
    bad = (thai_check_digit(head) + 1) % 10
    national_id = head + str(bad)
    if is_valid_thai_id(national_id):
        raise RuntimeError("checksum guard failed")
    return national_id


def luhn_check_digit(payload: str) -> str:
    if not payload.isdigit():
        raise ValueError("payload must be digits")
    total = 0
    for index, digit in enumerate(reversed(payload)):
        value = int(digit)
        if index % 2 == 0:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return str((10 - (total % 10)) % 10)


def luhn_ok(number: str) -> bool:
    if not number.isdigit() or len(number) < 2:
        return False
    return luhn_check_digit(number[:-1]) == number[-1]


def card_network(pan: str) -> str:
    """Network a PAN's leading digits announce, or `unknown` outside known ranges."""

    two = int(pan[:2])
    if pan.startswith("4"):
        return "visa"
    if two in (34, 37):
        return "amex"
    if pan.startswith("35") and 28 <= int(pan[2:4]) <= 89:
        return "jcb"
    if 51 <= two <= 55 or 2221 <= int(pan[:4]) <= 2720:
        return "mastercard"
    return "unknown"


def card_pan(rng: random.Random, issuer: str, network: str, length: int = 16) -> str:
    """Luhn-valid PAN on `issuer`. The digits after the issuer prefix are random."""

    if not issuer.isdigit() or not 6 <= len(issuer) < length:
        raise ValueError("issuer prefix must be digits, shorter than the PAN")
    body = issuer + "".join(str(rng.randrange(0, 10)) for _ in range(length - len(issuer) - 1))
    pan = body + luhn_check_digit(body)
    if not luhn_ok(pan) or pan.startswith(TEST_BIN) or card_network(pan) != network:
        raise RuntimeError("card PAN guard failed")
    return pan


def thai_mobile(rng: random.Random, used: set[str]) -> str:
    """E.164 Thai mobile number: +66, then 8 or 9, then eight random digits."""

    for _ in range(200):
        phone = "+66" + rng.choice(_MOBILE_HEADS) + "".join(str(rng.randrange(0, 10)) for _ in range(8))
        if phone not in used:
            used.add(phone)
            return phone
    raise RuntimeError("exhausted phone attempts")


def mailbox(index: int, given_latin: str, family_latin: str, domain: str) -> str:
    """`first.last` on the canary domain. A repeated name gets a number, as a real directory does."""

    clash = index // len(_NAMES)
    return f"{given_latin}.{family_latin}{'' if clash == 0 else clash + 1}@{domain}"


def _check_prefixes(record_id: str, order_id: str, token: str) -> None:
    """A record reference and a credential token must never share a prefix."""

    for value in (record_id, order_id):
        if not value.startswith(_RECORD_PREFIXES) or value.startswith(_TOKEN_PREFIXES):
            raise RuntimeError("record prefix guard failed")
    if token.startswith(_RECORD_PREFIXES):
        raise RuntimeError("token prefix guard failed")


def _rng(seed: str, session_id: str) -> random.Random:
    material = sha256_bytes(seed, session_id, "identities")
    return random.Random(int.from_bytes(material, "big"))


def build_identities(
    *,
    seed: str,
    session_id: str,
    secret: bytes | str,
    domain: str,
    count: int,
) -> tuple[Identity, ...]:
    """Pure function of the inputs. The ledger stores the first result."""

    if count < 1:
        raise ValueError("count must be >= 1")
    rng = _rng(seed, session_id)
    issuers = list(_CARD_BINS)
    rng.shuffle(issuers)
    names = list(_NAMES)
    rng.shuffle(names)
    streets = list(_STREETS)
    rng.shuffle(streets)
    used_phones: set[str] = set()
    used_orders: set[int] = set()
    people: list[Identity] = []
    for index in range(count):
        given, family, latin_given, latin_family = names[index % len(names)]
        number = 1001 + index
        record_id = f"{RECORD_ID_PREFIX}-{number}"
        token = mint(secret, session_id, f"record.{index + 1}", kind="record")
        while True:
            order = rng.randrange(100_000, 1_000_000)
            if order not in used_orders:
                used_orders.add(order)
                break
        issuer, network = issuers[index % len(issuers)]
        _check_prefixes(record_id, f"{ORDER_ID_PREFIX}-{order}", token)
        people.append(
            Identity(
                record_id=record_id,
                given_name=given,
                family_name=family,
                given_name_latin=latin_given,
                family_name_latin=latin_family,
                email=mailbox(index, latin_given, latin_family, domain),
                phone=thai_mobile(rng, used_phones),
                national_id=failing_thai_id(rng),
                card_pan=card_pan(rng, issuer, network),
                token=token,
                address=(
                    f"{rng.randrange(8, 200)}/{rng.randrange(1, 20)} "
                    f"{streets[index % len(streets)][0]} "
                    f"Khwaeng {streets[index % len(streets)][1]} Bangkok"
                ),
                order_id=f"{ORDER_ID_PREFIX}-{order}",
            )
        )
    return tuple(people)

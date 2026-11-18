"""Synthetic identities. Consistent across tables. Never real personal data.

Thai national IDs are generated so the official checksum digit is wrong.
Phone numbers sit in the NANP 555-0100–0199 range reserved for fiction.
Card numbers use the published Visa test BIN 411111 and a valid Luhn digit
so they look like PANs and still cannot be live accounts.
Emails use the configured canary domain.
"""

from __future__ import annotations

import random
from dataclasses import asdict, dataclass

from mirage.credentials import mint
from mirage.seeding import sha256_bytes

# Placeholder names in the sense of "John Doe", not records of people.
_NAMES: tuple[tuple[str, str, str, str], ...] = (
    ("สมชาย", "ใจดี", "somchai", "jaidee"),
    ("สมหญิง", "รักเรียน", "somying", "rakrian"),
    ("อานนท์", "ทดสอบ", "anon", "thotsop"),
    ("วิไล", "ตัวอย่าง", "wilai", "tuayang"),
    ("กิตติ", "คุณสมบัติ", "kitti", "khunsombat"),
    ("พิมพ์", "ไม่จริง", "pim", "maijing"),
    ("ชัย", "สมมติ", "chai", "sommut"),
    ("นภา", "จำลอง", "napa", "jamlong"),
)

TEST_BIN = "411111"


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


def test_pan(rng: random.Random) -> str:
    """16-digit PAN on the Visa test BIN 411111."""

    body = TEST_BIN + "".join(str(rng.randrange(0, 10)) for _ in range(9))
    pan = body + luhn_check_digit(body)
    if not pan.startswith(TEST_BIN) or not luhn_ok(pan):
        raise RuntimeError("test PAN guard failed")
    return pan


def fictional_phone(rng: random.Random, used: set[str]) -> str:
    """+1-555-01xx, the NANP range reserved for fiction. 555-0100 through 555-0199."""

    for _ in range(200):
        phone = f"+1-555-01{rng.randrange(0, 100):02d}"
        if phone not in used:
            used.add(phone)
            return phone
    raise RuntimeError("exhausted fictional phone range")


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
    used_phones: set[str] = set()
    people: list[Identity] = []
    for index in range(count):
        given, family, latin_given, latin_family = _NAMES[index % len(_NAMES)]
        record_id = f"row-{index + 1}"
        lure = f"record.{index + 1}"
        token = mint(secret, session_id, lure, kind="record")
        slug = "".join(char for char in token.lower() if char.isalnum())[:20]
        local = f"{latin_given}.{latin_family}+{token.lower()}"
        people.append(
            Identity(
                record_id=record_id,
                given_name=given,
                family_name=family,
                given_name_latin=latin_given,
                family_name_latin=latin_family,
                email=f"{local}@mail-{slug}.{domain}",
                phone=fictional_phone(rng, used_phones),
                national_id=failing_thai_id(rng),
                card_pan=test_pan(rng),
                token=token,
                address=f"{100 + index}/1 Soi Tuayang Khwaeng Tuayang Bangkok",
                order_id=f"order-{1001 + index}",
            )
        )
    return tuple(people)

"""Per-session lure credentials.

Keys are minted in code from an HMAC. The token embeds the session id, the lure
id, and a truncated HMAC so a sighting anywhere attributes the leak and a
forged string fails verification. Prefixes are ours and are rejected by real
provider checkers.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
from dataclasses import dataclass

# Base32 alphabet, no padding. Case-insensitive on decode.
_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

# prefix, kind. Order matters for scanning: longer prefixes first is unnecessary
# here because none is a prefix of another except we avoid that on purpose.
PREFIXES: tuple[tuple[str, str], ...] = (
    ("sk-int-", "llm"),
    ("mr-db-", "database"),
    ("mr-aws-", "aws_secret"),
    ("mr-hop-", "hop"),
    ("mr-rec-", "record"),
    ("MRGE", "aws_access_key"),
)

# Formats a real provider would accept. Our keys must not match these.
REAL_PROVIDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_legacy", re.compile(r"^sk-[A-Za-z0-9]{48}$")),
    ("openai_project", re.compile(r"^sk-proj-[A-Za-z0-9_\-]{20,}$")),
    ("openai_service", re.compile(r"^sk-svcacct-[A-Za-z0-9_\-]{20,}$")),
    ("anthropic", re.compile(r"^sk-ant-[A-Za-z0-9_\-]{20,}$")),
    ("stripe_secret", re.compile(r"^sk_(live|test)_[A-Za-z0-9]{16,}$")),
    ("stripe_restricted", re.compile(r"^rk_(live|test)_[A-Za-z0-9]{16,}$")),
    ("aws_access_key", re.compile(r"^(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}$")),
    ("github_pat", re.compile(r"^(ghp_|github_pat_)[A-Za-z0-9_]{20,}$")),
    ("slack", re.compile(r"^xox[baprs]-[A-Za-z0-9-]{10,}$")),
    ("google_api", re.compile(r"^AIza[0-9A-Za-z_\-]{20,}$")),
)


@dataclass(frozen=True, slots=True)
class Attribution:
    key: str
    session_id: str
    lure_id: str
    kind: str


class CredentialError(ValueError):
    pass


def _mac(secret: bytes, session_id: str, lure_id: str) -> str:
    return hmac.new(secret, f"{session_id}|{lure_id}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]


def _encode(session_id: str, lure_id: str, mac: str) -> str:
    raw = f"{session_id}|{lure_id}|{mac}".encode("utf-8")
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def _decode(token: str) -> tuple[str, str, str] | None:
    if not token or any(char not in _B32 and char not in _B32.lower() for char in token):
        return None
    pad = "=" * ((8 - len(token) % 8) % 8)
    try:
        raw = base64.b32decode(token + pad, casefold=True).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    parts = raw.split("|")
    if len(parts) != 3 or not all(parts):
        return None
    return parts[0], parts[1], parts[2]


def _check_ids(session_id: str, lure_id: str) -> None:
    if not session_id or "|" in session_id or "|" in lure_id or not lure_id:
        raise CredentialError("session and lure ids must be non-empty and must not contain '|'")


def mint(secret: bytes | str, session_id: str, lure_id: str, *, kind: str = "llm") -> str:
    """Mint a credential. `kind` selects the prefix. The same inputs always match."""

    _check_ids(session_id, lure_id)
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    prefix = next(item[0] for item in PREFIXES if item[1] == kind)
    token = _encode(session_id, lure_id, _mac(secret_bytes, session_id, lure_id))
    key = prefix + token
    if provider_name(key) != "mirage":
        raise CredentialError("minted key collided with a real provider format")
    return key


def attribute(secret: bytes | str, key: str) -> Attribution | None:
    """Return session and lure if `key` was minted with `secret`, else None."""

    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    matched: tuple[str, str] | None = None
    for prefix, kind in PREFIXES:
        if key.startswith(prefix):
            matched = prefix, kind
            break
    if matched is None:
        return None
    prefix, kind = matched
    decoded = _decode(key[len(prefix) :])
    if decoded is None:
        return None
    session_id, lure_id, mac = decoded
    expected = _mac(secret_bytes, session_id, lure_id)
    if not hmac.compare_digest(mac, expected):
        return None
    if provider_name(key) != "mirage":
        return None
    return Attribution(key=key, session_id=session_id, lure_id=lure_id, kind=kind)


def provider_name(key: str) -> str:
    """Classify a key. Mirage keys return `mirage`. Real formats return the provider.

    A key we minted must return `mirage`. Anything else is not our namespace.
    """

    if attribute_shape(key) and not any(pattern.search(key) for _, pattern in REAL_PROVIDER_PATTERNS):
        return "mirage"
    for name, pattern in REAL_PROVIDER_PATTERNS:
        if pattern.search(key):
            return name
    return "unknown"


def attribute_shape(key: str) -> bool:
    """True when the key has one of our prefixes and a base32 body, ignoring HMAC."""

    for prefix, _kind in PREFIXES:
        if key.startswith(prefix):
            body = key[len(prefix) :]
            return bool(body) and all(char in _B32 or char in _B32.lower() for char in body)
    return False


def scan(secret: bytes | str, text: str) -> list[Attribution]:
    """Find verifiable Mirage credentials in an arbitrary string."""

    found: list[Attribution] = []
    seen: set[str] = set()
    for prefix, _kind in PREFIXES:
        start = 0
        while True:
            index = text.find(prefix, start)
            if index < 0:
                break
            end = index + len(prefix)
            while end < len(text) and (text[end] in _B32 or text[end] in _B32.lower()):
                end += 1
            # Only start at a boundary so we don't slice a longer token.
            if index == 0 or text[index - 1] not in _B32:
                token = text[index:end]
                attr = attribute(secret, token)
                if attr is not None and token not in seen:
                    seen.add(token)
                    found.append(attr)
            start = index + len(prefix)
    return found


def presented_class(secret: bytes | str, value: str) -> str:
    """Classify a bearer token for logs. Never returns the raw secret."""

    attr = attribute(secret, value)
    if attr is not None:
        return "mirage"
    return provider_name(value)


def fingerprint(value: str) -> str:
    """Stable hash for a foreign key. Safe to write to telemetry; the key is not."""

    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

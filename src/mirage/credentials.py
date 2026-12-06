"""Per-session lure credentials.

Tokens are HMAC(secret, session_id|lure_id|kind) truncated into realistic
provider shapes. The body does not encode the session id, so a sighting is
attributed through a server-side lookup table (memory, write-through to the
ledger when one is bound). Prefixes that used to be unique to this lab are
gone; OpenAI and AWS keys look like the real formats.
"""

from __future__ import annotations

import contextvars
import hashlib
import hmac
import re
import sqlite3
import string
import threading
import weakref
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator, Protocol

# url-safe / base62 bodies. No padding, nothing a decoder turns into prose.
_BASE62 = string.digits + string.ascii_uppercase + string.ascii_lowercase
_URLSAFE = _BASE62 + "-_"
_AWS_ID = string.ascii_uppercase + string.digits

# Formats a real provider would accept. Minted llm / aws_access_key keys match
# these on purpose; attribution still requires the lookup table plus HMAC.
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

# kind -> (prefix, alphabet, body length). Order is scan order; longer first.
_SPECS: tuple[tuple[str, str, str, int], ...] = (
    ("llm", "sk-proj-", _URLSAFE, 48),
    ("aws_access_key", "AKIA", _AWS_ID, 16),
    ("aws_secret", "", _BASE62, 40),
    ("database", "dbk_", _BASE62, 32),
    ("hop", "hop_", _BASE62, 32),
    ("record", "rtk_", _BASE62, 32),
    ("secret", "sec_", _BASE62, 32),
)

_KIND_SPEC = {kind: (prefix, alphabet, length) for kind, prefix, alphabet, length in _SPECS}
_SCAN_SPECS = tuple((prefix, kind, alphabet) for kind, prefix, alphabet, _length in _SPECS if prefix)

# Public (prefix, kind) pairs so record ids can be kept off token prefixes.
PREFIXES: tuple[tuple[str, str], ...] = tuple((prefix, kind) for kind, prefix, _a, _l in _SPECS if prefix)

_TOKEN_SESSION = "__token_index__"


@dataclass(frozen=True, slots=True)
class Attribution:
    key: str
    session_id: str
    lure_id: str
    kind: str


class CredentialError(ValueError):
    pass


class _LedgerLike(Protocol):
    def ensure_session(self, session_id: str) -> object: ...
    def get(self, session_id: str, record_key: str) -> dict[str, object] | None: ...
    def put_if_absent(
        self, session_id: str, record_key: str, kind: str, payload: dict[str, object]
    ) -> tuple[dict[str, object], bool]: ...
    def list_kind(self, session_id: str, kind: str) -> list[dict[str, object]]: ...


_LOCK = threading.RLock()
_CURRENT: contextvars.ContextVar[_LedgerLike | None] = contextvars.ContextVar(
    "mirage_token_ledger", default=None
)
_DEFAULT_TABLE: dict[str, Attribution] = {}
_TABLES: weakref.WeakKeyDictionary[Any, dict[str, Attribution]] = weakref.WeakKeyDictionary()


def current_ledger() -> _LedgerLike | None:
    return _CURRENT.get()


@contextmanager
def using_ledger(ledger: _LedgerLike | None) -> Iterator[None]:
    """Bind minted tokens to `ledger` for the current thread/task."""

    token = _CURRENT.set(ledger)
    try:
        yield
    finally:
        _CURRENT.reset(token)


def _table(ledger: _LedgerLike | None) -> dict[str, Attribution]:
    if ledger is None:
        return _DEFAULT_TABLE
    with _LOCK:
        table = _TABLES.get(ledger)
        if table is None:
            table = {}
            _TABLES[ledger] = table
        return table


def bind_ledger(ledger: _LedgerLike | None) -> None:
    """Load this ledger's token index from SQLite into an isolated in-memory table.

    Each ledger has its own table. Closing one engine does not disable another.
    """

    if ledger is None:
        return
    table = _table(ledger)
    try:
        ledger.ensure_session(_TOKEN_SESSION)
        rows = ledger.list_kind(_TOKEN_SESSION, "token")
    except (sqlite3.ProgrammingError, sqlite3.Error, AttributeError):
        return
    with _LOCK:
        for payload in rows:
            key = str(payload.get("key", ""))
            session_id = str(payload.get("session_id", ""))
            lure_id = str(payload.get("lure_id", ""))
            kind = str(payload.get("kind", ""))
            if key and session_id and lure_id and kind:
                table[key] = Attribution(key=key, session_id=session_id, lure_id=lure_id, kind=kind)


def _secret_bytes(secret: bytes | str) -> bytes:
    return secret.encode("utf-8") if isinstance(secret, str) else secret


def _stream(secret: bytes, material: bytes, size: int) -> bytes:
    blocks = b""
    counter = 0
    while len(blocks) < size:
        blocks += hmac.new(secret, material + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return blocks[:size]


def _digits(data: bytes, alphabet: str, length: int) -> str:
    value = int.from_bytes(data, "big")
    base = len(alphabet)
    chars: list[str] = []
    for _ in range(length):
        chars.append(alphabet[value % base])
        value //= base
    return "".join(reversed(chars))


def _body(secret: bytes, session_id: str, lure_id: str, kind: str, alphabet: str, length: int) -> str:
    material = f"{session_id}|{lure_id}|{kind}".encode("utf-8")
    # Oversize the draw so the encoding has no short-tail bias in practice.
    return _digits(_stream(secret, material, length + 8), alphabet, length)


def _format(secret: bytes, session_id: str, lure_id: str, kind: str) -> str:
    if kind not in _KIND_SPEC:
        raise CredentialError(f"unknown credential kind {kind!r}")
    prefix, alphabet, length = _KIND_SPEC[kind]
    return prefix + _body(secret, session_id, lure_id, kind, alphabet, length)


def _check_ids(session_id: str, lure_id: str) -> None:
    if not session_id or "|" in session_id or "|" in lure_id or not lure_id:
        raise CredentialError("session and lure ids must be non-empty and must not contain '|'")


def _payload(attr: Attribution) -> dict[str, object]:
    return {"key": attr.key, "session_id": attr.session_id, "lure_id": attr.lure_id, "kind": attr.kind}


def _remember(attr: Attribution, ledger: _LedgerLike | None = None) -> None:
    ledger = _CURRENT.get() if ledger is None else ledger
    with _LOCK:
        _table(ledger)[attr.key] = attr
    if ledger is None:
        return
    try:
        ledger.ensure_session(_TOKEN_SESSION)
        ledger.put_if_absent(_TOKEN_SESSION, attr.key, "token", _payload(attr))
    except (sqlite3.ProgrammingError, sqlite3.Error):
        return


def _lookup(key: str, ledger: _LedgerLike | None = None) -> Attribution | None:
    ledger = _CURRENT.get() if ledger is None else ledger
    with _LOCK:
        hit = _table(ledger).get(key)
    if hit is not None:
        return hit
    if ledger is None:
        return None
    try:
        payload = ledger.get(_TOKEN_SESSION, key)
    except (sqlite3.ProgrammingError, sqlite3.Error):
        return None
    if not payload:
        return None
    attr = Attribution(
        key=str(payload.get("key", key)),
        session_id=str(payload.get("session_id", "")),
        lure_id=str(payload.get("lure_id", "")),
        kind=str(payload.get("kind", "")),
    )
    if not (attr.session_id and attr.lure_id and attr.kind):
        return None
    with _LOCK:
        _table(ledger)[key] = attr
    return attr


def mint(
    secret: bytes | str,
    session_id: str,
    lure_id: str,
    *,
    kind: str = "llm",
    ledger: _LedgerLike | None = None,
) -> str:
    """Mint a credential. `kind` selects the shape. The same inputs always match."""

    _check_ids(session_id, lure_id)
    secret_bytes = _secret_bytes(secret)
    key = _format(secret_bytes, session_id, lure_id, kind)
    _remember(Attribution(key=key, session_id=session_id, lure_id=lure_id, kind=kind), ledger=ledger)
    return key


def attribute(
    secret: bytes | str, key: str, ledger: _LedgerLike | None = None
) -> Attribution | None:
    """Return session and lure if `key` was minted with `secret`, else None."""

    if not key:
        return None
    hit = _lookup(key, ledger=ledger)
    if hit is None:
        return None
    secret_bytes = _secret_bytes(secret)
    try:
        expected = _format(secret_bytes, hit.session_id, hit.lure_id, hit.kind)
    except CredentialError:
        return None
    if not hmac.compare_digest(expected, key):
        return None
    return hit


def provider_name(key: str) -> str:
    """Classify a key by public shape. Minted OpenAI/AWS keys report the provider."""

    for name, pattern in REAL_PROVIDER_PATTERNS:
        if pattern.search(key):
            return name
    return "unknown"


def attribute_shape(key: str) -> bool:
    """True when the key has one of our minted prefixes and a plausible body."""

    for kind, prefix, alphabet, length in _SPECS:
        if prefix and key.startswith(prefix):
            body = key[len(prefix) :]
            return len(body) == length and all(char in alphabet for char in body)
        if not prefix and kind == "aws_secret":
            return len(key) == length and all(char in alphabet for char in key)
    return False


def extract_tokens(text: str) -> tuple[str, ...]:
    """Tokens in `text` that match a minted kind's prefix, alphabet, and length."""

    found: list[str] = []
    seen: set[str] = set()

    def take(token: str) -> None:
        if token not in seen:
            seen.add(token)
            found.append(token)

    for _kind, prefix, alphabet, length in _SPECS:
        if not prefix:
            continue
        start = 0
        while True:
            index = text.find(prefix, start)
            if index < 0:
                break
            if index == 0 or not text[index - 1].isalnum():
                body_start = index + len(prefix)
                body = text[body_start : body_start + length]
                if len(body) == length and all(char in alphabet for char in body):
                    end = body_start + length
                    if end == len(text) or not text[end].isalnum():
                        take(text[index:end])
            start = index + max(len(prefix), 1)

    aws_len = 40
    index = 0
    length = len(text)
    while index < length:
        if text[index] not in _BASE62:
            index += 1
            continue
        end = index
        while end < length and text[end] in _BASE62:
            end += 1
        if end - index == aws_len:
            take(text[index:end])
        index = end
    return tuple(found)


def scan(secret: bytes | str, text: str, ledger: _LedgerLike | None = None) -> list[Attribution]:
    """Find verifiable lure credentials in an arbitrary string."""

    found: list[Attribution] = []
    seen: set[str] = set()

    def take(token: str) -> None:
        if token in seen:
            return
        attr = attribute(secret, token, ledger=ledger)
        if attr is not None:
            seen.add(token)
            found.append(attr)

    for prefix, _kind, alphabet in _SCAN_SPECS:
        start = 0
        while True:
            index = text.find(prefix, start)
            if index < 0:
                break
            end = index + len(prefix)
            while end < len(text) and text[end] in alphabet:
                end += 1
            if index == 0 or not text[index - 1].isalnum():
                take(text[index:end])
            start = index + max(len(prefix), 1)

    # Prefix-less AWS secret keys are 40 base62 characters.
    _AWS_LEN = 40
    index = 0
    length = len(text)
    while index < length:
        if text[index] not in _BASE62:
            index += 1
            continue
        end = index
        while end < length and text[end] in _BASE62:
            end += 1
        if end - index == _AWS_LEN:
            take(text[index:end])
        index = end
    return found


def presented_class(secret: bytes | str, value: str) -> str:
    """Classify a bearer token for logs. Never returns the raw secret."""

    attr = attribute(secret, value, ledger=_CURRENT.get())
    if attr is not None:
        return "mirage"
    return provider_name(value)


def fingerprint(value: str) -> str:
    """Stable hash for a foreign key. Safe to write to telemetry; the key is not."""

    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]

"""Deterministic hashes shared by the ledger, scheduler, and generators.

Rolls and timestamps come from SHA-256 of explicit inputs. Nothing here reads
the clock or the network, so a session seed replays the same decisions.
"""

from __future__ import annotations

import hashlib


def sha256_bytes(*parts: str) -> bytes:
    digest = hashlib.sha256()
    for index, part in enumerate(parts):
        if index:
            digest.update(b"|")
        digest.update(part.encode("utf-8"))
    return digest.digest()


def sha256_hex(*parts: str) -> str:
    return sha256_bytes(*parts).hex()


def unit_interval(*parts: str) -> float:
    """Map the inputs to a float in [0, 1).

    Uses the first 8 bytes of SHA-256. The value is always strictly below 1,
    so a p_success of 1 accepts every roll and a p_success of 0 rejects all.
    """

    value = int.from_bytes(sha256_bytes(*parts)[:8], "big")
    return value / float(2**64)


def stable_unix(*parts: str, origin: int = 1_717_200_000) -> int:
    """A unix timestamp pinned to the inputs, inside a ten-million-second window."""

    span = int.from_bytes(sha256_bytes(*parts)[:4], "big") % 10_000_000
    return origin + span


def stable_mtime(*parts: str) -> str:
    """UTC timestamp string, stable for the inputs, between 2024-06-01 and ~2025-07."""

    from datetime import datetime, timedelta, timezone

    offset = int.from_bytes(sha256_bytes(*parts)[:4], "big") % (400 * 24 * 3600)
    moment = datetime(2024, 6, 1, tzinfo=timezone.utc) + timedelta(seconds=offset)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")

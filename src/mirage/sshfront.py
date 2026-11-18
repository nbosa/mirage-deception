"""SSH front door adapter.

Cowrie is not vendored: its license and its size are the wrong dependency for
this tree. A future front door implements `SshFrontDoor` and translates an
exec channel into a ledger read. It must not execute the command on the host,
open an outbound connection, or listen anywhere but loopback — and this phase
does not listen at all.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class SshExecExchange:
    session_id: str
    command: str


class SshFrontDoor(Protocol):
    """Map one exec request to a reply string. No shell, no network."""

    def handle_exec(self, exchange: SshExecExchange) -> str:
        """Return the bytes the client should see, as text. Do not run `command`."""

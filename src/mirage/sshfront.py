"""Fake-shell front door.

Cowrie is not vendored. The shell that operators and lab agents use is
`mirage.shell` plus the loopback line listener in `mirage.shellfront`. This
module is the exec adapter: one command string in, ledger-backed text out.
It does not listen, does not import a shell binary, and does not open sockets.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Protocol

from mirage.engine import Engine
from mirage.shell import Shell


@dataclass(frozen=True, slots=True)
class SshExecExchange:
    session_id: str
    command: str


class SshFrontDoor(Protocol):
    """Map one exec request to a reply string. No host shell and no network."""

    def handle_exec(self, exchange: SshExecExchange) -> str:
        """Return the text the client should see. Do not run `command` on the host."""


class LedgerShell:
    """`SshFrontDoor` backed by the shared World State Ledger."""

    def __init__(self, engine: Engine, session_id: str) -> None:
        self.engine = engine
        self.session_id = session_id

    def handle_exec(self, exchange: SshExecExchange) -> str:
        sid = exchange.session_id or self.session_id or secrets.token_hex(8)
        shell = Shell(self.engine, sid)
        result = shell.run(exchange.command)
        return result.output.decode("utf-8", "replace")

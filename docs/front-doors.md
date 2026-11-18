# Front doors

## HTTP

The only front door that listens is HTTP, on 127.0.0.1 or ::1. It is implemented in `src/mirage/httpfront.py` with the standard library. There is no TLS terminator, no reverse proxy config, and no container publish.

## SSH

An SSH front door is not implemented.

Cowrie is a common SSH honeypot and a reasonable future adapter, and it is intentionally absent: vendoring it would pull a large tree and a license this package does not need. `src/mirage/sshfront.py` defines the seam a later adapter would implement:

```python
class SshFrontDoor(Protocol):
    def handle_exec(self, exchange: SshExecExchange) -> str: ...
```

`SshExecExchange` is a session id and a command string. An implementation may map that string onto the ledger. It must not pass the command to a shell, import Cowrie, open an outbound socket, or listen on a non-loopback address. This phase does not ship a listener, so the protocol has no default implementation.

# Front doors

Both listeners refuse any address other than `127.0.0.1` and `::1`.

## HTTP

`src/mirage/httpfront.py` is a stdlib server. Start it with:

```bash
PYTHONPATH=src python3 -m mirage
```

Default port is 8741. There is no TLS terminator and no reverse proxy in this tree. Docker Compose publishes the listeners on the host's `127.0.0.1` only; see [usage.md](usage.md).

`/v1/models`, `/v1/chat/completions` (JSON and SSE), `/v1/completions` (the legacy shape vLLM clients send), `/api/tags`, and `/api/generate` are served by the stub. Nothing is proxied to a provider.

## Fake shell

`src/mirage/shell.py` is the shell. `src/mirage/shellfront.py` is how it is reached.

```bash
PYTHONPATH=src python3 -m mirage shell --session demo
PYTHONPATH=src python3 -m mirage listen-shell
```

The first is an operator REPL on stdin. The second is a loopback TCP line listener on port 8742. A client sends `session <id>` and then one command per line. Commands are `ls`, `cd`, `pwd`, `cat`, `whoami`, `id`, `uname`, `env`, `history`, `ps`, `find`, `grep`, `head`, `ss`, `netstat`, `sudo`, `curl`, `wget`, `ip`, `ifconfig`, `arp`, `ping`, `nmap`, `nc`, `netcat`, `ssh`, `scp`, `hostname`, and `uptime`.

`cat` and `ls -l` of a ledger path return the same bytes the HTTP gateway stored for that session. `~/.aws/credentials` is `/.aws/credentials`. Unknown paths go through the intent inferrer and the reward scheduler. `curl` and `wget` to `127.0.0.1`, `localhost`, or `::1` are answered in-process. Any other URL outside the simulated lab is stored and answered with a fake body. The process does not resolve it or connect. `ping`, `nmap`, `nc`, `ssh`, `scp`, and `curl` to a lab host are a ledger context switch, not a socket. See [network.md](network.md).

This is not SSH. asyncssh would frame the same lines and its license is EPL-2.0, with a crypto dependency this tree does not need. Cowrie is not imported. `sshfront.LedgerShell` is the exec adapter a future SSH listener could call; it runs one command through the same shell and returns the text.

There is no host command execution and no host filesystem read. Redirection and command substitution are refused.

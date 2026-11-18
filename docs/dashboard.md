# Dashboard

Admin dashboard, same process, separate port. It does not start unless you set a token. There is no default password.

```bash
export MIRAGE_ADMIN_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(24))')"
PYTHONPATH=src python3 -m mirage
```

That also prints `mirage admin on http://127.0.0.1:8743`. Open that URL, paste the token, and use Live for the SSE stream or History for search. A session id in the table opens its replay timeline. History filters are `session`, `goal`, `canary` (`before_notice`, `after_notice`, or `transition`), `since`, `until`, and `q`.

The admin port binds to loopback only. To view it from another machine, point your own reverse proxy or SSH tunnel at `127.0.0.1:8743`. This tree does not ship that proxy.

Live events include hops as they are written. Replay draws that session's path on the lab graph. The Topology page shows the deployment map and a JSON or YAML editor. Saving an overlay replaces the preset for new sessions. A session that has already looked at the lab keeps the frozen copy. The map itself is in [network.md](network.md).

Inside Docker Compose the dashboard is on `http://127.0.0.1:8743/` after you export `MIRAGE_ADMIN_TOKEN`. See [usage.md](usage.md).

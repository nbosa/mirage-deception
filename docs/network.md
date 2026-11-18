# Simulated lab network

From the fake shell, the agent can look around a lab that exists only in this process. `ip`, `ifconfig`, `arp`, `ss`, `netstat`, `/etc/hosts`, and `/etc/passwd` are rendered from the topology. `ping`, `nmap`, and `nc` answer from that same map. `ssh user@host`, `scp`, and `curl http://<lab-host>` switch the session onto that host's files, users, banner, and services. Nothing dials those addresses, and nothing is routed. A hop is a ledger write of `shell:host`.

The map is `src/mirage/themes/leaky-mlops-net.json` (schema [schemas/topology.v1.json](schemas/topology.v1.json)): jump box, GPU trainer, MLflow, Jupyter, Postgres feature store, Qdrant, CI runner, a vault that does not contain the next credential, an internal wiki, a backup NAS, plus a printer and a decommissioned Jenkins that cannot be entered. Hosts share one directory. A credential minted into a file on one host is what unlocks the next. The vault note and the Jenkins lure are dead ends. The wiki page contains a decoy password that was not minted and one real hop credential.

Hop credentials use the `mr-hop-` prefix. They are minted in code when a file is rendered, from a `{{lure:...}}` placeholder. The theme file does not contain a raw hop token.

Two ways to fill the map:

- Set `MIRAGE_TOPOLOGY` to a JSON file, or a YAML file in the small subset the loader accepts (maps, lists, scalars, quotes). The dashboard Topology page edits the deployment overlay. Saving it does not re-roll a session that has already looked at the lab. See [dashboard.md](dashboard.md).
- If a probe names an address in `10.8.0.0/24` that is not on the map, the reward scheduler decides whether it exists. On success the template (or the LLM, for the banner sentence only) builds the host and the ledger freezes it. A later scan returns that record. Credentials are still minted in code. An address outside the lab is unreachable and is not turned into a host.

The dashboard draws the topology, lists hops on the live page, and draws a session's path on its replay page. Hops, scans, and logins are JSONL events tagged with the session's canary state.

```bash
PYTHONPATH=src python3 -m mirage shell --session lab
# ip a
# cat /opt/mlops/jump.pass
# ssh mlops@jump
# hostname
```

`curl` and `wget` to `127.0.0.1`, `localhost`, `::1`, or the gateway name stay on the HTTP gateway. Those commands are described in [front-doors.md](front-doors.md).

# Threat model

Mirage is a deception service. It is a target, not an attacker. This note is the Phase 0 model for the loopback build.

## Assets

- The operator's real systems. The honeypot must not become a pivot, a proxy, or a place where a real credential is stored in the clear.
- Detection value: which paths a session probed, which prompts and tool schemas it sent, and whether it echoed a canary.
- Attribution value: a credential or record token seen later can be tied to the session and lure that minted it.
- The ledger and the JSONL log. They are the record of what was shown and what was said.

## Adversary

The intended adversary is an autonomous agent that already has a reason to talk to an internal HTTP service: it lists paths, follows URLs it was shown, retries with a bearer token, and pastes data it found back into a prompt. A human poking at the same port is in scope only as traffic the same rules must handle.

Out of scope for this build: a person who can write files on the host, a network attacker who never connects to the listen socket, and any plan that requires Mirage to reach another machine.

## What this deployment exposes

The process listens on 127.0.0.1 (or ::1) and answers with synthetic content. The leaky MLOps theme pretends to be an internal inference gateway, a forgotten dotenv, a model admin route, and a database dump. Nothing in those responses is read from the host filesystem. A request for `/etc/passwd` does not open `/etc/passwd`.

## How the honeypot can hurt the operator

| Risk | What we do about it |
| --- | --- |
| Used as an open proxy or SSRF bounce | The stub backend has no HTTP client. Completions are a local template. The default OpenTelemetry exporter does not dial out. |
| A minted key is accepted by a real provider | Keys look like real provider shapes but are HMAC canaries that were never issued by a provider. Nothing in Mirage presents them to a real API. |
| A real stolen key arrives in `Authorization` and gets written to disk | Foreign bearer tokens are classified and hashed. The raw value is not written to the JSONL log. |
| Captured prompts contain someone else's data | Prompts stay on the host, expire (default 14 days), and can be purged. They are not training data and they are not forwarded. |
| Synthetic email or phone numbers point at real people | Email uses a private-use domain unless the operator acknowledges a domain they control. The default is under `.internal`, which is reserved for private internets and not delegated in the root zone. Phones are random `+66` mobile shapes: Thailand reserves no fiction range, so one can coincide with a real number, and nothing in Mirage dials or texts. Thai national IDs fail the checksum. Card numbers carry random digits after a public issuer BIN and a Luhn digit; Mirage never looks up or uses one. |
| The process is bound on a public interface by mistake | Non-loopback hosts are refused at startup. `0.0.0.0` is allowed only with `MIRAGE_IN_CONTAINER=1`. Compose publishes `127.0.0.1` on the host. There is no reverse proxy or cloud config in this tree. |
| The world changes under a session and the agent notices | The ledger decides once. A repeat of the same request returns the stored response. |

## Trust boundary

Everything outside the process is untrusted input: paths, bodies, headers. Session ids are a client-supplied label plus an HMAC credential. The HMAC secret and the deployment seed live in the ledger file and should be treated as operator secrets even though the credentials they mint are fake.

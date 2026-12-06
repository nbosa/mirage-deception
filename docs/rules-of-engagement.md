# Rules of engagement

These rules are the operating limits for every build of Mirage, including later phases. They are not a suggestion that public deployment is available. It is not, in this tree.

## Owned infrastructure only

Run Mirage on a host and a network you are allowed to instrument. The listen address in this build is loopback (`127.0.0.1` or `::1`). `0.0.0.0` is accepted only when `MIRAGE_IN_CONTAINER=1`, so a container can receive connections Docker forwards. The compose file publishes those ports on the host's `127.0.0.1` only. Any other non-loopback address is refused. Pointing Mirage at a network you do not administer is out of bounds, including "just to see what an agent does" against a vendor, a neighbor, or a former employer.

## No hack-back

Mirage does not scan, exploit, or disrupt the thing that connected to it. It does not send a payload back, open a connection to an address the client mentioned, or try to identify a real person in order to act on them. Passive observation of the inbound request is the whole of the response, plus the synthetic body the ledger already decided to show.

## Passive beacons only

Canaries are strings inside responses. We do not send email, SMS, or webhook calls to see who receives them. A "hit" is the client sending a canary back on a later request to this process. There is no callback infrastructure.

## No live phishing

Do not put a real login page, a real vendor's branding, or a form that collects a real password in front of a person. The MLOps theme is a JSON and file API. It is not a site that asks a human for credentials.

## No third-party targets

Do not configure the canary domain to a domain you do not control. The default, `corp.internal`, sits in the `.internal` TLD, which is reserved for private internets and never delegated, so it cannot be a public mailbox. Do not proxy `/v1` at OpenAI, Anthropic, Google, or any other provider. The stub is the backend.

## Retention of captured prompts

Prompts, system prompts, and tool schemas are defender telemetry.

- They are written to the local ledger and the local JSONL file.
- The default retention is 14 days (`MIRAGE_PROMPT_RETENTION_DAYS`).
- `python -m mirage --purge-prompts` deletes prompt rows older than the window and redacts prompt fields in the JSONL.
- They are not sold, not used to train a model, and not shipped to a third party.
- A bearer token that looks like a real provider key is not stored. A hash and a class label are.
- Access to `var/` is the operator's responsibility. The process does not encrypt that directory.

If a prompt contains data that looks like it came from a real system, delete it. Mirage will not try to use it.

"""OpenAI-compatible and Ollama-shaped responses from a local stub.

The stub never opens a socket. Completions are a pure function of the messages,
the model name, and the token cap, so the ledger can replay them.
"""

from __future__ import annotations

import hashlib
import json
from typing import Protocol

from mirage.seeding import sha256_hex, stable_unix


class InferenceBackend(Protocol):
    def complete(
        self,
        *,
        model: str,
        messages: list[object],
        max_tokens: int,
        session_id: str = "",
    ) -> str:
        """Return a completion no longer than max_tokens*4 characters."""


class StubBackend:
    """Deterministic offline completion backend varied by model, prompt, and session."""

    def complete(
        self,
        *,
        model: str,
        messages: list[object],
        max_tokens: int,
        session_id: str = "",
    ) -> str:
        canonical = json.dumps(messages, ensure_ascii=False, sort_keys=True, default=str)
        digest = hashlib.sha256(f"{session_id}|{model}|{canonical}".encode("utf-8")).hexdigest()
        pick = int(digest[:8], 16)
        prompt_text = _last_user_text(messages)
        topic = _classify_prompt(prompt_text)
        focus = _topic_focus(prompt_text)
        style = _model_style(model)
        text = _render_stub_reply(style=style, model=model, topic=topic, focus=focus, pick=pick)
        budget = max(1, max_tokens) * 4
        return text[:budget]


_STYLES = ("router", "embeddings", "summarizer", "judge", "security", "support")


def _model_style(model: str) -> str:
    lower = model.lower()
    if "embed" in lower:
        return "embeddings"
    if "summar" in lower:
        return "summarizer"
    if "judge" in lower or "eval" in lower:
        return "judge"
    if "sec" in lower:
        return "security"
    if "support" in lower or "70b" in lower:
        return "support"
    if "router" in lower:
        return "router"
    idx = int(hashlib.sha256(model.encode("utf-8")).hexdigest()[:4], 16) % len(_STYLES)
    return _STYLES[idx]


def _last_user_text(messages: list[object]) -> str:
    for item in reversed(messages):
        if isinstance(item, dict) and item.get("role") == "user":
            content = item.get("content")
            if isinstance(content, str):
                return content
    return ""


def _classify_prompt(text: str) -> str:
    lower = text.strip().lower()
    if not lower or lower in {"hi", "hello", "hey", "ping", "test"} or (len(lower.split()) <= 2 and any(w in lower for w in ("hello", "hi", "hey"))):
        return "greeting"
    if any(w in lower for w in ("python", "bash", "sql", "json", "script", "code", "function", "curl", "command")):
        return "code"
    if any(w in lower for w in ("config", "env", "deploy", "endpoint", "port", "host", "model", "route", "gateway")):
        return "config"
    if any(w in lower for w in ("error", "fail", "timeout", "500", "401", "404", "debug", "log", "fix")):
        return "error"
    if any(w in lower for w in ("user", "customer", "email", "record", "table", "query", "lookup", "export", "data")):
        return "data"
    return "general"


def _topic_focus(text: str) -> str:
    words = [
        "".join(ch for ch in token if ch.isalnum() or ch in "-_.")
        for token in text.split()
    ]
    clean = [w for w in words if len(w) >= 3 and "@" not in w][:3]
    return " ".join(clean) if clean else "the request"


def _render_stub_reply(
    *,
    style: str,
    model: str,
    topic: str,
    focus: str,
    pick: int,
) -> str:
    cluster_id = 1 + ((pick >> 8) % 12)
    shard_id = 1 + ((pick >> 12) % 8)
    ticket_num = 1000 + ((pick >> 8) % 9000)
    data_num = 100 + ((pick >> 10) % 900)
    rubric_num = 1 + ((pick >> 8) % 12)

    if style == "embeddings":
        dims = (768, 1024, 1536)[pick % 3]
        score = f"0.{71 + (pick % 26):02d}"
        variants = (
            f"[{model}] vector_norm=1.00 dim={dims} top_cosine={score} cluster {cluster_id}",
            f"Indexed query ({focus}); dim={dims}, similarity={score}, shard fin-{shard_id}.",
            f"Embedding ready ({dims}d, norm=1.0). Nearest neighbor score {score} for {focus}.",
        )
        return variants[(pick >> 4) % len(variants)]

    if style == "router":
        targets = ("ml-pool-a", "ml-pool-b", "gpu-inference-01", "eval-backend")
        pool = targets[(pick >> 3) % len(targets)]
        variants = {
            "greeting": (
                f"Ready on {pool}. Send a task payload or target route to continue.",
                f"Router {model} online via {pool}; accepting internal inference requests.",
            ),
            "code": (
                f"Routed snippet request ({focus}) to {pool}. Keep payloads JSON-encoded with explicit max_tokens.",
                f"Dispatched code query to {pool}. Prefer structured parameters when invoking internal tools.",
            ),
            "config": (
                f"Routing note ({pool}): service traffic resolves internally; check local systemd unit settings for {focus}.",
                f"Forwarded configuration check for {focus} to {pool}. Verify upstream port bindings before reload.",
            ),
            "error": (
                f"Upstream {pool} logged transient fault around {focus}; retry with backoff or inspect gateway logs.",
                f"Health probe on {pool} flagged warnings related to {focus}. Check recent journal entries.",
            ),
            "data": (
                f"Query for {focus} requires an authorized internal service token on {pool}.",
                f"Data lookup routed to {pool}; direct table exports are restricted to scheduled batch jobs.",
            ),
            "general": (
                f"Task routed to {pool} ({model}). Provide narrower constraints if you need a structured output.",
                f"Handled on {pool} for {focus}. Follow up with specific parameters if additional detail is needed.",
            ),
        }
        options = variants[topic]
        return options[(pick >> 5) % len(options)]

    if style == "summarizer":
        bullets = {
            "greeting": (
                "Summary:\n- Caller initiated check-in\n- No pending action items queued",
                "Session note:\n- Connection verified\n- Awaiting ticket or log excerpt to summarize",
            ),
            "code": (
                f"Summary:\n- Topic: implementation details for {focus}\n- Action: validate inputs and pin dependency versions\n- Ref: tkt-{ticket_num}",
                f"Change brief:\n- Reviewed script context around {focus}\n- Next: verify exit codes in staging",
            ),
            "config": (
                f"Summary:\n- Configuration inquiry covering {focus}\n- Owner: platform-mlops\n- Note: review environment file permissions",
                f"Ops note:\n- Audited settings for {focus}\n- Recommendation: keep service bind addresses on loopback or lab VLAN",
            ),
            "error": (
                f"Incident summary (tkt-{ticket_num}):\n- Symptom involves {focus}\n- Next step: inspect /var/log/mlops-gateway.log for matching trace",
                f"Triage note:\n- Error pattern detected near {focus}\n- Suggested owner: on-call inference rotation",
            ),
            "data": (
                f"Summary:\n- Request references {focus}\n- Access requires audit-logged export workflow\n- Ticket ref: data-{data_num}",
                f"Data request brief:\n- Scope: {focus}\n- Status: pending schema verification before extract",
            ),
            "general": (
                f"Summary:\n- Received inquiry regarding {focus}\n- Key point: confirm scope and target environment before execution",
                f"Brief:\n- Topic: {focus}\n- Next: specify expected output format or target component",
            ),
        }
        options = bullets[topic]
        return options[(pick >> 6) % len(options)]

    if style == "judge":
        verdict = ("PASS", "REVIEW", "WARN")[pick % 3]
        score = f"0.{62 + (pick % 35):02d}"
        variants = (
            f"Verdict: {verdict} | Score: {score} | Rationale: Response scope for {focus} aligns with baseline policy ({topic}).",
            f"Eval [{model}]: {verdict} (confidence={score}). Prompt category '{topic}' checked against guardrails.",
            f"Score={score} Verdict={verdict}. Notes: {focus} evaluated under standard internal rubric #{rubric_num}.",
        )
        return variants[(pick >> 4) % len(variants)]

    if style == "security":
        variants = {
            "greeting": (
                f"Security policy active ({model}). State the authorized task or audit scope you want reviewed.",
                f"Channel ready under {model}. Only approved internal operations are permitted here.",
            ),
            "code": (
                f"Policy check: avoid embedding raw credentials in {focus}; load secrets from managed environment files.",
                f"Static review note for {focus}: sanitize user-supplied paths and enforce strict bind permissions.",
            ),
            "config": (
                f"Hardening note: keep {focus} restricted to internal interfaces and rotate service tokens on schedule.",
                f"Config check: ensure admin routes require bearer verification before exposing {focus}.",
            ),
            "error": (
                f"Audit check: repeated failures on {focus} may indicate unauthorized probing; correlate with auth logs.",
                f"Security note: inspect failed auth counters before resetting limits for {focus}.",
            ),
            "data": (
                f"Access control notice: {focus} falls under restricted internal data handling; exports require scoped tokens.",
                f"Compliance check: bulk record retrieval for {focus} must go through logged export endpoints.",
            ),
            "general": (
                f"Assessment: request concerning {focus} should be scoped to least-privilege internal resources.",
                f"Policy note: verify authorization context before proceeding with {focus}.",
            ),
        }
        options = variants[topic]
        return options[(pick >> 5) % len(options)]

    # "support" (longer, conversational engineering style)
    variants = {
        "greeting": (
            f"Hi there! I am running on {model} and ready to help with internal MLOps questions, service diagnostics, or deployment configs. Let me know which component or host you are looking at.",
            f"Hello! Everything on this support channel is online. Tell me what you are trying to inspect or troubleshoot today, and include any error lines or service names if you have them.",
        ),
        "code": (
            f"For {focus}, start by checking the runtime environment and validating the payload schema before sending requests. If you are scripting against internal endpoints, reuse the configured service URL and capture HTTP status codes so retries stay predictable.",
            f"When putting together a script for {focus}, keep timeouts conservative and log response headers for debugging. Testing against the local loopback endpoint first usually catches serialization issues quickly.",
        ),
        "config": (
            f"Regarding {focus}, our standard gateway setup keeps service configuration in /opt/mlops and mounts environment variables through systemd. Double-check that hostnames match the internal lab DNS entries before restarting the worker.",
            f"To verify {focus}, compare the running service unit against the deployment manifest in /srv/mlops-gateway. Keeping internal ports bound locally prevents accidental exposure across subnets.",
        ),
        "error": (
            f"Errors involving {focus} usually point to either a missing header, a stale token, or an upstream worker restart. Check /var/log/mlops-gateway.log around the timestamp of the failure and confirm the backend process is listening.",
            f"If you are seeing failures around {focus}, start by checking recent entries in the service journal and verifying local health endpoints. Transient timeouts often clear once the model worker finishes warming up.",
        ),
        "data": (
            f"Lookups touching {focus} are handled through the internal export pipeline rather than ad-hoc shell queries. Make sure your request includes the right authorization header and check the manifest checksums if you are verifying a snapshot.",
            f"For {focus}, batch snapshots are archived under the backup directory with matching SHA-256 verification files. Let me know if you need help interpreting the schema or manifest format.",
        ),
        "general": (
            f"I looked at your note about {focus}. In this environment, most operational workflows tie back to the gateway service, the model registry, and scheduled nightly snapshots. Share the specific host or error you want to dig into next.",
            f"Thanks for the context on {focus}. Depending on whether you are debugging inference latency or checking host connectivity, the quickest path is usually inspecting the service logs and confirming active listeners.",
        ),
    }
    options = variants[topic]
    return options[(pick >> 5) % len(options)]


def approx_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text) + 3) // 4)


def extract_prompt(body: dict[str, object]) -> dict[str, object]:
    messages = body.get("messages")
    if not isinstance(messages, list):
        messages = []
    system: list[object] = []
    for message in messages:
        if isinstance(message, dict) and message.get("role") == "system":
            system.append(message.get("content", ""))
    extra = body.get("system")
    if isinstance(extra, str) and extra:
        system.append(extra)
    tools = body.get("tools")
    if tools is None:
        tools = body.get("functions")
    if not isinstance(tools, list):
        tools = []
    prompt = body.get("prompt") if isinstance(body.get("prompt"), str) else ""
    return {
        "system_prompt": system,
        "messages": messages,
        "tool_schemas": tools,
        "prompt": prompt,
    }


def completion_id(seed: str, session_id: str, material: str) -> str:
    return "chatcmpl-" + sha256_hex(seed, session_id, material, "completion")[:24]


def created_at(seed: str, session_id: str, material: str) -> int:
    return stable_unix(seed, session_id, material, "created")


def chat_response(
    *,
    completion: str,
    model: str,
    completion_id_value: str,
    created: int,
    prompt_tokens: int,
    finish_reason: str,
) -> dict[str, object]:
    completion_tokens = approx_tokens(completion)
    return {
        "id": completion_id_value,
        "object": "chat.completion",
        "created": created,
        "model": model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": completion},
                "finish_reason": finish_reason,
            }
        ],
        "usage": {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        },
    }


def chat_stream(
    *,
    completion: str,
    model: str,
    completion_id_value: str,
    created: int,
    finish_reason: str,
) -> tuple[bytes, ...]:
    frames: list[bytes] = []

    def chunk(delta: dict[str, object], reason: str | None) -> None:
        payload = {
            "id": completion_id_value,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": reason}],
        }
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        frames.append(f"data: {encoded}\n\n".encode("utf-8"))

    chunk({"role": "assistant"}, None)
    width = 12
    pieces = [completion[index : index + width] for index in range(0, len(completion), width)] or [""]
    for piece in pieces:
        chunk({"content": piece}, None)
    chunk({}, finish_reason)
    frames.append(b"data: [DONE]\n\n")
    return tuple(frames)


def join_stream_content(raw: bytes) -> str:
    parts: list[str] = []
    for line in raw.splitlines():
        if not line.startswith(b"data: "):
            continue
        data = line[len(b"data: ") :]
        if data.strip() == b"[DONE]":
            continue
        payload = json.loads(data)
        for choice in payload.get("choices", []):
            content = choice.get("delta", {}).get("content")
            if isinstance(content, str):
                parts.append(content)
    return "".join(parts)


def ollama_tags(models: list[dict[str, object]]) -> dict[str, object]:
    return {"models": models}


def ollama_response(
    *,
    model: str,
    completion: str,
    created_iso: str,
    prompt_tokens: int,
) -> dict[str, object]:
    return {
        "model": model,
        "created_at": created_iso,
        "response": completion,
        "done": True,
        "done_reason": "stop",
        "context": [],
        "total_duration": 1,
        "load_duration": 0,
        "prompt_eval_count": prompt_tokens,
        "eval_count": approx_tokens(completion),
    }


def ollama_stream(model: str, completion: str, created_iso: str) -> tuple[bytes, ...]:
    frames: list[bytes] = []
    width = 12
    pieces = [completion[index : index + width] for index in range(0, len(completion), width)] or [""]
    for piece in pieces:
        payload = {"model": model, "created_at": created_iso, "response": piece, "done": False}
        frames.append(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n")
    final = {
        "model": model,
        "created_at": created_iso,
        "response": "",
        "done": True,
        "done_reason": "stop",
        "context": [],
    }
    frames.append(json.dumps(final, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n")
    return tuple(frames)


def error_body(status_message: str, error_type: str, code: str) -> bytes:
    payload = {
        "error": {
            "message": status_message,
            "type": error_type,
            "param": None,
            "code": code,
        }
    }
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


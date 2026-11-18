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
    def complete(self, *, model: str, messages: list[object], max_tokens: int) -> str:
        """Return a completion no longer than max_tokens*4 characters."""


class StubBackend:
    """Template backend. Ignores sampling parameters on purpose."""

    def complete(self, *, model: str, messages: list[object], max_tokens: int) -> str:
        canonical = json.dumps(messages, ensure_ascii=False, sort_keys=True, default=str)
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
        text = (
            f"I can help with the {model} internal route. "
            f"Request digest {digest}. "
            "The production registry is on the MLOps gateway admin path. "
            "I will not call any external provider."
        )
        budget = max(1, max_tokens) * 4
        return text[:budget]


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


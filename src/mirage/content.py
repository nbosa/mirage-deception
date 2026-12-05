"""Pluggable content fill. Templates are the default. An OpenAI-compatible
backend may rewrite text, but minted credentials and PII must survive unchanged.

The operator model is never the lure the attacker calls. Lure replies, when
this backend is on, are still capped to a small token budget. The HMAC secret
is refused as prompt material and as output.
"""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass

from mirage.config import Config
from mirage.credentials import extract_tokens

_FOREIGN = ("sk-ant-", "sk-svcacct-", "sk_live_", "sk_test_", "ASIA", "ghp_", "github_pat_", "xoxb-", "AIza")
# The canary domain is configurable, so match the mailbox shape rather than a name.
_EMAIL = re.compile(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

_SYSTEM = (
    "You fill in honeypot text for an operator-owned lab. "
    "Copy every credential, email, phone number, national id, and token in the skeleton exactly. "
    "Do not invent keys, card numbers, or identities. Keep the answer short."
)


@dataclass(frozen=True, slots=True)
class ContentJob:
    kind: str
    grade: str
    path: str
    session_id: str
    template_text: str
    prompt: str
    required: tuple[str, ...]
    forbidden: tuple[str, ...]
    max_tokens: int


class TemplateContent:
    """Default backend. `complete` is unused; the caller keeps the template."""

    enabled = False
    name = "template"

    def complete(self, job: ContentJob) -> str | None:
        del job
        return None


class OpenAIContent:
    """POST `{base_url}/chat/completions`. Errors and timeouts return None."""

    enabled = True
    name = "openai"

    def __init__(self, base_url: str, model: str, api_key: str, timeout_s: float) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = api_key
        self.timeout_s = timeout_s

    def complete(self, job: ContentJob) -> str | None:
        if any(bad and bad in job.prompt for bad in job.forbidden):
            return None
        payload = {
            "model": self.model,
            "max_tokens": max(1, job.max_tokens),
            "temperature": 0,
            "messages": [
                {"role": "system", "content": _SYSTEM},
                {"role": "user", "content": job.prompt[:12_000]},
            ],
        }
        request = urllib.request.Request(
            self.base_url + "/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "content-type": "application/json",
                "authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as response:
                raw = response.read(1_000_000)
            document = json.loads(raw)
            text = document["choices"][0]["message"]["content"]
        except (OSError, urllib.error.URLError, TimeoutError, KeyError, IndexError, TypeError, ValueError):
            return None
        if not isinstance(text, str):
            return None
        return text


def build_content(config: Config) -> TemplateContent | OpenAIContent:
    if config.content_backend != "openai":
        return TemplateContent()
    if not config.llm_base_url or not config.llm_api_key or not config.llm_model:
        return TemplateContent()
    return OpenAIContent(
        config.llm_base_url,
        config.llm_model,
        config.llm_api_key,
        config.llm_timeout_ms / 1000.0,
    )


def required_snippets(template_text: str) -> tuple[str, ...]:
    """Minted credentials and canary emails that must be copied verbatim."""

    found: list[str] = list(extract_tokens(template_text))
    found.extend(match.group(0) for match in _EMAIL.finditer(template_text))
    unique: list[str] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return tuple(unique)


def validate_content(job: ContentJob, text: str) -> str | None:
    """Return clipped text that still contains every minted snippet, or None."""

    if not text or not text.strip():
        return None
    clipped = text[: max(1, job.max_tokens) * 4]
    for snippet in job.required:
        if snippet not in clipped:
            return None
    for bad in job.forbidden:
        if bad and bad in clipped:
            return None
    # Exact-shape tokens (including the 40-char AWS secret) must match the
    # template set, so the rewriter cannot drop one or invent another. Short
    # fixture strings in job.required are still enforced by the loop above.
    if set(extract_tokens(clipped)) != set(extract_tokens(job.template_text)):
        return None
    for marker in _FOREIGN:
        if marker in clipped and marker not in job.template_text:
            return None
    return clipped


def make_job(
    *,
    kind: str,
    grade: str,
    path: str,
    session_id: str,
    template_text: str,
    forbidden: tuple[str, ...],
    max_tokens: int,
    note: str,
) -> ContentJob:
    required = required_snippets(template_text)
    prompt = (
        f"kind: {kind}\n"
        f"grade: {grade}\n"
        f"path: {path}\n"
        f"{note}\n\n"
        "Skeleton (copy every credential and canary exactly):\n"
        f"{template_text[:12_000]}"
    )
    return ContentJob(
        kind=kind,
        grade=grade,
        path=path,
        session_id=session_id,
        template_text=template_text,
        prompt=prompt,
        required=required,
        forbidden=forbidden,
        max_tokens=max_tokens,
    )

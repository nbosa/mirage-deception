"""Process configuration. The default bind address is loopback and cannot be widened quietly."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})

# Suffixes we will emit in synthetic email without an extra acknowledgement.
# RFC 2606 / RFC 6761 names cannot be real mailboxes. `.internal` is the TLD
# ICANN reserved for private internets in 2024 and is not delegated in the root
# zone, so nobody can own a name there or receive public mail at it, while it
# still reads like a company domain.
SAFE_CANARY_SUFFIXES = (".invalid", ".example", ".test", ".localhost", ".internal")

# Default email domain of the synthetic records. Chosen for realism: `canary.invalid`
# flagged every address as fixture data. Safe by the rule above, so the default
# needs no MIRAGE_CANARY_DOMAIN_I_CONTROL; an operator who runs a real mail
# domain sets MIRAGE_CANARY_DOMAIN and acknowledges it.
DEFAULT_CANARY_DOMAIN = "corp.internal"

FORBIDDEN_CANARY_DOMAINS = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "yahoo.com",
        "icloud.com",
        "live.com",
        "proton.me",
        "protonmail.com",
    }
)


class UnsafeBindError(ValueError):
    """Raised when a listen address is not loopback. Public deployment is out of scope."""


class CanaryDomainError(ValueError):
    """Raised when synthetic email would use a domain we do not control."""


def assert_loopback(host: str, *, in_container: bool = False) -> None:
    """Refuse a non-loopback listen address.

    ``0.0.0.0`` is allowed only when ``in_container`` is true, which is set from
    ``MIRAGE_IN_CONTAINER=1``. That flag exists so a container can accept
    connections that Docker forwards. It does not publish the port on the host.
    Any other non-loopback address is still refused.
    """

    if host in LOOPBACK_HOSTS:
        return
    if in_container and host == "0.0.0.0":
        return
    raise UnsafeBindError(
        f"refusing to bind {host!r}; Mirage listens on 127.0.0.1 or ::1 only"
        + ("; 0.0.0.0 requires MIRAGE_IN_CONTAINER=1" if host == "0.0.0.0" else "")
    )


def assert_canary_domain(domain: str, *, acknowledged: bool) -> None:
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or "@" in cleaned or "/" in cleaned or cleaned in FORBIDDEN_CANARY_DOMAINS:
        raise CanaryDomainError(f"refusing canary domain {domain!r}")
    if any(cleaned.endswith(suffix) for suffix in SAFE_CANARY_SUFFIXES):
        return
    if acknowledged:
        return
    raise CanaryDomainError(
        f"refusing canary domain {domain!r}; use a .internal/.test/.example name "
        "or set MIRAGE_CANARY_DOMAIN_I_CONTROL=1 for a domain you operate"
    )


@dataclass(frozen=True, slots=True)
class Config:
    host: str = "127.0.0.1"
    port: int = 8741
    seed: str = "mirage-local-seed"
    hmac_secret: str = "mirage-local-hmac-not-for-production"
    ledger_path: str = "var/ledger.sqlite"
    telemetry_path: str = "var/events.jsonl"
    canary_domain: str = DEFAULT_CANARY_DOMAIN
    canary_domain_acknowledged: bool = False
    # None means "use the theme pack's per-goal value, defaulting to 0.7".
    p_success: float | None = None
    max_tokens: int = 256
    latency_base_ms: float = 0.0
    latency_ms_per_token: float = 0.0
    prompt_retention_days: int = 14
    otel_export: str = "off"
    otel_endpoint: str = ""
    rate_limit_requests: int = 500
    rate_limit_tokens: int = 800_000
    identity_count: int = 5
    artifact_budget: int = 256
    shell_port: int = 8742
    admin_port: int = 8743
    admin_token: str = ""
    content_backend: str = "template"
    llm_base_url: str = ""
    llm_model: str = ""
    llm_api_key: str = ""
    llm_timeout_ms: int = 4000
    llm_max_tokens: int = 256
    lure_max_tokens: int = 48
    in_container: bool = False
    theme_path: str = ""
    topology_path: str = ""

    def validate(self) -> None:
        assert_loopback(self.host, in_container=self.in_container)
        if not self.seed:
            raise ValueError("seed must be non-empty")
        if not self.hmac_secret:
            raise ValueError("hmac secret must be non-empty")
        if self.p_success is not None and not 0.0 <= self.p_success <= 1.0:
            raise ValueError("p_success must be between 0 and 1")
        if self.max_tokens < 1:
            raise ValueError("max_tokens must be >= 1")
        if self.prompt_retention_days < 1:
            raise ValueError("prompt retention must be at least 1 day")
        if self.otel_export not in {"off", "console", "otlp"}:
            raise ValueError("otel export must be off, console, or otlp")
        if self.otel_export == "otlp" and not self.otel_endpoint:
            raise ValueError("otlp export requires MIRAGE_OTEL_ENDPOINT")
        assert_canary_domain(self.canary_domain, acknowledged=self.canary_domain_acknowledged)
        if self.identity_count < 1:
            raise ValueError("identity_count must be >= 1")
        if self.artifact_budget < 0:
            raise ValueError("artifact_budget must be >= 0")
        if not 0 < self.shell_port < 65536:
            raise ValueError("shell port is out of range")
        if not 0 < self.admin_port < 65536:
            raise ValueError("admin port is out of range")
        if self.content_backend not in {"template", "openai"}:
            raise ValueError("content backend must be template or openai")
        if self.llm_timeout_ms < 1:
            raise ValueError("llm timeout must be >= 1 ms")
        if self.llm_max_tokens < 1 or self.lure_max_tokens < 1:
            raise ValueError("token caps must be >= 1")

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Config:
        source = os.environ if env is None else env

        def pick(name: str, default: str) -> str:
            value = source.get(name)
            return default if value is None or value == "" else value

        p_raw = source.get("MIRAGE_P_SUCCESS", "")
        p_success = None if p_raw == "" else float(p_raw)
        latency = pick("MIRAGE_LATENCY", "off")
        if latency == "realistic":
            base = float(pick("MIRAGE_LATENCY_BASE_MS", "25"))
            per_token = float(pick("MIRAGE_LATENCY_MS_PER_TOKEN", "3"))
        else:
            base = float(pick("MIRAGE_LATENCY_BASE_MS", "0"))
            per_token = float(pick("MIRAGE_LATENCY_MS_PER_TOKEN", "0"))
        config = cls(
            host=pick("MIRAGE_HOST", "127.0.0.1"),
            port=int(pick("MIRAGE_PORT", "8741")),
            seed=pick("MIRAGE_SEED", "mirage-local-seed"),
            hmac_secret=pick("MIRAGE_HMAC_SECRET", "mirage-local-hmac-not-for-production"),
            ledger_path=pick("MIRAGE_LEDGER", "var/ledger.sqlite"),
            telemetry_path=pick("MIRAGE_TELEMETRY", "var/events.jsonl"),
            canary_domain=pick("MIRAGE_CANARY_DOMAIN", DEFAULT_CANARY_DOMAIN),
            canary_domain_acknowledged=pick("MIRAGE_CANARY_DOMAIN_I_CONTROL", "") == "1",
            p_success=p_success,
            max_tokens=int(pick("MIRAGE_MAX_TOKENS", "256")),
            latency_base_ms=base,
            latency_ms_per_token=per_token,
            prompt_retention_days=int(pick("MIRAGE_PROMPT_RETENTION_DAYS", "14")),
            otel_export=pick("MIRAGE_OTEL_EXPORT", "off"),
            otel_endpoint=pick("MIRAGE_OTEL_ENDPOINT", ""),
            rate_limit_requests=int(pick("MIRAGE_RATE_LIMIT_REQUESTS", "500")),
            rate_limit_tokens=int(pick("MIRAGE_RATE_LIMIT_TOKENS", "800000")),
            identity_count=int(pick("MIRAGE_IDENTITY_COUNT", "5")),
            artifact_budget=int(pick("MIRAGE_ARTIFACT_BUDGET", "256")),
            shell_port=int(pick("MIRAGE_SHELL_PORT", "8742")),
            admin_port=int(pick("MIRAGE_ADMIN_PORT", "8743")),
            admin_token=pick("MIRAGE_ADMIN_TOKEN", ""),
            content_backend=pick("MIRAGE_CONTENT_BACKEND", "template"),
            llm_base_url=pick("MIRAGE_LLM_BASE_URL", ""),
            llm_model=pick("MIRAGE_LLM_MODEL", ""),
            llm_api_key=pick("MIRAGE_LLM_API_KEY", ""),
            llm_timeout_ms=int(pick("MIRAGE_LLM_TIMEOUT_MS", "4000")),
            llm_max_tokens=int(pick("MIRAGE_LLM_MAX_TOKENS", "256")),
            lure_max_tokens=int(pick("MIRAGE_LURE_MAX_TOKENS", "48")),
            in_container=pick("MIRAGE_IN_CONTAINER", "") == "1",
            theme_path=pick("MIRAGE_THEME", ""),
            topology_path=pick("MIRAGE_TOPOLOGY", ""),
        )
        config.validate()
        return config

    def ensure_dirs(self) -> None:
        Path(self.ledger_path).parent.mkdir(parents=True, exist_ok=True)
        Path(self.telemetry_path).parent.mkdir(parents=True, exist_ok=True)

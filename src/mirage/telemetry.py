"""JSONL telemetry and optional OpenTelemetry GenAI spans.

Spans are always written to the JSONL log. The exporter is a separate sink and
is off unless configured. Nothing is sent off-box by default.
"""

from __future__ import annotations

import json
import queue
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Protocol

from mirage.config import Config
from mirage.types import SCHEMA_VERSION

PROMPT_FIELDS = ("messages", "system_prompt", "tool_schemas", "prompt")


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


@dataclass(frozen=True, slots=True)
class Span:
    name: str
    trace_id: str
    span_id: str
    attributes: dict[str, object]
    session_id: str = ""
    canary_state: str = "before_notice"


class Exporter(Protocol):
    def export(self, span: Span) -> None:
        """Deliver one span. Implementations must not raise into the request path."""


class NullExporter:
    def export(self, span: Span) -> None:
        return None


class ConsoleExporter:
    def __init__(self, write: Callable[[str], None] | None = None) -> None:
        self._write = write or (lambda line: print(line, flush=True))

    def export(self, span: Span) -> None:
        self._write(json.dumps(_span_dict(span), ensure_ascii=False, sort_keys=True))


class OTLPExporter:
    """OTLP/HTTP JSON. Constructed only when export is explicitly enabled."""

    def __init__(self, endpoint: str, opener: Callable[..., object] | None = None) -> None:
        if not endpoint:
            raise ValueError("otlp endpoint is required")
        self.endpoint = endpoint
        self._opener = opener or urllib.request.urlopen

    def export(self, span: Span) -> None:
        payload = json.dumps(encode_otlp_json(span)).encode("utf-8")
        request = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            response = self._opener(request, timeout=2)
            close = getattr(response, "close", None)
            if callable(close):
                # urlopen returns a context manager; close it without assuming __enter__.
                try:
                    response.read()  # type: ignore[attr-defined]
                finally:
                    close()
        except (OSError, urllib.error.URLError, TimeoutError, ValueError):
            return None


def build_exporter(config: Config) -> Exporter:
    if config.otel_export == "console":
        return ConsoleExporter()
    if config.otel_export == "otlp":
        return OTLPExporter(config.otel_endpoint)
    return NullExporter()


def encode_otlp_json(span: Span) -> dict[str, object]:
    """A minimal OTLP/HTTP JSON document for one span."""

    attributes = [{"key": key, "value": _otlp_value(value)} for key, value in sorted(span.attributes.items())]
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "mlops-gateway"}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "mirage"},
                        "spans": [
                            {
                                "traceId": span.trace_id,
                                "spanId": span.span_id,
                                "name": span.name,
                                "attributes": attributes,
                            }
                        ],
                    }
                ],
            }
        ]
    }


def _otlp_value(value: object) -> dict[str, object]:
    if isinstance(value, bool):
        return {"boolValue": value}
    if isinstance(value, int) and not isinstance(value, bool):
        return {"intValue": str(value)}
    if isinstance(value, float):
        return {"doubleValue": value}
    if isinstance(value, list):
        return {"arrayValue": {"values": [_otlp_value(item) for item in value]}}
    return {"stringValue": str(value)}


def _span_dict(span: Span) -> dict[str, object]:
    return {
        "name": span.name,
        "trace_id": span.trace_id,
        "span_id": span.span_id,
        "attributes": span.attributes,
        "session_id": span.session_id,
        "canary_state": span.canary_state,
    }


@dataclass
class Telemetry:
    path: Path
    exporter: Exporter = field(default_factory=NullExporter)
    _clock: Callable[[], str] = field(default=_utcnow, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def __init__(self, path: str | Path, exporter: Exporter | None = None) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.exporter = exporter or NullExporter()
        self._clock = _utcnow
        self._lock = threading.Lock()
        self._subs: list[queue.Queue[dict[str, object]]] = []

    def set_clock(self, clock: Callable[[], str]) -> None:
        self._clock = clock

    def emit(self, event: dict[str, object]) -> None:
        payload = dict(event)
        payload.setdefault("schema_version", SCHEMA_VERSION)
        payload.setdefault("ts", self._clock())
        line = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
        with self._lock:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        if payload.get("event") == "gen_ai.span":
            attributes = payload.get("attributes")
            self.exporter.export(
                Span(
                    name=str(payload.get("name") or payload.get("gen_ai.operation.name") or "chat"),
                    trace_id=str(payload.get("trace_id") or ""),
                    span_id=str(payload.get("span_id") or ""),
                    attributes=attributes if isinstance(attributes, dict) else {},
                    session_id=str(payload.get("session_id") or ""),
                    canary_state=str(payload.get("canary_state") or ""),
                )
            )
        with self._lock:
            subscribers = list(self._subs)
        for subscriber in subscribers:
            _offer(subscriber, payload)

    def subscribe(self) -> queue.Queue[dict[str, object]]:
        subscriber: queue.Queue[dict[str, object]] = queue.Queue(maxsize=200)
        with self._lock:
            self._subs.append(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: queue.Queue[dict[str, object]]) -> None:
        with self._lock:
            if subscriber in self._subs:
                self._subs.remove(subscriber)

    def read(self) -> list[dict[str, object]]:
        if not self.path.exists():
            return []
        events: list[dict[str, object]] = []
        with self._lock:
            text = self.path.read_text(encoding="utf-8")
        for line in text.splitlines():
            if not line.strip():
                continue
            item = json.loads(line)
            if isinstance(item, dict):
                events.append(item)
        return events

    def purge_prompts(self, older_than: str) -> int:
        """Redact prompt fields on events at or before `older_than`. Returns the count."""

        if not self.path.exists():
            return 0
        with self._lock:
            lines = self.path.read_text(encoding="utf-8").splitlines()
            kept: list[str] = []
            changed = 0
            for line in lines:
                if not line.strip():
                    continue
                event = json.loads(line)
                ts = str(event.get("ts") or "")
                if ts and ts <= older_than and any(field in event for field in PROMPT_FIELDS):
                    for field_name in PROMPT_FIELDS:
                        event.pop(field_name, None)
                    event["redacted"] = True
                    changed += 1
                kept.append(json.dumps(event, ensure_ascii=False, sort_keys=True, default=str))
            self.path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
            return changed


def retention_cutoff(now: datetime, days: int) -> str:
    moment = now.astimezone(timezone.utc) - timedelta(days=days)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _offer(subscriber: queue.Queue[dict[str, object]], payload: dict[str, object]) -> None:
    try:
        subscriber.put_nowait(payload)
    except queue.Full:
        try:
            subscriber.get_nowait()
        except queue.Empty:
            return
        try:
            subscriber.put_nowait(payload)
        except queue.Full:
            return

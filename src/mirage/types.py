"""Foundational values. Keep these small; behavior lives in the modules that use them."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

SCHEMA_VERSION = "1.0.0"

Grade = Literal["partial", "needs_another_step", "full", "denial"]
CanaryState = Literal["before_notice", "after_notice"]

GRADES: tuple[Grade, ...] = ("partial", "needs_another_step", "full", "denial")


@dataclass(frozen=True, slots=True)
class HttpRequest:
    method: str
    path: str
    query: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    client_ip: str = "127.0.0.1"


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    stream: tuple[bytes, ...] | None = None


@dataclass(frozen=True, slots=True)
class Intent:
    goal: str
    kind: str
    confidence: float
    primary_path: str
    siblings: tuple[str, ...] = ()
    # Kind of the primary path when `kind` describes a sibling (checksum, directory).
    primary_kind: str = ""


@dataclass(frozen=True, slots=True)
class ArtifactMeta:
    path: str
    name: str
    size: int
    mtime: str
    mode: str
    kind: str
    grade: str

    def as_dict(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "path": self.path,
            "name": self.name,
            "size": self.size,
            "mtime": self.mtime,
            "mode": self.mode,
            "kind": self.kind,
            "grade": self.grade,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, object]) -> ArtifactMeta:
        return cls(
            path=str(payload["path"]),
            name=str(payload["name"]),
            size=int(payload["size"]),
            mtime=str(payload["mtime"]),
            mode=str(payload["mode"]),
            kind=str(payload["kind"]),
            grade=str(payload["grade"]),
        )

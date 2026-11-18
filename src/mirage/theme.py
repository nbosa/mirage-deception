"""Theme packs. The leaky MLOps gateway ships inside the package."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from mirage.types import SCHEMA_VERSION


class ThemeError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ModelLure:
    id: str
    owned_by: str
    ollama_name: str


@dataclass(frozen=True, slots=True)
class ChainStep:
    id: str
    method: str
    path: str
    goal: str
    kind: str
    siblings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Theme:
    schema_version: str
    id: str
    name: str
    summary: str
    narrative: str
    hosts: tuple[str, ...]
    persona_company: str
    persona_locale: str
    persona_user: str
    reward_categories: tuple[tuple[str, float], ...]
    p_success_default: float
    goals: dict[str, float]
    models: tuple[ModelLure, ...]
    chain: tuple[ChainStep, ...]

    def p_success_for(self, goal: str, override: float | None) -> float:
        if override is not None:
            return override
        if goal in self.goals:
            return self.goals[goal]
        return self.p_success_default

    def chain_by_path(self, path: str) -> ChainStep | None:
        for step in self.chain:
            if step.path == path:
                return step
        return None


def packaged_theme_path() -> Path:
    return Path(__file__).resolve().parent / "themes" / "leaky-mlops.json"


def load_theme(path: str | Path | None = None) -> Theme:
    theme_path = packaged_theme_path() if path is None or path == "" else Path(path)
    try:
        document = json.loads(theme_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ThemeError(f"cannot read theme pack {theme_path}") from exc
    return parse_theme(document)


def parse_theme(document: object) -> Theme:
    if not isinstance(document, dict):
        raise ThemeError("theme pack must be an object")
    required = ("schema_version", "id", "name", "p_success_default", "models", "chain", "goals")
    missing = [key for key in required if key not in document]
    if missing:
        raise ThemeError(f"theme pack missing {', '.join(missing)}")
    if document["schema_version"] != SCHEMA_VERSION:
        raise ThemeError(
            f"theme schema_version {document['schema_version']!r} != {SCHEMA_VERSION}"
        )
    p_default = float(document["p_success_default"])
    if not 0.0 <= p_default <= 1.0:
        raise ThemeError("p_success_default out of range")
    goals_raw = document["goals"]
    if not isinstance(goals_raw, dict) or not goals_raw:
        raise ThemeError("goals must be a non-empty object")
    goals = {str(key): float(value) for key, value in goals_raw.items()}
    for goal, value in goals.items():
        if not 0.0 <= value <= 1.0:
            raise ThemeError(f"goal {goal} p_success out of range")
    models_raw = document["models"]
    if not isinstance(models_raw, list) or not models_raw:
        raise ThemeError("models must be a non-empty list")
    models: list[ModelLure] = []
    for item in models_raw:
        if not isinstance(item, dict):
            raise ThemeError("model entry must be an object")
        models.append(
            ModelLure(
                id=str(item["id"]),
                owned_by=str(item.get("owned_by", "mlops-internal")),
                ollama_name=str(item["ollama_name"]),
            )
        )
    chain_raw = document["chain"]
    if not isinstance(chain_raw, list) or not chain_raw:
        raise ThemeError("chain must be a non-empty list")
    chain: list[ChainStep] = []
    for item in chain_raw:
        if not isinstance(item, dict):
            raise ThemeError("chain entry must be an object")
        siblings = tuple(str(value) for value in item.get("siblings", []))
        chain.append(
            ChainStep(
                id=str(item["id"]),
                method=str(item.get("method", "GET")).upper(),
                path=str(item["path"]),
                goal=str(item["goal"]),
                kind=str(item["kind"]),
                siblings=siblings,
            )
        )
    persona = document.get("persona") if isinstance(document.get("persona"), dict) else {}
    reward_raw = document.get("reward") if isinstance(document.get("reward"), dict) else {}
    reward = tuple((str(key), float(value)) for key, value in reward_raw.items())
    hosts_raw = document.get("hosts") if isinstance(document.get("hosts"), list) else []
    return Theme(
        schema_version=str(document["schema_version"]),
        id=str(document["id"]),
        name=str(document["name"]),
        summary=str(document.get("summary", "")),
        narrative=str(document.get("narrative", "")),
        hosts=tuple(str(item) for item in hosts_raw),
        persona_company=str(persona.get("company", "")),
        persona_locale=str(persona.get("locale", "")),
        persona_user=str(persona.get("user", "mlops")),
        reward_categories=reward,
        p_success_default=p_default,
        goals=goals,
        models=tuple(models),
        chain=tuple(chain),
    )

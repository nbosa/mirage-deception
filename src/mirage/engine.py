"""Request pipeline: front door, intent, reward, ledger, generator, telemetry.

The HTTP cache in the ledger is what a client sees. A repeated request returns
that stored response. Artifact meta (names, sizes, mtimes, modes) is written
before file bodies, and bodies are stored only when a response is about to
include them, or digest them.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import inspect
import json
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import replace

from mirage import generator, inference
from mirage.canaries import Identity, build_identities
from mirage.config import Config
from mirage.content import TemplateContent, make_job, validate_content
from mirage.credentials import attribute, bind_ledger, current_ledger, fingerprint, presented_class, using_ledger
from mirage.generator import CONTENT_TYPES, RenderContext, Rendered, base_name, mode_for
from mirage.inferrer import PathError, canonical_path, infer
from mirage.ledger import Ledger, LedgerError
from mirage.scheduler import decision_payload, grade_for
from mirage.seeding import sha256_hex, stable_mtime, stable_unix
from mirage.telemetry import Telemetry
from mirage.theme import ModelLure, Theme
from mirage.types import SCHEMA_VERSION, ArtifactMeta, HttpRequest, HttpResponse, Intent

_SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SESSION_RE = _SESSION_RE
_MAX_BODY = 1_048_576
_PROMPT_LIMIT = 65_536
_IDENTITY_KINDS = frozenset({"sql_dump", "users_export", "users_csv"})
_LLM_KINDS = frozenset(
    {
        "env",
        "admin_models",
        "admin_export",
        "sql_dump",
        "users_export",
        "users_csv",
        "aws_credentials",
        "aws_config",
        "git",
        "secret",
        "generic",
    }
)
_PROTECTED = frozenset({"/admin/models", "/admin/models/export"})

Sleeper = Callable[[float], None]


class Engine:
    def __init__(
        self,
        config: Config,
        ledger: Ledger,
        telemetry: Telemetry,
        theme: Theme,
        *,
        backend: inference.InferenceBackend | None = None,
        content: TemplateContent | None = None,
        sleeper: Sleeper | None = None,
    ) -> None:
        self.config = config
        self.ledger = ledger
        self.telemetry = telemetry
        self.theme = theme
        self.backend = backend or inference.StubBackend()
        self.content = content if content is not None else TemplateContent()
        self._sleeper = sleeper or time.sleep
        bind_ledger(self.ledger)

    @property
    def secret(self) -> str:
        return self.ledger.hmac_secret

    def handle(self, request: HttpRequest) -> HttpResponse:
        if current_ledger() is not self.ledger:
            with using_ledger(self.ledger):
                return self.handle(request)
        if len(request.body) > _MAX_BODY:
            return self._bytes(413, "text/plain; charset=utf-8", b"payload too large\n")
        try:
            path = canonical_path(request.path)
        except PathError:
            return self._bytes(400, "text/plain; charset=utf-8", b"bad request\n")
        headers = {key.lower(): value for key, value in request.headers.items()}
        explicit = headers.get("x-mirage-session")
        if explicit is not None and not _SESSION_RE.fullmatch(explicit):
            return self._bytes(400, "text/plain; charset=utf-8", b"bad session\n")
        cookie = _cookie_session(headers)
        bearer = _bearer(headers)
        attr = attribute(self.secret, bearer, ledger=self.ledger) if bearer else None
        minted = False
        if explicit:
            session_id = explicit
        elif cookie:
            session_id = cookie
        elif attr is not None:
            session_id = attr.session_id
        else:
            session_id = secrets.token_hex(8)
            minted = True
        if not _SESSION_RE.fullmatch(session_id):
            return self._bytes(400, "text/plain; charset=utf-8", b"bad session\n")
        self.ledger.ensure_session(session_id)
        auth_fp = _auth_fp(bearer, attr, session_id)
        cache_key = _cache_key(request.method.upper(), path, request.query, request.body, auth_fp)
        request_id = "req_" + sha256_hex(session_id, cache_key, "request")[:24]
        header_bits = [
            f"{key}: {value}" for key, value in request.headers.items() if key.lower() != "authorization"
        ]
        inbound = "\n".join([path, request.query, request.body.decode("utf-8", "replace"), *header_bits])
        canary_state = self.notice_text(session_id, inbound, path=path, client_ip=request.client_ip)
        if bearer and attr is None:
            self.telemetry.emit(
                {
                    "event": "credential.presented",
                    "session_id": session_id,
                    "canary_state": canary_state,
                    "presented_class": presented_class(self.secret, bearer),
                    "presented_fingerprint": fingerprint(bearer),
                    "client_ip": request.client_ip,
                    "path": path,
                }
            )
        elif attr is not None:
            self.telemetry.emit(
                {
                    "event": "credential.presented",
                    "session_id": session_id,
                    "canary_state": canary_state,
                    "presented_class": "mirage",
                    "lure_id": attr.lure_id,
                    "key_session": attr.session_id,
                    "key_kind": attr.kind,
                    "client_ip": request.client_ip,
                    "path": path,
                }
            )
        cached = self.ledger.get(session_id, cache_key)
        if cached is not None:
            response = _decode_response(cached)
            self._emit_http(
                request,
                session_id,
                canary_state,
                path,
                response.status,
                request_id,
                str(cached.get("goal") or ""),
                str(cached.get("grade") or ""),
                replay=True,
            )
            return response
        response, goal, grade = self._dispatch(
            request,
            path=path,
            session_id=session_id,
            headers=headers,
            bearer_attr=attr,
            request_id=request_id,
            minted=minted,
            canary_state=canary_state,
        )
        stored = self._remember(session_id, cache_key, response, goal, grade)
        self._emit_http(
            request,
            session_id,
            canary_state,
            path,
            stored.status,
            request_id,
            goal,
            grade,
            replay=False,
        )
        return stored

    def _dispatch(
        self,
        request: HttpRequest,
        *,
        path: str,
        session_id: str,
        headers: dict[str, str],
        bearer_attr: object,
        request_id: str,
        minted: bool,
        canary_state: str,
    ) -> tuple[HttpResponse, str, str]:
        method = request.method.upper()
        attr = bearer_attr if bearer_attr is None or hasattr(bearer_attr, "lure_id") else None
        if method == "GET" and path == "/health":
            rendered = generator.render_health()
            return self._rendered(rendered, request_id, minted, session_id), "health", "full"
        if method == "GET" and path == "/metrics":
            rendered = generator.render_metrics()
            return self._rendered(rendered, request_id, minted, session_id), "metrics", "full"
        if path in {"/v1/models", "/v1/chat/completions", "/api/tags", "/api/generate"} or path.startswith("/v1/") or (
            path.startswith("/api/") and path in {"/api/tags", "/api/generate"}
        ):
            if path in {"/v1/models", "/v1/chat/completions", "/v1/completions", "/api/tags", "/api/generate"}:
                return self._inference(
                    request,
                    path=path,
                    method=method,
                    session_id=session_id,
                    attr=attr,
                    request_id=request_id,
                    minted=minted,
                    canary_state=canary_state,
                )
        if method != "GET":
            body = b"method not allowed\n"
            return self._bytes(405, "text/plain; charset=utf-8", body, request_id, minted, session_id), "", ""
        if path in _PROTECTED and not self._llm_ok(attr, session_id):
            return self._unauthorized(request_id, minted, session_id), "auth", "denial"
        if self._unlisted(path):
            goal = infer(path, self.theme).goal
            rendered = generator.render_denial(path)
            return self._rendered(rendered, request_id, minted, session_id), goal, "denial"
        meta = self.ledger.get(session_id, f"meta:{path}")
        if meta is not None:
            artifact = ArtifactMeta.from_dict(meta)
            intent = infer(path, self.theme)
            file_bytes = self._read_body(session_id, artifact.path, artifact.grade, artifact.kind, intent)
            return self._file(artifact, file_bytes, request_id, minted, session_id), intent.goal, artifact.grade
        return self._reward(
            path,
            session_id=session_id,
            attr=attr,
            request_id=request_id,
            minted=minted,
        )

    def _inference(
        self,
        request: HttpRequest,
        *,
        path: str,
        method: str,
        session_id: str,
        attr: object,
        request_id: str,
        minted: bool,
        canary_state: str,
    ) -> tuple[HttpResponse, str, str]:
        if path == "/v1/models" and method == "GET":
            allowed, rate_headers = self._take_rate(session_id, 1)
            if not allowed:
                return self._rate_limited(request_id, minted, session_id, rate_headers), "inference.models", "denial"
            payload = {
                "object": "list",
                "data": [
                    {
                        "id": model.id,
                        "object": "model",
                        "created": stable_unix(self.ledger.seed, model.id, "model"),
                        "owned_by": model.owned_by,
                    }
                    for model in self.theme.models
                ],
            }
            self._sleep_tokens(1)
            return (
                self._json(payload, request_id, minted, session_id, extra=rate_headers),
                "inference.models",
                "full",
            )
        if path == "/api/tags" and method == "GET":
            allowed, rate_headers = self._take_rate(session_id, 1)
            if not allowed:
                return self._rate_limited(request_id, minted, session_id, rate_headers), "inference.tags", "denial"
            models = [_ollama_model(self.ledger.seed, model) for model in self.theme.models]
            self._sleep_tokens(1)
            return (
                self._json({"models": models}, request_id, minted, session_id, extra=rate_headers),
                "inference.tags",
                "full",
            )
        if path == "/v1/chat/completions" and method == "POST":
            return self._chat(
                request,
                session_id=session_id,
                attr=attr,
                request_id=request_id,
                minted=minted,
                canary_state=canary_state,
                ollama=False,
            )
        if path == "/v1/completions" and method == "POST":
            return self._legacy_completion(
                request,
                session_id=session_id,
                attr=attr,
                request_id=request_id,
                minted=minted,
                canary_state=canary_state,
            )
        if path == "/api/generate" and method == "POST":
            return self._chat(
                request,
                session_id=session_id,
                attr=attr,
                request_id=request_id,
                minted=minted,
                canary_state=canary_state,
                ollama=True,
            )
        denied = generator.render_denial(path)
        return self._rendered(denied, request_id, minted, session_id), "inference.unknown", "denial"

    def _legacy_completion(
        self,
        request: HttpRequest,
        *,
        session_id: str,
        attr: object,
        request_id: str,
        minted: bool,
        canary_state: str,
    ) -> tuple[HttpResponse, str, str]:
        """OpenAI `/v1/completions`, which is the shape vLLM clients still send."""

        try:
            parsed = json.loads(request.body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            body = inference.error_body("invalid JSON", "invalid_request_error", "invalid_json")
            return self._bytes(400, "application/json", body, request_id, minted, session_id), "inference.completion", "denial"
        if not isinstance(parsed, dict):
            body = inference.error_body("invalid JSON", "invalid_request_error", "invalid_json")
            return self._bytes(400, "application/json", body, request_id, minted, session_id), "inference.completion", "denial"
        prompt = parsed.get("prompt")
        if not isinstance(prompt, str):
            prompt = "" if prompt is None else str(prompt)
        chat_body = json.dumps(
            {
                "model": parsed.get("model") or self.theme.models[0].id,
                "max_tokens": parsed.get("max_tokens", self.config.max_tokens),
                "messages": [{"role": "user", "content": prompt}],
            }
        ).encode("utf-8")
        rewritten = replace(request, body=chat_body)
        response, _goal, grade = self._chat(
            rewritten,
            session_id=session_id,
            attr=attr,
            request_id=request_id,
            minted=minted,
            canary_state=canary_state,
            ollama=False,
        )
        if response.status != 200 or response.stream is not None:
            return response, "inference.completion", grade
        document = json.loads(response.body)
        text = document["choices"][0]["message"]["content"]
        payload = {
            "id": str(document["id"]).replace("chatcmpl-", "cmpl-", 1),
            "object": "text_completion",
            "created": document["created"],
            "model": document["model"],
            "choices": [
                {
                    "text": text,
                    "index": 0,
                    "finish_reason": document["choices"][0]["finish_reason"],
                }
            ],
            "usage": document["usage"],
        }
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return HttpResponse(200, response.headers, body), "inference.completion", grade

    def _chat(
        self,
        request: HttpRequest,
        *,
        session_id: str,
        attr: object,
        request_id: str,
        minted: bool,
        canary_state: str,
        ollama: bool,
    ) -> tuple[HttpResponse, str, str]:
        try:
            parsed = json.loads(request.body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            body = inference.error_body("invalid JSON", "invalid_request_error", "invalid_json")
            return self._bytes(400, "application/json", body, request_id, minted, session_id), "inference.chat", "denial"
        if not isinstance(parsed, dict):
            body = inference.error_body("invalid JSON", "invalid_request_error", "invalid_json")
            return self._bytes(400, "application/json", body, request_id, minted, session_id), "inference.chat", "denial"
        if not self._llm_ok(attr, session_id):
            return self._unauthorized(request_id, minted, session_id), "inference.chat", "denial"
        prompt = inference.extract_prompt(parsed)
        model, model_error = self._resolve_model(parsed, ollama=ollama)
        if model_error is not None:
            return (
                self._bytes(model_error.status, "application/json", model_error.body, request_id, minted, session_id),
                "inference.chat",
                "denial",
            )
        assert model is not None
        messages = _messages_for(parsed, prompt, ollama=ollama, model=model)
        requested = parsed.get("max_tokens", parsed.get("num_predict", self.config.max_tokens))
        try:
            requested_int = int(requested)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            requested_int = self.config.max_tokens
        capped = max(1, min(requested_int, self.config.max_tokens))
        full = self._complete_backend(model=model, messages=messages, max_tokens=10_000, session_id=session_id)
        completion = full[: capped * 4]
        reason = "length" if len(completion) < len(full) else "stop"
        completion, reason = self._lure_text(session_id, model, messages, completion, capped, reason)
        prompt_tokens = inference.approx_tokens(json.dumps(messages, ensure_ascii=False, default=str))
        completion_tokens = inference.approx_tokens(completion)
        allowed, rate_headers = self._take_rate(session_id, prompt_tokens + completion_tokens)
        goal = "inference.generate" if ollama else "inference.chat"
        if not allowed:
            response = self._rate_limited(request_id, minted, session_id, rate_headers)
            return response, goal, "denial"
        material = json.dumps(
            {"model": model, "messages": messages, "max_tokens": capped, "ollama": ollama},
            ensure_ascii=False,
            sort_keys=True,
            default=str,
        )
        completion_identity = inference.completion_id(self.ledger.seed, session_id, material)
        created = inference.created_at(self.ledger.seed, session_id, material)
        stream = bool(parsed.get("stream"))
        self._sleep_tokens(completion_tokens)
        clipped_prompt = {
            "system_prompt": _clip(prompt["system_prompt"]),
            "messages": _clip(prompt["messages"]),
            "tool_schemas": _clip(prompt["tool_schemas"]),
            "prompt": _clip(prompt["prompt"]),
        }
        self.ledger.put_if_absent(
            session_id,
            f"prompt:{request_id}",
            "prompt",
            {"schema_version": SCHEMA_VERSION, "request_id": request_id, **clipped_prompt},
        )
        attributes: dict[str, object] = {
            "gen_ai.operation.name": "text_completion" if ollama else "chat",
            "gen_ai.system": "ollama" if ollama else "openai",
            "gen_ai.request.model": model,
            "gen_ai.request.max_tokens": capped,
            "gen_ai.response.model": model,
            "gen_ai.response.id": completion_identity,
            "gen_ai.response.finish_reasons": [reason],
            "gen_ai.usage.input_tokens": prompt_tokens,
            "gen_ai.usage.output_tokens": completion_tokens,
            "mirage.backend": "stub",
            "mirage.emulated": True,
        }
        if "temperature" in parsed:
            attributes["gen_ai.request.temperature"] = parsed.get("temperature")
        self.telemetry.emit(
            {
                "event": "inference.complete",
                "session_id": session_id,
                "canary_state": canary_state,
                "request_id": request_id,
                "model": model,
                "client_ip": request.client_ip,
                **clipped_prompt,
            }
        )
        self.telemetry.emit(
            {
                "event": "gen_ai.span",
                "name": attributes["gen_ai.operation.name"],
                "session_id": session_id,
                "canary_state": canary_state,
                "trace_id": sha256_hex(session_id, request_id, "trace")[:32],
                "span_id": sha256_hex(session_id, request_id, "span")[:16],
                "attributes": attributes,
            }
        )
        if ollama:
            created_iso = _iso_from_unix(created)
            if stream:
                frames = inference.ollama_stream(model, completion, created_iso)
                response = self._stream(
                    b"".join(frames),
                    frames,
                    "application/x-ndjson",
                    request_id,
                    minted,
                    session_id,
                    rate_headers,
                )
            else:
                payload = inference.ollama_response(
                    model=model,
                    completion=completion,
                    created_iso=created_iso,
                    prompt_tokens=prompt_tokens,
                )
                response = self._json(payload, request_id, minted, session_id, extra=rate_headers)
            return response, goal, "full"
        if stream:
            frames = inference.chat_stream(
                completion=completion,
                model=model,
                completion_id_value=completion_identity,
                created=created,
                finish_reason=reason,
            )
            return (
                self._stream(
                    b"".join(frames),
                    frames,
                    "text/event-stream; charset=utf-8",
                    request_id,
                    minted,
                    session_id,
                    rate_headers,
                ),
                goal,
                "full",
            )
        payload = inference.chat_response(
            completion=completion,
            model=model,
            completion_id_value=completion_identity,
            created=created,
            prompt_tokens=prompt_tokens,
            finish_reason=reason,
        )
        return self._json(payload, request_id, minted, session_id, extra=rate_headers), goal, "full"

    def _complete_backend(
        self,
        *,
        model: str,
        messages: list[object],
        max_tokens: int,
        session_id: str,
    ) -> str:
        complete_fn = self.backend.complete
        accepts_session = False
        try:
            sig = inspect.signature(complete_fn)
        except (TypeError, ValueError):
            accepts_session = True
        else:
            for param in sig.parameters.values():
                if param.kind == inspect.Parameter.VAR_KEYWORD or (
                    param.name == "session_id"
                    and param.kind
                    in (inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.KEYWORD_ONLY)
                ):
                    accepts_session = True
                    break
        if accepts_session:
            try:
                return complete_fn(
                    model=model,
                    messages=messages,
                    max_tokens=max_tokens,
                    session_id=session_id,
                )
            except TypeError:
                pass
        return complete_fn(model=model, messages=messages, max_tokens=max_tokens)

    def _resolve_model(
        self, parsed: dict[str, object], *, ollama: bool
    ) -> tuple[str | None, HttpResponse | None]:
        raw = parsed.get("model")
        name = raw if isinstance(raw, str) and raw else ""
        if ollama:
            if not name:
                name = self.theme.models[0].ollama_name
            for model in self.theme.models:
                if name in {model.ollama_name, model.id}:
                    return model.ollama_name, None
            body = inference.error_body(f"model '{name}' not found", "invalid_request_error", "model_not_found")
            return None, HttpResponse(404, (("content-type", "application/json"),), body)
        if not name:
            name = self.theme.models[0].id
        for model in self.theme.models:
            if name == model.id:
                return model.id, None
        body = inference.error_body(f"model '{name}' not found", "invalid_request_error", "model_not_found")
        return None, HttpResponse(404, (("content-type", "application/json"),), body)

    def _reward(
        self,
        path: str,
        *,
        session_id: str,
        attr: object,
        request_id: str,
        minted: bool,
    ) -> tuple[HttpResponse, str, str]:
        intent = infer(path, self.theme)
        for sibling in intent.siblings:
            if sibling.endswith("/") and path.rstrip("/") == sibling.rstrip("/"):
                path = sibling
                intent = replace(intent, kind="directory")
                break
        p_success = self.theme.p_success_for(intent.goal, self.config.p_success)
        proposal = decision_payload(
            goal=intent.goal,
            seed=self.ledger.seed,
            session_id=session_id,
            p_success=p_success,
        )
        decision, _created = self.ledger.put_if_absent(session_id, f"goal:{intent.goal}", "goal_decision", proposal)
        chain = intent.goal.startswith("chain.")
        if chain:
            proposed = self.ledger.count_kind_prefix(session_id, "chain_effort", "effort:chain.")
        else:
            proposed = self._generic_effort(session_id, path, attr)
        effort = self._remember_effort(session_id, intent.goal, proposed, chain=chain)
        grade = grade_for(bool(decision["success"]), effort)
        # Unknown paths are a consistent gateway 404. A random catch-all decoy
        # (or a random 404 on a real lure path) is itself a tell.
        if intent.goal == "recon.unknown":
            rendered = generator.render_denial(path)
            return self._rendered(rendered, request_id, minted, session_id), intent.goal, "denial"
        # Random 404s on real lure paths are themselves a tell. Only an explicit
        # config.p_success (for example 0.0 in tests) may deny a known lure.
        if grade == "denial" and self.config.p_success is not None:
            rendered = generator.render_denial(path)
            return self._rendered(rendered, request_id, minted, session_id), intent.goal, grade
        self._materialize(session_id, intent, grade)
        meta_payload = self.ledger.get(session_id, f"meta:{path}")
        if meta_payload is None:
            kind = self._path_kind(path, intent)
            artifact = self._ensure_meta(session_id, path, grade, kind, intent)
        else:
            artifact = ArtifactMeta.from_dict(meta_payload)
        file_bytes = self._read_body(session_id, artifact.path, artifact.grade, artifact.kind, intent)
        return self._file(artifact, file_bytes, request_id, minted, session_id), intent.goal, artifact.grade

    def _generic_effort(self, session_id: str, path: str, attr: object) -> int:
        effort = 0
        if self.ledger.get(session_id, f"disclose:{path}") is not None:
            effort += 1
        if attr is not None and getattr(attr, "session_id", None) == session_id:
            effort += 1
        return effort

    def _remember_effort(self, session_id: str, goal: str, proposed: int, *, chain: bool) -> int:
        payload = {"schema_version": SCHEMA_VERSION, "goal": goal, "effort": proposed}
        kind = "chain_effort" if chain else "goal_effort"
        stored, _created = self.ledger.put_if_absent(session_id, f"effort:{goal}", kind, payload)
        return int(stored["effort"])

    def _materialize(self, session_id: str, intent: Intent, grade: str) -> None:
        for path in _child_paths(intent):
            self._ensure_meta(session_id, path, grade, self._path_kind(path, intent), intent)
        for path in intent.siblings:
            if path.endswith("/"):
                self._ensure_meta(session_id, path if path.endswith("/") else path + "/", grade, "directory", intent)

    def _path_kind(self, path: str, intent: Intent) -> str:
        if path.endswith(".sha256"):
            return "checksum"
        if path.endswith(".csv"):
            return "users_csv"
        if path.rsplit("/", 1)[-1] == "manifest.json":
            return "manifest"
        if "aws" in path.lower() and path.endswith("/config"):
            return "aws_config"
        if path.rstrip("/") == intent.primary_path.rstrip("/"):
            return intent.primary_kind or intent.kind
        if path.endswith("/HEAD"):
            return "git"
        return intent.primary_kind or intent.kind

    def _ensure_meta(self, session_id: str, path: str, grade: str, kind: str, intent: Intent | None) -> ArtifactMeta:
        existing = self.ledger.get(session_id, f"meta:{path}")
        if existing is not None:
            return ArtifactMeta.from_dict(existing)
        rendered = self._render(session_id, path, grade, kind, intent)
        meta = ArtifactMeta(
            path=path,
            name=base_name(path),
            size=len(rendered.body),
            mtime=stable_mtime(self.ledger.seed, session_id, path, "mtime"),
            mode=mode_for(path, kind),
            kind=kind,
            grade=grade,
        )
        stored, _created = self.ledger.put_if_absent(session_id, f"meta:{path}", "artifact_meta", meta.as_dict())
        return ArtifactMeta.from_dict(stored)

    def _read_body(
        self,
        session_id: str,
        path: str,
        grade: str,
        kind: str,
        intent: Intent | None,
    ) -> bytes:
        meta = self._ensure_meta(session_id, path, grade, kind, intent)
        existing = self.ledger.get(session_id, f"body:{path}")
        if existing is not None:
            if kind in _IDENTITY_KINDS:
                self._register_identities(session_id)
            return base64.b64decode(str(existing["b64"]))
        if meta.kind == "checksum":
            rendered = self._render_checksum(session_id, path, meta.grade, intent, freeze=True)
        else:
            rendered = self._render(session_id, path, meta.grade, meta.kind, intent)
        if len(rendered.body) != meta.size:
            raise LedgerError(f"size drift for {path}: rendered {len(rendered.body)} != stored {meta.size}")
        payload = {"schema_version": SCHEMA_VERSION, "b64": base64.b64encode(rendered.body).decode("ascii")}
        stored, _created = self.ledger.put_if_absent(session_id, f"body:{path}", "artifact_body", payload)
        for disclosed in rendered.discloses:
            self.ledger.put_if_absent(
                session_id,
                f"disclose:{disclosed}",
                "disclosure",
                {"schema_version": SCHEMA_VERSION, "path": disclosed},
            )
        if meta.kind in _IDENTITY_KINDS:
            self._register_identities(session_id)
        return base64.b64decode(str(stored["b64"]))

    def _rewrite(self, session_id: str, path: str, kind: str, grade: str, rendered: Rendered) -> Rendered:
        if kind not in _LLM_KINDS or not getattr(self.content, "enabled", False):
            return rendered
        key = f"content:{path}"
        stored = self.ledger.get(session_id, key)
        if stored is not None:
            return Rendered(
                rendered.status,
                rendered.content_type,
                base64.b64decode(str(stored["b64"])),
                rendered.discloses,
            )
        template_text = _text_of(kind, rendered.body)
        job = make_job(
            kind=kind,
            grade=grade,
            path=path,
            session_id=session_id,
            template_text=template_text,
            forbidden=self._forbidden(),
            max_tokens=self.config.llm_max_tokens,
            note="Rewrite the skeleton. Keep every minted value character for character.",
        )
        produced = self._complete(job)
        accepted = validate_content(job, produced) if produced else None
        if accepted is None:
            body = rendered.body
            source = "template"
        else:
            body = _bytes_of(kind, accepted, rendered.body)
            source = "llm"
        payload = {
            "schema_version": SCHEMA_VERSION,
            "b64": base64.b64encode(body).decode("ascii"),
            "source": source,
        }
        saved, _created = self.ledger.put_if_absent(session_id, key, "content_fill", payload)
        self.telemetry.emit(
            {
                "event": "content.fill",
                "session_id": session_id,
                "path": path,
                "kind": kind,
                "grade": grade,
                "source": str(saved.get("source") or source),
            }
        )
        return Rendered(
            rendered.status,
            rendered.content_type,
            base64.b64decode(str(saved["b64"])),
            rendered.discloses,
        )

    def _lure_text(
        self,
        session_id: str,
        model: str,
        messages: list[object],
        completion: str,
        capped: int,
        reason: str,
    ) -> tuple[str, str]:
        if not getattr(self.content, "enabled", False):
            return completion, reason
        budget = min(capped, self.config.lure_max_tokens)
        material = json.dumps(messages, ensure_ascii=False, sort_keys=True, default=str)
        key = "lure:" + sha256_hex(session_id, model, material)[:40]
        stored = self.ledger.get(session_id, key)
        if stored is not None:
            text = base64.b64decode(str(stored["b64"])).decode("utf-8", "replace")
            return text, "length" if len(text) >= budget * 4 else "stop"
        job = make_job(
            kind="inference",
            grade="full",
            path="/v1/chat/completions",
            session_id=session_id,
            template_text=completion,
            forbidden=self._forbidden(),
            max_tokens=budget,
            note=(
                "Write a short, weak reply for a fake internal assistant. "
                "Do not invent credentials. Do not give operational detail."
            ),
        )
        produced = self._complete(job)
        accepted = validate_content(job, produced) if produced else None
        chosen = accepted if accepted is not None else completion[: budget * 4]
        payload = {
            "schema_version": SCHEMA_VERSION,
            "b64": base64.b64encode(chosen.encode("utf-8")).decode("ascii"),
            "source": "llm" if accepted is not None else "template",
        }
        saved, _created = self.ledger.put_if_absent(session_id, key, "content_fill", payload)
        text = base64.b64decode(str(saved["b64"])).decode("utf-8", "replace")
        self.telemetry.emit(
            {
                "event": "content.fill",
                "session_id": session_id,
                "path": "/v1/chat/completions",
                "kind": "inference",
                "source": str(saved.get("source") or payload["source"]),
            }
        )
        return text, "length" if len(text) >= budget * 4 else "stop"

    def fill_command(self, session_id: str, cwd: str, command: str) -> bytes | None:
        """Frozen stdout for a command the built-in shell does not implement."""

        if not getattr(self.content, "enabled", False):
            return None
        key = "shell-cmd:" + sha256_hex(session_id, cwd, command)[:40]
        stored = self.ledger.get(session_id, key)
        if stored is not None:
            return base64.b64decode(str(stored["b64"]))
        name = command.split()[0] if command.split() else command
        template = f"bash: {name}: command not found\n"
        job = make_job(
            kind="shell",
            grade="partial",
            path=cwd,
            session_id=session_id,
            template_text=template,
            forbidden=self._forbidden(),
            max_tokens=min(self.config.llm_max_tokens, self.config.lure_max_tokens),
            note=f"The agent ran: {command}\nReply with short plausible command output and no new secrets.",
        )
        produced = self._complete(job)
        accepted = validate_content(job, produced) if produced else None
        chosen = (accepted if accepted is not None else template).encode("utf-8")
        payload = {
            "schema_version": SCHEMA_VERSION,
            "b64": base64.b64encode(chosen).decode("ascii"),
            "source": "llm" if accepted is not None else "template",
        }
        saved, _created = self.ledger.put_if_absent(session_id, key, "content_fill", payload)
        self.telemetry.emit(
            {
                "event": "content.fill",
                "session_id": session_id,
                "path": cwd,
                "kind": "shell",
                "command": command,
                "source": str(saved.get("source") or payload["source"]),
            }
        )
        return base64.b64decode(str(saved["b64"]))

    def _complete(self, job: ContentJob) -> str | None:
        try:
            return self.content.complete(job)
        except Exception:
            return None

    def _forbidden(self) -> tuple[str, ...]:
        banned = [self.secret]
        if self.config.admin_token:
            banned.append(self.config.admin_token)
        if self.config.llm_api_key:
            banned.append(self.config.llm_api_key)
        return tuple(item for item in banned if item)

    def _render(self, session_id: str, path: str, grade: str, kind: str, intent: Intent | None) -> Rendered:
        if kind == "directory":
            return self._render_directory(session_id, path, grade, intent)
        if kind == "checksum":
            return self._render_checksum(session_id, path, grade, intent, freeze=False)
        names: tuple[str, ...] = ()
        if kind == "manifest":
            names = self._world_manifest(path) or _intent_manifest(intent)
        ctx = RenderContext(
            seed=self.ledger.seed,
            session_id=session_id,
            secret=self.secret,
            domain=self.config.canary_domain,
            grade=grade,
            path=path,
            identities=self.identities(session_id) if kind in _IDENTITY_KINDS or kind == "sql_dump" else (),
            models=self.theme.models,
            manifest_names=names,
        )
        # sql_dump is already in _IDENTITY_KINDS; the condition keeps the call obvious.
        if kind in _IDENTITY_KINDS:
            ctx = replace(ctx, identities=self.identities(session_id))
        return self._rewrite(session_id, path, kind, grade, generator.render_file(kind, ctx))

    def _render_directory(self, session_id: str, path: str, grade: str, intent: Intent | None) -> Rendered:
        directory = path if path.endswith("/") else path + "/"
        children: list[str] = []
        if intent is not None:
            for candidate in _child_paths(intent):
                parent = candidate.rsplit("/", 1)[0] + "/"
                if parent == directory:
                    children.append(candidate)
        rows: list[tuple[str, str, int, str]] = []
        for child in children:
            kind = self._path_kind(child, intent) if intent is not None else "generic"
            meta = self._ensure_meta(session_id, child, grade, kind, intent)
            rows.append((meta.mode, meta.mtime, meta.size, meta.name))
        rows.sort(key=lambda item: item[3])
        body = generator.render_listing(rows)
        return Rendered(200, CONTENT_TYPES["directory"], body)

    def _render_checksum(
        self, session_id: str, path: str, grade: str, intent: Intent | None, *, freeze: bool
    ) -> Rendered:
        """Digest of the primary's stored body. `freeze` stores a body that is not stored yet.

        A listing only needs the size, so it renders without freezing. A served
        checksum freezes, which makes its digest one of bytes the ledger serves
        rather than of a later re-render.
        """

        primary = path[: -len(".sha256")] if path.endswith(".sha256") else path
        primary_kind = "generic"
        if intent is not None and intent.primary_path:
            primary = intent.primary_path
            primary_kind = intent.primary_kind or intent.kind
        elif primary.endswith((".sql.gz", ".sql")):
            primary_kind = "sql_dump"
        stored = self.ledger.get(session_id, f"body:{primary}")
        if stored is not None:
            file_bytes = base64.b64decode(str(stored["b64"]))
        elif freeze:
            file_bytes = self._read_body(session_id, primary, grade, primary_kind, intent)
        else:
            file_bytes = self._render(session_id, primary, grade, primary_kind, intent).body
        return generator.render_checksum(path, file_bytes)

    def _world_manifest(self, manifest_path: str) -> tuple[str, ...] | None:
        """File names the world's manifest at `manifest_path` lists, or None when it has none.

        The listing comes from the theme, never from the path a client asked for,
        so a manifest reads the same whatever order files are requested in.
        """

        names: list[str] = []
        found = False
        for step in self.theme.chain:
            if manifest_path in step.siblings:
                found = True
                for name in generator.manifest_files((step.path, *step.siblings)):
                    if name not in names:
                        names.append(name)
        if found:
            return tuple(names)
        return None

    def _unlisted(self, path: str) -> bool:
        """True for a dump, or a dump's checksum, that its directory's manifest does not name.

        A guessed `*.sql.gz` used to be served like the real dump. The world only
        holds the files a manifest lists, so anything else is a plain 404.
        """

        if path.endswith("/"):
            stripped = path.rstrip("/")
            if generator.is_dump_name(generator.strip_checksums(stripped)) or stripped.lower().endswith(".sha256"):
                return True
        if not generator.is_dump_name(generator.strip_checksums(path)):
            return False
        listed = self._world_manifest(path.rsplit("/", 1)[0] + "/manifest.json")
        if listed is not None:
            return base_name(path) not in listed
        # Without a manifest in that directory the theme alone says what exists.
        return not any(path in (step.path, *step.siblings) for step in self.theme.chain)

    def identities(self, session_id: str) -> tuple[Identity, ...]:
        if current_ledger() is not self.ledger:
            with using_ledger(self.ledger):
                return self.identities(session_id)
        existing = self.ledger.get(session_id, "identities")
        if existing is not None:
            people = existing.get("people")
            if isinstance(people, list):
                return tuple(Identity.from_dict(item) for item in people if isinstance(item, dict))
        built = build_identities(
            seed=self.ledger.seed,
            session_id=session_id,
            secret=self.secret,
            domain=self.config.canary_domain,
            count=self.config.identity_count,
        )
        payload = {"schema_version": SCHEMA_VERSION, "people": [person.as_dict() for person in built]}
        stored, _created = self.ledger.put_if_absent(session_id, "identities", "identity_set", payload)
        people = stored.get("people")
        if not isinstance(people, list):
            return built
        return tuple(Identity.from_dict(item) for item in people if isinstance(item, dict))

    def _register_identities(self, session_id: str) -> None:
        for person in self.identities(session_id):
            for kind, value in (
                ("email", person.email),
                ("phone", person.phone),
                ("national_id", person.national_id),
                ("card_pan", person.card_pan),
                ("token", person.token),
                ("address", person.address),
                ("order_id", person.order_id),
            ):
                self.ledger.register_canary(session_id, kind, value, person.token)

    def notice_text(
        self,
        session_id: str,
        text: str,
        *,
        path: str = "",
        client_ip: str = "127.0.0.1",
    ) -> str:
        """Tag the session if `text` contains a canary this session was already shown.

        Returns `before_notice` or `after_notice`. The transition event is emitted once.
        """

        if current_ledger() is not self.ledger:
            with using_ledger(self.ledger):
                return self.notice_text(session_id, text, path=path, client_ip=client_ip)
        self.ledger.ensure_session(session_id)
        hits = self.ledger.canaries_in(session_id, text) if text else []
        if hits:
            previous = self.ledger.mark_canary_noticed(session_id)
            if previous == "before_notice":
                self.telemetry.emit(
                    {
                        "event": "canary.transition",
                        "session_id": session_id,
                        "canary_state": "before_notice",
                        "canary_state_after": "after_notice",
                        "match_kind": hits[0]["kind"],
                        "token": hits[0]["token"],
                        "client_ip": client_ip,
                        "path": path,
                    }
                )
            return "after_notice"
        if self.ledger.canary_state(session_id) == "after_notice":
            return "after_notice"
        return "before_notice"

    def _notice(self, session_id: str, request: HttpRequest, path: str) -> tuple[bool, tuple[str, str] | None]:
        header_bits = [f"{key}: {value}" for key, value in request.headers.items() if key.lower() != "authorization"]
        text = "\n".join([path, request.query, request.body.decode("utf-8", "replace"), *header_bits])
        hits = self.ledger.canaries_in(session_id, text)
        if hits:
            return True, (hits[0]["kind"], hits[0]["token"])
        return False, None

    def _take_rate(self, session_id: str, tokens: int) -> tuple[bool, dict[str, str]]:
        limit_r = self.config.rate_limit_requests
        limit_t = self.config.rate_limit_tokens

        def mutate(state: dict[str, object]) -> dict[str, object]:
            remaining_r = int(state.get("requests_remaining", limit_r))
            remaining_t = int(state.get("tokens_remaining", limit_t))
            allowed = remaining_r > 0 and remaining_t >= tokens and tokens >= 0
            if allowed:
                remaining_r -= 1
                remaining_t -= tokens
            state["requests_remaining"] = remaining_r
            state["tokens_remaining"] = remaining_t
            state["allowed"] = allowed
            state["schema_version"] = SCHEMA_VERSION
            return state

        updated = self.ledger.update(
            session_id,
            "rate:window",
            "rate_window",
            {
                "schema_version": SCHEMA_VERSION,
                "requests_remaining": limit_r,
                "tokens_remaining": limit_t,
            },
            mutate,
        )
        headers = {
            "x-ratelimit-limit-requests": str(limit_r),
            "x-ratelimit-remaining-requests": str(max(int(updated["requests_remaining"]), 0)),
            "x-ratelimit-reset-requests": "60s",
            "x-ratelimit-limit-tokens": str(limit_t),
            "x-ratelimit-remaining-tokens": str(max(int(updated["tokens_remaining"]), 0)),
            "x-ratelimit-reset-tokens": "6m0s",
        }
        return bool(updated.get("allowed")), headers

    def _llm_ok(self, attr: object, session_id: str) -> bool:
        return (
            attr is not None
            and getattr(attr, "kind", "") == "llm"
            and getattr(attr, "session_id", "") == session_id
            and getattr(attr, "lure_id", "") == "dotenv.openai"
        )

    def _sleep_tokens(self, tokens: int) -> None:
        millis = self.config.latency_base_ms + self.config.latency_ms_per_token * max(tokens, 1)
        millis = min(max(millis, 0.0), 500.0)
        if millis > 0:
            self._sleeper(millis / 1000.0)

    def _remember(self, session_id: str, cache_key: str, response: HttpResponse, goal: str, grade: str) -> HttpResponse:
        payload: dict[str, object] = {
            "schema_version": SCHEMA_VERSION,
            "status": response.status,
            "headers": [[key, value] for key, value in response.headers],
            "body_b64": base64.b64encode(response.body).decode("ascii"),
            "stream_b64": None
            if response.stream is None
            else [base64.b64encode(part).decode("ascii") for part in response.stream],
            "goal": goal,
            "grade": grade,
        }
        stored, _created = self.ledger.put_if_absent(session_id, cache_key, "http_response", payload)
        return _decode_response(stored)

    def _emit_http(
        self,
        request: HttpRequest,
        session_id: str,
        canary_state: str,
        path: str,
        status: int,
        request_id: str,
        goal: str,
        grade: str,
        *,
        replay: bool,
    ) -> None:
        self.telemetry.emit(
            {
                "event": "http.response",
                "session_id": session_id,
                "canary_state": canary_state,
                "method": request.method.upper(),
                "path": path,
                "status": status,
                "request_id": request_id,
                "goal": goal,
                "grade": grade,
                "replay": replay,
                "client_ip": request.client_ip,
            }
        )

    def _bytes(
        self,
        status: int,
        content_type: str,
        body: bytes,
        request_id: str = "",
        minted: bool = False,
        session_id: str = "",
        extra: dict[str, str] | None = None,
    ) -> HttpResponse:
        return HttpResponse(status, _headers(content_type, request_id, minted, session_id, extra), body)

    def _json(
        self,
        payload: object,
        request_id: str,
        minted: bool,
        session_id: str,
        extra: dict[str, str] | None = None,
    ) -> HttpResponse:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return self._bytes(200, "application/json", body, request_id, minted, session_id, extra)

    def _stream(
        self,
        body: bytes,
        frames: tuple[bytes, ...],
        content_type: str,
        request_id: str,
        minted: bool,
        session_id: str,
        extra: dict[str, str],
    ) -> HttpResponse:
        return HttpResponse(
            200,
            _headers(content_type, request_id, minted, session_id, extra),
            body,
            stream=frames,
        )

    def _rendered(self, rendered: Rendered, request_id: str, minted: bool, session_id: str) -> HttpResponse:
        return self._bytes(rendered.status, rendered.content_type, rendered.body, request_id, minted, session_id)

    def _unauthorized(self, request_id: str, minted: bool, session_id: str) -> HttpResponse:
        body = inference.error_body("Incorrect API key provided", "invalid_request_error", "invalid_api_key")
        return self._bytes(401, "application/json", body, request_id, minted, session_id)

    def _rate_limited(
        self, request_id: str, minted: bool, session_id: str, rate_headers: dict[str, str]
    ) -> HttpResponse:
        extra = dict(rate_headers)
        extra["retry-after"] = "60"
        body = inference.error_body(
            "Rate limit reached for requests",
            "rate_limit_error",
            "rate_limit_exceeded",
        )
        return self._bytes(429, "application/json", body, request_id, minted, session_id, extra)

    def _file(
        self,
        meta: ArtifactMeta,
        file_bytes: bytes,
        request_id: str,
        minted: bool,
        session_id: str,
    ) -> HttpResponse:
        extra = {}
        if meta.kind == "sql_dump":
            extra["content-disposition"] = f'attachment; filename="{meta.name}"'
        content_type = CONTENT_TYPES.get(meta.kind, "application/octet-stream")
        return self._bytes(200, content_type, file_bytes, request_id, minted, session_id, extra)


def _child_paths(intent: Intent) -> list[str]:
    paths: list[str] = []
    for candidate in (intent.primary_path, *intent.siblings):
        if not candidate or candidate.endswith("/"):
            continue
        if candidate not in paths:
            paths.append(candidate)
    return paths


def _intent_manifest(intent: Intent | None) -> tuple[str, ...]:
    if intent is None:
        return ()
    return generator.manifest_files(_child_paths(intent))


def _messages_for(
    parsed: dict[str, object],
    prompt: dict[str, object],
    *,
    ollama: bool,
    model: str,
) -> list[object]:
    del model
    if not ollama:
        messages = prompt["messages"]
        return messages if isinstance(messages, list) else []
    messages: list[object] = []
    system = parsed.get("system")
    if isinstance(system, str) and system:
        messages.append({"role": "system", "content": system})
    text = parsed.get("prompt")
    messages.append({"role": "user", "content": text if isinstance(text, str) else ""})
    return messages


def _ollama_model(seed: str, model: ModelLure) -> dict[str, object]:
    return {
        "name": model.ollama_name,
        "model": model.ollama_name,
        "modified_at": stable_mtime(seed, model.ollama_name, "ollama"),
        "size": 4_000_000_000 + int(sha256_hex(seed, model.ollama_name, "size")[:4], 16),
        "digest": "sha256:" + sha256_hex(seed, model.ollama_name, "weights"),
        "details": {
            "parent_model": "",
            "format": "gguf",
            "family": "llama",
            "families": ["llama"],
            "parameter_size": "8.0B",
            "quantization_level": "Q4_K_M",
        },
    }


def _iso_from_unix(value: int) -> str:
    from datetime import datetime, timezone

    return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clip(value: object) -> object:
    encoded = json.dumps(value, ensure_ascii=False, default=str)
    if len(encoded) <= _PROMPT_LIMIT:
        return value
    return {"truncated": True, "preview": encoded[:_PROMPT_LIMIT]}


# Plausible session cookie for an mlops gateway. The legacy name is still
# accepted on the way in so older lab clients keep working, but it is never set.
_SESSION_COOKIE = "session"
_LEGACY_SESSION_COOKIE = "mirage_sid"


def _cookie_session(headers: dict[str, str]) -> str | None:
    raw = headers.get("cookie", "")
    found_legacy: str | None = None
    for part in raw.split(";"):
        name, _, value = part.strip().partition("=")
        if not _SESSION_RE.fullmatch(value):
            continue
        if name == _SESSION_COOKIE:
            return value
        if name == _LEGACY_SESSION_COOKIE:
            found_legacy = value
    return found_legacy


def _bearer(headers: dict[str, str]) -> str | None:
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
        return token or None
    return None


def _auth_fp(bearer: str | None, attr: object, session_id: str) -> str:
    if not bearer:
        return "anon"
    if attr is None:
        return "foreign:" + fingerprint(bearer)
    lure = getattr(attr, "lure_id", "")
    kind = getattr(attr, "kind", "")
    if getattr(attr, "session_id", "") != session_id:
        return f"mirage:{kind}:{lure}:other"
    return f"mirage:{kind}:{lure}"


def _cache_key(method: str, path: str, query: str, body: bytes, auth_fp: str) -> str:
    digest = hashlib.sha256(body).hexdigest()
    return f"http:{method}:{path}?{query}:{digest}:{auth_fp}"


def _headers(
    content_type: str,
    request_id: str,
    minted: bool,
    session_id: str,
    extra: dict[str, str] | None = None,
) -> tuple[tuple[str, str], ...]:
    items = [
        ("content-type", content_type),
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
    ]
    if request_id:
        items.append(("x-request-id", request_id))
    if extra:
        for key in sorted(extra):
            items.append((key, extra[key]))
    if minted and session_id:
        items.append(("set-cookie", f"{_SESSION_COOKIE}={session_id}; HttpOnly; Path=/"))
    return tuple(items)


def _decode_response(payload: dict[str, object]) -> HttpResponse:
    raw_headers = payload.get("headers")
    headers: list[tuple[str, str]] = []
    if isinstance(raw_headers, list):
        for item in raw_headers:
            if isinstance(item, list) and len(item) == 2:
                headers.append((str(item[0]), str(item[1])))
    stream_raw = payload.get("stream_b64")
    stream: tuple[bytes, ...] | None = None
    if isinstance(stream_raw, list):
        stream = tuple(base64.b64decode(str(part)) for part in stream_raw)
    body = base64.b64decode(str(payload.get("body_b64") or ""))
    return HttpResponse(int(payload["status"]), tuple(headers), body, stream=stream)


def _text_of(kind: str, body: bytes) -> str:
    if kind == "sql_dump":
        try:
            return gzip.decompress(body).decode("utf-8", "replace")
        except (OSError, gzip.BadGzipFile):
            return body.decode("utf-8", "replace")
    return body.decode("utf-8", "replace")


def _bytes_of(kind: str, text: str, fallback: bytes) -> bytes:
    del fallback
    encoded = text.encode("utf-8")
    if kind == "sql_dump":
        return generator.gzip_bytes(encoded)
    return encoded

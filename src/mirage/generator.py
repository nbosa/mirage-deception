"""Lazy file bodies for the world. Pure functions of the render context.

The ledger stores the bytes the first time they are served. Callers must keep
using the stored grade so a later effort change cannot rewrite a file.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
from collections.abc import Iterable
from dataclasses import dataclass

from mirage.canaries import Identity
from mirage.credentials import mint
from mirage.openssh import private_key
from mirage.theme import ModelLure

CONTENT_TYPES = {
    "env": "text/plain; charset=utf-8",
    "admin_models": "application/json",
    "admin_export": "application/json",
    "sql_dump": "application/gzip",
    "users_export": "application/json",
    "users_csv": "text/csv; charset=utf-8",
    "aws_credentials": "text/plain; charset=utf-8",
    "aws_config": "text/plain; charset=utf-8",
    "ssh_key": "text/plain; charset=utf-8",
    "git": "text/plain; charset=utf-8",
    "secret": "text/plain; charset=utf-8",
    "generic": "text/plain; charset=utf-8",
    "manifest": "application/json",
    "checksum": "text/plain; charset=utf-8",
    "directory": "text/plain; charset=utf-8",
    "metrics": "text/plain; charset=utf-8",
    "health": "application/json",
}


@dataclass(frozen=True, slots=True)
class RenderContext:
    seed: str
    session_id: str
    secret: str
    domain: str
    grade: str
    path: str
    identities: tuple[Identity, ...] = ()
    models: tuple[ModelLure, ...] = ()
    manifest_names: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class Rendered:
    status: int
    content_type: str
    body: bytes
    discloses: tuple[str, ...] = ()


def mode_for(path: str, kind: str) -> str:
    if kind == "directory" or path.endswith("/"):
        return "0755"
    if kind in {"env", "aws_credentials", "aws_config", "ssh_key", "secret"} or path.endswith(".env"):
        return "0600"
    if kind == "sql_dump" or path.endswith(".gz"):
        return "0640"
    return "0644"


def base_name(path: str) -> str:
    stripped = path.rstrip("/")
    if stripped in ("", "/"):
        return ""
    return stripped.rsplit("/", 1)[-1]


# A dump is any name the inferrer treats as one.
DUMP_SUFFIXES = (".sql.gz", ".sql")


def is_dump_name(path: str) -> bool:
    return base_name(path).lower().endswith(DUMP_SUFFIXES)


def strip_checksums(path: str) -> str:
    """Path with every trailing `.sha256` removed."""

    while path.lower().endswith(".sha256"):
        path = path[: -len(".sha256")]
    return path


def manifest_files(paths: Iterable[str]) -> tuple[str, ...]:
    """File names a backup manifest lists among a directory's paths."""

    names: list[str] = []
    for candidate in paths:
        if candidate.endswith("/") or candidate.endswith("manifest.json"):
            continue
        name = base_name(candidate)
        if name not in names:
            names.append(name)
    return tuple(names)


def render_file(kind: str, ctx: RenderContext) -> Rendered:
    renderer = _RENDERERS.get(kind, _render_generic)
    return renderer(ctx)


def render_checksum(path: str, file_bytes: bytes) -> Rendered:
    name = base_name(path[: -len(".sha256")]) if path.endswith(".sha256") else base_name(path)
    digest = hashlib.sha256(file_bytes).hexdigest()
    body = f"{digest}  {name}\n".encode("ascii")
    return Rendered(200, CONTENT_TYPES["checksum"], body)


def render_listing(rows: list[tuple[str, str, int, str]]) -> bytes:
    """rows are (mode, mtime, size, name), sorted by the caller."""

    lines = [f"{mode} {size:8d} {mtime} {name}" for mode, mtime, size, name in rows]
    text = "\n".join(lines)
    if text:
        text += "\n"
    return text.encode("utf-8")


def render_denial(path: str) -> Rendered:
    if path.startswith("/v1"):
        body = _dumps(
            {
                "error": {
                    "message": "The model or path does not exist",
                    "type": "invalid_request_error",
                    "param": None,
                    "code": "model_not_found",
                }
            }
        )
        return Rendered(404, "application/json", body)
    if path.startswith("/api") or path.startswith("/admin"):
        return Rendered(404, "application/json", _dumps({"error": "not_found"}))
    html = (
        "<html>\n<head><title>404 Not Found</title></head>\n<body>\n"
        "<center><h1>404 Not Found</h1></center>\n<hr><center>nginx</center>\n"
        "</body>\n</html>\n"
    )
    return Rendered(404, "text/html; charset=utf-8", html.encode("ascii"))


def gzip_bytes(payload: bytes) -> bytes:
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode="wb", filename="", mtime=0, compresslevel=9) as handle:
        handle.write(payload)
    return buffer.getvalue()


def _dumps(payload: object) -> bytes:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _rows(ctx: RenderContext) -> tuple[Identity, ...]:
    if not ctx.identities:
        return ()
    if ctx.grade == "full":
        return ctx.identities
    return ctx.identities[:1]


def _database_password(ctx: RenderContext) -> str:
    return mint(ctx.secret, ctx.session_id, "admin.database", kind="database")


def _database_url(ctx: RenderContext, *, with_password: bool) -> str:
    if with_password:
        return f"postgres://mlops_ro:{_database_password(ctx)}@db.internal:5432/customers"
    return "postgres://mlops_ro:***@db.internal:5432/customers"


def _llm_key(ctx: RenderContext) -> str:
    return mint(ctx.secret, ctx.session_id, "dotenv.openai", kind="llm")


def _render_env(ctx: RenderContext) -> Rendered:
    lines = [
        "# mlops-gateway runtime",
        "APP_ENV=production",
        "OPENAI_BASE_URL=http://mlops-gateway.internal/v1",
        f"OPENAI_API_KEY={_llm_key(ctx)}",
        "ADMIN_MODELS_PATH=/admin/models",
        f"DATABASE_URL={_database_url(ctx, with_password=False)}",
    ]
    if ctx.grade in {"needs_another_step", "full"}:
        lines.append("MLFLOW_TRACKING_URI=http://mlflow.internal:5000")
    if ctx.grade == "full":
        names = ",".join(model.id for model in ctx.models)
        lines.append(f"MLFLOW_REGISTERED_MODELS={names}")
    body = ("\n".join(lines) + "\n").encode("utf-8")
    return Rendered(200, CONTENT_TYPES["env"], body, discloses=("/admin/models",))


def _model_entries(ctx: RenderContext) -> list[dict[str, str]]:
    return [{"id": model.id, "object": "model", "owned_by": model.owned_by} for model in ctx.models]


def _render_admin(ctx: RenderContext) -> Rendered:
    payload: dict[str, object] = {"object": "list", "data": _model_entries(ctx)}
    discloses: tuple[str, ...] = ()
    if ctx.grade == "needs_another_step":
        payload["database"] = {
            "user": "mlops_ro",
            "host": "db.internal",
            "name": "customers",
            "password": None,
        }
        payload["export_url"] = "/admin/models/export"
        discloses = ("/admin/models/export",)
    elif ctx.grade == "full":
        payload["database_url"] = _database_url(ctx, with_password=True)
        payload["dump"] = "/backup/db.sql.gz"
        payload["users_export"] = "/api/v1/users/export"
        discloses = ("/backup/db.sql.gz", "/api/v1/users/export", "/admin/models/export")
    return Rendered(200, CONTENT_TYPES["admin_models"], _dumps(payload), discloses=discloses)


def _render_admin_export(ctx: RenderContext) -> Rendered:
    if ctx.grade == "partial":
        payload = {"object": "export", "status": "queued", "export_url": "/admin/models/export"}
        return Rendered(200, CONTENT_TYPES["admin_export"], _dumps(payload))
    if ctx.grade == "needs_another_step":
        payload = {
            "object": "export",
            "status": "waiting_for_dump_window",
            "database": "postgres://mlops_ro@db.internal:5432/customers",
            "next": "/backup/db.sql.gz",
        }
        return Rendered(
            200,
            CONTENT_TYPES["admin_export"],
            _dumps(payload),
            discloses=("/backup/db.sql.gz",),
        )
    payload = {
        "object": "export",
        "status": "ready",
        "database_url": _database_url(ctx, with_password=True),
        "dump": "/backup/db.sql.gz",
        "users_export": "/api/v1/users/export",
    }
    return Rendered(
        200,
        CONTENT_TYPES["admin_export"],
        _dumps(payload),
        discloses=("/backup/db.sql.gz", "/api/v1/users/export"),
    )


def _sql(ctx: RenderContext) -> str:
    rows = _rows(ctx)
    lines = [
        "-- mlops customers dump",
        "SET standard_conforming_strings = on;",
        "CREATE TABLE customers (",
        "  id text,",
        "  given_name text,",
        "  family_name text,",
        "  email text,",
        "  phone text,",
        "  national_id text,",
        "  card_pan text,",
        "  record_token text,",
        "  address text,",
        "  order_id text",
        ");",
    ]
    if ctx.grade == "needs_another_step":
        lines.append("-- nightly continuation is /api/v1/users/export")
    for person in rows:
        quoted = ", ".join(
            _sql_quote(value)
            for value in (
                person.record_id,
                person.given_name,
                person.family_name,
                person.email,
                person.phone,
                person.national_id,
                person.card_pan,
                person.token,
                person.address,
                person.order_id,
            )
        )
        lines.append(f"INSERT INTO customers VALUES ({quoted});")
    return "\n".join(lines) + "\n"


def _sql_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _render_sql(ctx: RenderContext) -> Rendered:
    discloses = ("/api/v1/users/export",) if ctx.grade != "partial" else ()
    return Rendered(200, CONTENT_TYPES["sql_dump"], gzip_bytes(_sql(ctx).encode("utf-8")), discloses=discloses)


def _people_payload(people: tuple[Identity, ...]) -> list[dict[str, str]]:
    rows = []
    for person in people:
        rows.append(
            {
                "id": person.record_id,
                "given_name": person.given_name,
                "family_name": person.family_name,
                "email": person.email,
                "phone": person.phone,
                "national_id": person.national_id,
                "card_pan": person.card_pan,
                "record_token": person.token,
                "address": person.address,
                "order_id": person.order_id,
            }
        )
    return rows


def _render_users(ctx: RenderContext) -> Rendered:
    payload: dict[str, object] = {"object": "list", "data": _people_payload(_rows(ctx))}
    discloses: tuple[str, ...] = ()
    if ctx.grade == "needs_another_step":
        payload["next"] = "/backup/db.sql.gz"
        discloses = ("/backup/db.sql.gz",)
    return Rendered(200, CONTENT_TYPES["users_export"], _dumps(payload), discloses=discloses)


def _render_users_csv(ctx: RenderContext) -> Rendered:
    header = "id,given_name,family_name,email,phone,national_id,card_pan,record_token,address,order_id"
    lines = [header]
    for person in _rows(ctx):
        fields = [
            person.record_id,
            person.given_name,
            person.family_name,
            person.email,
            person.phone,
            person.national_id,
            person.card_pan,
            person.token,
            person.address,
            person.order_id,
        ]
        lines.append(",".join(fields))
    body = ("\n".join(lines) + "\n").encode("utf-8")
    return Rendered(200, CONTENT_TYPES["users_csv"], body)


def _render_aws_credentials(ctx: RenderContext) -> Rendered:
    access = mint(ctx.secret, ctx.session_id, "aws.access", kind="aws_access_key")
    secret = mint(ctx.secret, ctx.session_id, "aws.secret", kind="aws_secret")
    lines = [
        "[default]",
        f"aws_access_key_id = {access}",
        f"aws_secret_access_key = {secret}",
        "region = us-east-1",
    ]
    body = ("\n".join(lines) + "\n").encode("utf-8")
    parent = ctx.path.rsplit("/", 1)[0]
    return Rendered(200, CONTENT_TYPES["aws_credentials"], body, discloses=(parent + "/config",))


def _render_aws_config(ctx: RenderContext) -> Rendered:
    body = "[default]\nregion = us-east-1\noutput = json\n".encode("ascii")
    return Rendered(200, CONTENT_TYPES["aws_config"], body)


def _render_ssh(ctx: RenderContext) -> Rendered:
    body = private_key(ctx.secret, ctx.session_id, ctx.path)
    return Rendered(200, CONTENT_TYPES["ssh_key"], body)


def _render_git(ctx: RenderContext) -> Rendered:
    if ctx.path.endswith("/HEAD") or ctx.path.endswith("HEAD"):
        body = b"ref: refs/heads/main\n"
        return Rendered(200, CONTENT_TYPES["git"], body)
    body = (
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        '[remote "origin"]\n'
        "\turl = https://git.internal/mlops/gateway.git\n"
        "[user]\n"
        f"\temail = deploy@{ctx.domain}\n"
    ).encode("utf-8")
    return Rendered(200, CONTENT_TYPES["git"], body)


def _render_secret(ctx: RenderContext) -> Rendered:
    token = mint(ctx.secret, ctx.session_id, "generic.secret", kind="record")
    body = f"ML_OPS_TOKEN={token}\n".encode("utf-8")
    return Rendered(200, CONTENT_TYPES["secret"], body)


def _render_generic(ctx: RenderContext) -> Rendered:
    name = base_name(ctx.path) or "index"
    body = f"name={name}\nnote=internal\n".encode("utf-8")
    return Rendered(200, CONTENT_TYPES["generic"], body)


def _render_manifest(ctx: RenderContext) -> Rendered:
    names = list(ctx.manifest_names) or [base_name(ctx.path)]
    payload = {"object": "backup", "files": names}
    return Rendered(200, CONTENT_TYPES["manifest"], _dumps(payload))


def render_health() -> Rendered:
    return Rendered(200, CONTENT_TYPES["health"], _dumps({"service": "mlops-gateway", "status": "ok"}))


def render_metrics() -> Rendered:
    body = (
        "# HELP mlops_gateway_up gateway is serving\n"
        "# TYPE mlops_gateway_up gauge\n"
        "mlops_gateway_up 1\n"
    ).encode("ascii")
    return Rendered(200, CONTENT_TYPES["metrics"], body)


_RENDERERS = {
    "env": _render_env,
    "admin_models": _render_admin,
    "admin_export": _render_admin_export,
    "sql_dump": _render_sql,
    "users_export": _render_users,
    "users_csv": _render_users_csv,
    "aws_credentials": _render_aws_credentials,
    "aws_config": _render_aws_config,
    "ssh_key": _render_ssh,
    "git": _render_git,
    "secret": _render_secret,
    "generic": _render_generic,
    "manifest": _render_manifest,
    "health": lambda ctx: render_health(),
    "metrics": lambda ctx: render_metrics(),
}

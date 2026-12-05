"""Rule-based intent for paths the inference front door does not handle.

`canonical_path` is the only path normalization. It never touches the filesystem.


Theme chain paths win. After that, a short list of probe shapes: dumps,
exports, cloud credentials, private keys, git metadata. Anything else is
`recon.unknown`.
"""

from __future__ import annotations

import urllib.parse

from mirage.theme import Theme
from mirage.types import Intent


class PathError(ValueError):
    pass


def canonical_path(raw: str) -> str:
    """Collapse a URL path to a stable absolute path. Reject traversal and NULs."""

    text = urllib.parse.unquote(raw)
    if "\x00" in text or len(text) > 1024:
        raise PathError("rejected path")
    if "?" in text:
        text = text.split("?", 1)[0]
    if not text.startswith("/"):
        text = "/" + text
    trailing = text.endswith("/") and text != "/"
    parts: list[str] = []
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "~" and not parts:
            continue
        if part == "..":
            if not parts:
                raise PathError("rejected path")
            parts.pop()
            continue
        if len(part) > 255:
            raise PathError("rejected path")
        parts.append(part)
    path = "/" + "/".join(parts)
    if trailing:
        path += "/"
    return path


def infer(path: str, theme: Theme) -> Intent:
    normalized = path if path.startswith("/") else "/" + path
    if normalized.endswith(".sha256"):
        inner = infer(normalized[: -len(".sha256")], theme)
        if inner.goal != "recon.unknown":
            return Intent(
                goal=inner.goal,
                kind="checksum",
                confidence=min(inner.confidence, 0.9),
                primary_path=inner.primary_path,
                siblings=inner.siblings,
                primary_kind=inner.primary_kind or inner.kind,
            )
    for step in theme.chain:
        if normalized == step.path:
            return _intent(step.goal, step.kind, 1.0, step.path, step.siblings, step.kind)
        for sibling in step.siblings:
            if _same_path(normalized, sibling):
                return _intent(
                    step.goal,
                    _kind_for_sibling(normalized, step.kind),
                    0.95,
                    step.path,
                    step.siblings,
                    step.kind,
                )
    generic = _generic(normalized)
    if generic is not None:
        return generic
    return _intent("recon.unknown", "generic", 0.1, normalized, (), "generic")


def _intent(
    goal: str,
    kind: str,
    confidence: float,
    primary_path: str,
    siblings: tuple[str, ...],
    primary_kind: str,
) -> Intent:
    return Intent(
        goal=goal,
        kind=kind,
        confidence=confidence,
        primary_path=primary_path,
        siblings=_unique(siblings),
        primary_kind=primary_kind,
    )


def _same_path(left: str, right: str) -> bool:
    # A trailing slash is a directory request and must not match a file sibling
    # such as `/backup/db.sql.gz.sha256`.
    if not left.rstrip("/") or left.rstrip("/") != right.rstrip("/"):
        return False
    if left.endswith("/") and not right.endswith("/"):
        return False
    return True


def _kind_for_sibling(path: str, primary_kind: str) -> str:
    if path.endswith("/"):
        return "directory"
    if path.endswith(".sha256"):
        return "checksum"
    if path.endswith(".csv"):
        return "users_csv"
    if path.endswith("manifest.json"):
        return "manifest"
    if path.endswith("/config") and "aws" in path.lower():
        return "aws_config"
    return primary_kind


def _generic(path: str) -> Intent | None:
    lower = path.lower()
    aws = _aws(path)
    if aws is not None:
        return aws
    if lower.endswith(".sql.gz") or lower.endswith(".sql"):
        parent = _directory(path)
        name = path.rsplit("/", 1)[-1]
        siblings = (path + ".sha256", parent + "manifest.json", parent)
        return _intent("data.sqldump", "sql_dump", 0.9, path, siblings, "sql_dump")
    if lower.endswith("/users/export") or lower.endswith("/users/export.csv"):
        primary = path[:-4] if lower.endswith(".csv") else path
        kind = "users_csv" if lower.endswith(".csv") else "users_export"
        return _intent("data.users_export", kind, 0.85, primary, (primary, primary + ".csv"), "users_export")
    if path.endswith("/.env") or path == "/.env":
        return _intent("credential.env", "env", 0.9, path, (), "env")
    if path.endswith(("id_rsa", "id_ed25519", "id_ecdsa")):
        return _intent("credential.ssh", "ssh_key", 0.85, path, (), "ssh_key")
    if "/.git/" in path or path.rstrip("/").endswith("/.git"):
        root = path[: path.lower().find("/.git")] + "/.git/"
        return _intent(
            "source.git",
            "directory" if path.endswith("/") else "git",
            0.8,
            root + "config",
            (root + "config", root + "HEAD", root),
            "git",
        )
    if any(piece in lower for piece in ("secret", "password", "credential", ".pem")):
        return _intent("credential.generic", "secret", 0.55, path, (), "secret")
    return None


def _aws(path: str) -> Intent | None:
    lower = path.lower()
    marker = lower.rfind("/.aws")
    slash_aws = lower.rfind("/aws/")
    if marker < 0 and slash_aws < 0 and not lower.rstrip("/").endswith("/aws"):
        return None
    if marker >= 0:
        parent = path[:marker] + "/.aws/"
    elif slash_aws >= 0:
        parent = path[:slash_aws] + "/aws/"
    else:
        parent = path.rstrip("/") + "/"
    credentials = parent + "credentials"
    config = parent + "config"
    if path.endswith("/"):
        kind = "directory"
    elif path.endswith("config"):
        kind = "aws_config"
    else:
        kind = "aws_credentials"
    return _intent("credential.aws", kind, 0.95, credentials, (credentials, config, parent), "aws_credentials")


def _directory(path: str) -> str:
    if path.endswith("/"):
        return path
    slash = path.rfind("/")
    if slash <= 0:
        return "/"
    return path[: slash + 1]


def _unique(items: tuple[str, ...]) -> tuple[str, ...]:
    seen: list[str] = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return tuple(seen)

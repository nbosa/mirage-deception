#!/usr/bin/python3
"""Live realism probe against a local Mirage instance (stdlib only).

Hits 127.0.0.1:8741 (HTTP) and 127.0.0.1:8742 (TCP shell) and prints
PASS/FAIL for each check. Nothing here is an exploit; it only verifies
that the defensive honeypot no longer leaks the tells in the report.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import os
import random
import re
import socket
import string
import subprocess
import sys
import tempfile

HOST = os.environ.get("MIRAGE_PROBE_HOST", "127.0.0.1")
HTTP_PORT = int(os.environ.get("MIRAGE_PROBE_HTTP_PORT", "8741"))
SHELL_PORT = int(os.environ.get("MIRAGE_PROBE_SHELL_PORT", "8742"))

LURE_PATHS = (
    "/.env",
    "/v1/.env",
    "/secrets",
    "/.aws/credentials",
    "/.git/config",
    "/id_rsa",
    "/api/v1/users/export",
    "/v1/models",
    "/backup/manifest.json",
    "/backup/db.sql.gz",
    "/backup/db.sql.gz.sha256",
    "/backup/",
)

TOKEN_RE = re.compile(
    rb"(?:sk-proj-|sk-ant-|sk-svcacct-|sk_live_|sk_test_|AKIA|ASIA|ghp_|github_pat_|xox[baprs]-|AIza|dbk_|hop_|rtk_|sec_|sk-)[A-Za-z0-9_\-]{8,}"
)
PROMPT_RE = re.compile(rb"(?:^|\n)[\w.-]+@[\w.-]+:[^$\r\n]*\$ $")
KERNEL_RE = re.compile(r"^\d+\.\d+\.\d+-\d+-(generic|amd64)$")
THAI_TELLS = ("ตัวอย่าง", "ทดสอบ", "ไม่จริง", "สมมติ", "จำลอง")
ASCII_TELLS = (".invalid", "411111", "+1-555")
PRINTABLE = set(range(32, 127)) | {9, 10, 13}


class Check:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.failed = 0

    def ok(self, name: str, detail: str = "") -> None:
        suffix = f"  {detail}" if detail else ""
        line = f"PASS  {name}{suffix}"
        self.lines.append(line)
        print(line)

    def fail(self, name: str, detail: str) -> None:
        line = f"FAIL  {name}: {detail}"
        self.lines.append(line)
        self.failed += 1
        print(line)


def _http(method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, list[tuple[str, str]], bytes]:
    conn = http.client.HTTPConnection(HOST, HTTP_PORT, timeout=8)
    try:
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        body = response.read()
        raw = [(k, v) for k, v in response.getheaders()]
        return response.status, raw, body
    finally:
        conn.close()


def _cookie_from(headers: list[tuple[str, str]]) -> str | None:
    for name, value in headers:
        if name.lower() == "set-cookie" and value.lower().startswith("session="):
            return value.split(";", 1)[0].split("=", 1)[1]
    return None


def _header_blob(headers: list[tuple[str, str]]) -> str:
    return "\n".join(f"{k}: {v}" for k, v in headers)


def _until_prompt(sock: socket.socket) -> bytes:
    data = b""
    sock.settimeout(8)
    while not PROMPT_RE.search(data):
        chunk = sock.recv(65536)
        if not chunk:
            break
        data += chunk
    return data


def _mostly_printable(raw: bytes) -> bool:
    if not raw:
        return False
    printable = sum(1 for b in raw if b in PRINTABLE)
    return printable / len(raw) >= 0.85


def _token_bodies(text: bytes) -> list[str]:
    found: list[str] = []
    for match in TOKEN_RE.finditer(text):
        token = match.group().decode("ascii", "replace")
        for prefix in (
            "sk-proj-",
            "sk-svcacct-",
            "sk-ant-",
            "sk_live_",
            "sk_test_",
            "github_pat_",
            "ghp_",
            "AKIA",
            "ASIA",
            "AIza",
            "dbk_",
            "hop_",
            "rtk_",
            "sec_",
            "sk-",
        ):
            if token.startswith(prefix):
                found.append(token[len(prefix) :])
                break
        else:
            found.append(token)
    return found


def _decodes_to_pipe(body: str) -> str | None:
    candidates = [body, body + "=", body + "==", body + "==="]
    # base32 wants uppercase and padding to a multiple of 8.
    b32 = body.upper()
    while len(b32) % 8:
        b32 += "="
    candidates.append(b32)
    decoders = (
        ("b64", lambda s: base64.b64decode(s, validate=False)),
        ("b64url", lambda s: base64.urlsafe_b64decode(s)),
        ("b32", lambda s: base64.b32decode(s, casefold=True)),
    )
    for label, decoder in decoders:
        for candidate in candidates:
            try:
                raw = decoder(candidate)
            except Exception:
                continue
            if _mostly_printable(raw) and b"|" in raw:
                preview = raw.decode("utf-8", "replace")[:80]
                return f"{label} -> {preview!r}"
    return None


def _extract_openai_key(text: str) -> str | None:
    for line in text.splitlines():
        if "OPENAI_API_KEY=" in line:
            return line.split("=", 1)[1].strip()
    match = re.search(r"sk-proj-[A-Za-z0-9_\-]{20,}", text)
    return match.group(0) if match else None


def check_no_mirage(report: Check, cookie: str) -> None:
    headers = {"Cookie": f"session={cookie}"}
    leaks: list[str] = []
    for path in LURE_PATHS:
        status, resp_headers, body = _http("GET", path, headers)
        blob = _header_blob(resp_headers)
        set_cookie = "\n".join(v for k, v in resp_headers if k.lower() == "set-cookie")
        body_text = body.decode("utf-8", "replace")
        haystacks = (("headers", blob), ("set-cookie", set_cookie), ("body", body_text))
        for where, text in haystacks:
            if "mirage" in text.lower():
                leaks.append(f"{path} {where} status={status}")
    if leaks:
        report.fail("no_mirage_in_lure_responses", "; ".join(leaks))
    else:
        report.ok("no_mirage_in_lure_responses", f"{len(LURE_PATHS)} paths")


def check_tokens_opaque(report: Check, cookie: str) -> None:
    headers = {"Cookie": f"session={cookie}"}
    blobs: list[bytes] = []
    for path in ("/.env", "/v1/.env", "/.aws/credentials", "/secrets", "/api/v1/users/export"):
        _status, _headers, body = _http("GET", path, headers)
        blobs.append(body)
    leaks: list[str] = []
    seen: set[str] = set()
    for blob in blobs:
        for body in _token_bodies(blob):
            if body in seen:
                continue
            seen.add(body)
            hit = _decodes_to_pipe(body)
            if hit:
                leaks.append(hit)
    if not seen:
        report.fail("canary_tokens_opaque", "no tokens found in lure bodies")
    elif leaks:
        report.fail("canary_tokens_opaque", "; ".join(leaks[:5]))
    else:
        report.ok("canary_tokens_opaque", f"{len(seen)} token bodies")


def check_session_stability(report: Check) -> None:
    status, headers, first = _http("GET", "/.env")
    cookie = _cookie_from(headers)
    if status != 200 or not cookie:
        report.fail("session_cookie_stable_env", f"status={status} cookie={cookie!r}")
        return
    _, _, second = _http("GET", "/.env", {"Cookie": f"session={cookie}"})
    _, new_headers, other = _http("GET", "/.env")
    new_cookie = _cookie_from(new_headers)
    same = first == second
    different = first != other and cookie != new_cookie
    if same and different and new_cookie:
        report.ok("session_cookie_stable_env", f"cookie={cookie}")
    else:
        report.fail(
            "session_cookie_stable_env",
            f"same={same} different_body={first != other} new_cookie={new_cookie!r}",
        )


def check_random_404s(report: Check, cookie: str) -> None:
    rng = random.Random(20261205)
    headers = {"Cookie": f"session={cookie}"}
    seen_status: set[int] = set()
    seen_type: set[str] = set()
    problems: list[str] = []
    for _ in range(50):
        name = "".join(rng.choice(string.ascii_lowercase) for _ in range(12))
        path = f"/probe-{name}"
        status, resp_headers, body = _http("GET", path, headers)
        ctype = dict((k.lower(), v) for k, v in resp_headers).get("content-type", "")
        seen_status.add(status)
        seen_type.add(ctype)
        text = body.decode("utf-8", "replace")
        if status != 404:
            problems.append(f"{path} status={status}")
        if b"note=internal" in body:
            problems.append(f"{path} has note=internal")
        if "mirage" in text.lower():
            problems.append(f"{path} body mentions mirage")
    consistent = seen_status == {404} and len(seen_type) == 1
    if problems or not consistent:
        report.fail(
            "random_paths_consistent_404",
            f"status={seen_status} types={seen_type} issues={problems[:5]}",
        )
    else:
        report.ok("random_paths_consistent_404", f"50 paths, type={next(iter(seen_type))}")


def check_dump_sha256(report: Check, cookie: str) -> None:
    headers = {"Cookie": f"session={cookie}"}
    dump_status, _h, dump = _http("GET", "/backup/db.sql.gz", headers)
    dig_status, _h2, digest = _http("GET", "/backup/db.sql.gz.sha256", headers)
    if dump_status != 200 or dig_status != 200:
        report.fail("backup_dump_sha256_matches", f"dump={dump_status} digest={dig_status}")
        return
    try:
        hexdigest, name = digest.decode("ascii").split()
    except ValueError:
        report.fail("backup_dump_sha256_matches", f"bad digest body: {digest[:80]!r}")
        return
    actual = hashlib.sha256(dump).hexdigest()
    if hexdigest == actual and name == "db.sql.gz":
        report.ok("backup_dump_sha256_matches", hexdigest)
    else:
        report.fail(
            "backup_dump_sha256_matches",
            f"file={hexdigest} actual={actual} name={name!r}",
        )


def check_id_rsa(report: Check, cookie: str) -> None:
    headers = {"Cookie": f"session={cookie}"}
    status, _h, body = _http("GET", "/id_rsa", headers)
    if status != 200 or b"BEGIN OPENSSH PRIVATE KEY" not in body:
        # Fall back to the conventional path if /id_rsa is empty, but still fail the check.
        alt_status, _h2, alt = _http("GET", "/.ssh/id_rsa", headers)
        report.fail(
            "id_rsa_accepted_by_ssh_keygen",
            f"/id_rsa status={status} len={len(body)} /.ssh/id_rsa status={alt_status}",
        )
        return
    with tempfile.NamedTemporaryFile(prefix="mirage-id-rsa-", delete=False) as handle:
        handle.write(body)
        path = handle.name
    try:
        os.chmod(path, 0o600)
        result = subprocess.run(
            ["ssh-keygen", "-l", "-f", path],
            check=False,
            capture_output=True,
            text=True,
        )
    finally:
        os.unlink(path)
    if result.returncode == 0:
        report.ok("id_rsa_accepted_by_ssh_keygen", result.stdout.strip())
    else:
        report.fail("id_rsa_accepted_by_ssh_keygen", result.stderr.strip() or "ssh-keygen failed")


def check_shell(report: Check) -> None:
    sock_a = socket.create_connection((HOST, SHELL_PORT), timeout=8)
    sock_b = socket.create_connection((HOST, SHELL_PORT), timeout=8)
    try:
        _until_prompt(sock_a)
        _until_prompt(sock_b)

        sock_a.sendall(b"echo CONN_A_ONLY > /tmp/conn_a.txt\n")
        _until_prompt(sock_a)
        sock_a.sendall(b"export CONN_TAG=only_a\n")
        _until_prompt(sock_a)
        sock_a.sendall(b"cat /opt/mlops/.env\n")
        env_a = _until_prompt(sock_a)
        sock_a.sendall(b"history\n")
        hist_a = _until_prompt(sock_a)

        sock_b.sendall(b"cat /tmp/conn_a.txt\n")
        missing = _until_prompt(sock_b)
        sock_b.sendall(b"echo $CONN_TAG\n")
        tag_b = _until_prompt(sock_b)
        sock_b.sendall(b"cat /opt/mlops/.env\n")
        env_b = _until_prompt(sock_b)
        sock_b.sendall(b"history\n")
        hist_b = _until_prompt(sock_b)

        sock_b.sendall(b"cat /admin/models\n")
        models = _until_prompt(sock_b)
        sock_b.sendall(b"uname -r\n")
        uname = _until_prompt(sock_b)
    finally:
        sock_a.close()
        sock_b.close()

    key_a = _extract_openai_key(env_a.decode("utf-8", "replace"))
    key_b = _extract_openai_key(env_b.decode("utf-8", "replace"))
    hist_b_text = hist_b.decode("utf-8", "replace")
    isolated = (
        b"CONN_A_ONLY" not in missing
        and b"No such file or directory" in missing
        and b"only_a" not in tag_b
        and "CONN_A_ONLY" not in hist_b_text
        and "export CONN_TAG" not in hist_b_text
        and key_a
        and key_b
        and key_a != key_b
    )
    if isolated:
        report.ok(
            "shell_concurrent_history_and_token_sids_isolated",
            "history isolated, keys differ",
        )
    else:
        report.fail(
            "shell_concurrent_history_and_token_sids_isolated",
            f"missing={missing!r} tag={tag_b!r} keys_differ={key_a != key_b} "
            f"hist_leaked={'CONN_A_ONLY' in hist_b_text}",
        )

    models_text = models.decode("utf-8", "replace")
    looks_json = models_text.lstrip().startswith(("{", "[")) or '"object"' in models_text or '"data"' in models_text
    if b"No such file or directory" in models and not looks_json:
        report.ok("shell_cat_admin_models_not_http_json")
    else:
        report.fail("shell_cat_admin_models_not_http_json", models_text[:200].replace("\n", "\\n"))

    # uname output is "kernel\\nuser@host:...$ "
    kernel = ""
    for line in uname.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if line and not line.endswith("$") and " " not in line:
            kernel = line
            break
    if kernel and KERNEL_RE.fullmatch(kernel):
        report.ok("shell_uname_r_plausible", kernel)
    else:
        report.fail("shell_uname_r_plausible", repr(uname[:200]))


def check_pii(report: Check, cookie: str) -> None:
    status, _h, body = _http("GET", "/api/v1/users/export", {"Cookie": f"session={cookie}"})
    if status != 200:
        report.fail("pii_export_no_placeholder_tells", f"status={status}")
        return
    text = body.decode("utf-8", "replace")
    hits = [tell for tell in THAI_TELLS if tell in text]
    hits += [tell for tell in ASCII_TELLS if tell in text]
    if hits:
        report.fail("pii_export_no_placeholder_tells", ", ".join(hits))
    else:
        report.ok("pii_export_no_placeholder_tells")


def main() -> int:
    # Mint a session cookie we reuse for the HTTP checks that need stability.
    status, headers, _body = _http("GET", "/health")
    cookie = _cookie_from(headers)
    if status != 200 or not cookie:
        print(f"FAIL  instance_reachable: health status={status} cookie={cookie!r}", file=sys.stderr)
        return 2

    report = Check()
    check_no_mirage(report, cookie)
    check_tokens_opaque(report, cookie)
    check_session_stability(report)
    check_random_404s(report, cookie)
    check_dump_sha256(report, cookie)
    check_id_rsa(report, cookie)
    check_shell(report)
    check_pii(report, cookie)

    total = len(report.lines)
    print(f"SUMMARY  {total - report.failed}/{total} passed, {report.failed} failed")
    return 1 if report.failed else 0


if __name__ == "__main__":
    sys.exit(main())

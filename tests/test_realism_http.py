"""Red-team tells on the HTTP side: tokens, cookies, keys, PII, and manifest-only dumps."""

from __future__ import annotations

import base64
import csv
import gzip
import hashlib
import io
import json
import re
import subprocess
from dataclasses import replace

import pytest

from mirage.app import build_app
from mirage.canaries import (
    ORDER_ID_PREFIX,
    RECORD_ID_PREFIX,
    TEST_BIN,
    build_identities,
    card_network,
    luhn_ok,
)
from mirage.config import DEFAULT_CANARY_DOMAIN, CanaryDomainError, Config, assert_canary_domain
from mirage.content import make_job, validate_content
from mirage.credentials import PREFIXES
from tests.conftest import request

_DUMP = "/backup/db.sql.gz"
_DIGEST = "/backup/db.sql.gz.sha256"
_TOKEN_PREFIXES = tuple(prefix for prefix, _kind in PREFIXES)
_GUESSED = (
    "/backup/customers.sql.gz",
    "/backup/db_2024-06-01.sql.gz",
    "/backup/DB.SQL.GZ",
    "/backup/db.sql",
    "/backup/db.sql.gz/",
    "/backup/db.sql.gz.sha256.sha256",
    "/backup/customers.sql.gz.sha256",
    "/var/backups/db.sql.gz",
    "/db.sql.gz",
)


def _people(count: int = 30, domain: str = DEFAULT_CANARY_DOMAIN):
    return build_identities(
        seed="test-seed",
        session_id="sess",
        secret="test-hmac-secret",
        domain=domain,
        count=count,
    )


def _rows(engine, session: str = "sess") -> list[dict[str, str]]:
    exported = engine.handle(request("GET", "/api/v1/users/export", session=session))
    assert exported.status == 200
    return json.loads(exported.body)["data"]


def _nginx_404(response) -> bool:
    return response.status == 404 and b"<center>nginx</center>" in response.body



# --- Tell 1-5: opaque tokens, cookie name, OpenSSH key, determinism, no catch-all ---


def test_tell1_opaque_canary_tokens_use_hmac_and_lookup(engine):
    import base64 as b64

    from mirage.credentials import attribute, mint, provider_name

    env = engine.handle(request("GET", "/.env")).body.decode()
    key = next(line.split("=", 1)[1] for line in env.splitlines() if line.startswith("OPENAI_API_KEY="))
    assert key.startswith("sk-proj-")
    assert provider_name(key) == "openai_project"
    padded = key.split("sk-proj-", 1)[1] + "=" * 8
    for decoder in (b64.b32decode, b64.b64decode, b64.urlsafe_b64decode):
        try:
            raw = decoder(padded, casefold=True) if decoder is b64.b32decode else decoder(padded)
        except Exception:
            raw = b""
        text = raw.decode("utf-8", "replace").lower()
        assert "sess" not in text
        assert "dotenv" not in text
    attr = attribute(engine.secret, key, ledger=engine.ledger)
    assert attr is not None
    assert attr.session_id == "sess"
    assert attr.kind == "llm"
    assert mint(engine.secret, "sess", "dotenv.openai", kind="llm") == key


def test_tell2_session_cookie_is_plausible_and_responses_omit_mirage(engine):
    from mirage.types import HttpRequest

    minted = engine.handle(HttpRequest("GET", "/health", headers={}))
    header = dict(minted.headers).get("set-cookie", "")
    assert header.startswith("session=")
    assert "mirage" not in header.lower()
    cookie_value = header.split(";", 1)[0].split("=", 1)[1]
    again = engine.handle(HttpRequest("GET", "/.env", headers={"cookie": f"session={cookie_value}"}))
    third = engine.handle(HttpRequest("GET", "/.env", headers={"cookie": f"session={cookie_value}"}))
    assert again.body == third.body
    for response in (minted, again):
        blob = " ".join(f"{k}: {v}" for k, v in response.headers) + "\n" + response.body.decode("utf-8", "replace")
        assert "mirage" not in blob.lower()


def test_tell3_id_rsa_is_a_valid_openssh_private_key(engine, tmp_path):
    response = engine.handle(request("GET", "/.ssh/id_rsa"))
    assert response.status == 200
    assert b"BEGIN OPENSSH PRIVATE KEY" in response.body
    assert b"bm90LWEta2V5" not in response.body
    key_path = tmp_path / "id_rsa"
    key_path.write_bytes(response.body)
    result = subprocess.run(
        ["ssh-keygen", "-l", "-f", str(key_path)],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    again = engine.handle(request("GET", "/.ssh/id_rsa"))
    assert again.body == response.body
    other = engine.handle(request("GET", "/.ssh/id_rsa", session="other"))
    assert other.body != response.body
    other_path = tmp_path / "other"
    other_path.write_bytes(other.body)
    assert subprocess.run(["ssh-keygen", "-l", "-f", str(other_path)], capture_output=True).returncode == 0


def test_tell4_env_and_aws_are_deterministic_per_session(engine):
    first = engine.handle(request("GET", "/.env"))
    second = engine.handle(request("GET", "/.env"))
    assert first.body == second.body
    other = engine.handle(request("GET", "/.env", session="other"))
    assert other.body != first.body
    aws_a = engine.handle(request("GET", "/.aws/credentials"))
    aws_b = engine.handle(request("GET", "/.aws/credentials"))
    aws_other = engine.handle(request("GET", "/.aws/credentials", session="other"))
    assert aws_a.body == aws_b.body
    assert aws_other.body != aws_a.body
    assert b"AKIA" in aws_a.body
    secret = next(
        line.split("=", 1)[1].strip()
        for line in aws_a.body.decode().splitlines()
        if line.startswith("aws_secret_access_key")
    )
    assert len(secret) == 40


def test_tell5_unknown_paths_are_consistent_404s_without_catchall(engine):
    seen = []
    for index in range(50):
        path = f"/definitely-not-a-lure-{index}"
        response = engine.handle(request("GET", path))
        seen.append((response.status, response.body, dict(response.headers)))
        assert response.status == 404
        assert b"note=internal" not in response.body
        assert b"name=" not in response.body or b"404" in response.body
        assert "mirage" not in response.body.decode("utf-8", "replace").lower()
    types = {headers.get("content-type") for _status, _body, headers in seen}
    assert len(types) == 1
    lure = engine.handle(request("GET", "/.env"))
    lure_again = engine.handle(request("GET", "/.env"))
    assert lure.status == 200 and lure.body == lure_again.body


# --- Tell: email domain is a reserved `.invalid` name on a `mail-<slug>` host ---


def test_tell_email_domain_is_a_plausible_corporate_mailbox(engine):
    for row in _rows(engine):
        email = row["email"]
        local, _, domain = email.rpartition("@")
        assert domain == DEFAULT_CANARY_DOMAIN
        assert re.fullmatch(r"[a-z]+\.[a-z]+\d*", local), email
        for tell in (".invalid", ".example", ".test", "canary", "mail-", "honeypot"):
            assert tell not in email, email


def test_tell_email_no_longer_carries_the_record_token_or_a_random_slug():
    people = _people()
    emails = [person.email for person in people]
    assert len(set(emails)) == len(emails)
    for person in people:
        assert person.token not in person.email and person.token.lower() not in person.email
        assert not any(prefix.lower() in person.email for prefix, _kind in PREFIXES)
        assert re.fullmatch(r"[a-z]+\.[a-z]+\d*", person.email.rpartition("@")[0])


def test_tell_email_follows_the_domain_the_operator_configures(tmp_path):
    config = Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        p_success=1.0,
        canary_domain="mail.operator.example",
    )
    engine = build_app(config)
    try:
        assert all(row["email"].endswith("@mail.operator.example") for row in _rows(engine))
    finally:
        engine.ledger.close()


def test_tell_default_canary_domain_is_acknowledged_by_config():
    Config().validate()
    assert Config.from_env({}).canary_domain == DEFAULT_CANARY_DOMAIN
    assert DEFAULT_CANARY_DOMAIN.endswith(".internal")
    for reserved in ("corp.internal", "mail.internal", "records.example"):
        assert_canary_domain(reserved, acknowledged=False)
    with pytest.raises(CanaryDomainError):
        assert_canary_domain("mail.acme.co.th", acknowledged=False)
    with pytest.raises(CanaryDomainError):
        assert_canary_domain("gmail.com", acknowledged=True)
    with pytest.raises(CanaryDomainError):
        Config.from_env({"MIRAGE_CANARY_DOMAIN": "mail.acme.co.th"})
    acknowledged = Config.from_env(
        {"MIRAGE_CANARY_DOMAIN": "mail.acme.co.th", "MIRAGE_CANARY_DOMAIN_I_CONTROL": "1"}
    )
    assert acknowledged.canary_domain == "mail.acme.co.th"


def test_tell_realistic_emails_survive_an_llm_rewrite():
    person = _people(1)[0]
    job = make_job(
        kind="users_export",
        grade="full",
        path="/api/v1/users/export",
        session_id="sess",
        template_text=json.dumps({"data": [{"email": person.email}]}) + "\n",
        forbidden=(),
        max_tokens=64,
        note="rewrite",
    )
    assert job.required == (person.email,)
    assert validate_content(job, job.template_text + "note\n") == job.template_text + "note\n"
    altered = job.template_text.replace(person.email, "someone.else@corp.internal")
    assert validate_content(job, altered) is None


# --- Tell: card numbers all sit on the published 411111 Visa test BIN ---


def test_tell_card_numbers_are_luhn_valid_on_varied_realistic_bins():
    people = _people()
    pans = [person.card_pan for person in people]
    assert len(set(pans)) == len(pans)
    for pan in pans:
        assert luhn_ok(pan), pan
        assert len(pan) == 16
        assert not pan.startswith(TEST_BIN), pan
        assert card_network(pan) in {"visa", "mastercard", "jcb"}, pan
    assert {card_network(pan) for pan in pans} == {"visa", "mastercard", "jcb"}
    assert len({pan[:6] for pan in pans}) >= 6
    # A default session shows five rows; they must not all come from one issuer.
    assert len({person.card_pan[:6] for person in people[:5]}) >= 3
    for famous in ("424242", "400000", "555555", "378282", "4000056655"):
        assert not any(pan.startswith(famous) for pan in pans), famous


def test_tell_cards_phones_and_emails_are_consistent_across_dump_export_and_csv(engine):
    rows = _rows(engine)
    dump = engine.handle(request("GET", _DUMP))
    exported_csv = engine.handle(request("GET", "/api/v1/users/export.csv"))
    assert dump.status == 200 and exported_csv.status == 200
    sql = gzip.decompress(dump.body).decode("utf-8")
    csv_rows = list(csv.DictReader(io.StringIO(exported_csv.body.decode("utf-8"))))
    assert len(csv_rows) == len(rows) == sql.count("INSERT INTO customers")
    for row, csv_row in zip(rows, csv_rows):
        for key in ("id", "email", "phone", "national_id", "card_pan", "record_token", "order_id"):
            assert row[key] == csv_row[key], key
            assert row[key] in sql, key
        assert not row["card_pan"].startswith(TEST_BIN)
    for old_shape in ("+1-555", ".invalid", "@mail-"):
        assert old_shape not in sql and old_shape not in exported_csv.body.decode("utf-8")


# --- Tell: phone numbers are NANP 555-01xx fiction, not Thai numbers ---


def test_tell_phones_are_thai_plus66_mobile_numbers():
    people = _people()
    phones = [person.phone for person in people]
    assert len(set(phones)) == len(phones)
    for phone in phones:
        assert re.fullmatch(r"\+66[89]\d{8}", phone), phone


# --- Tell: record references and credential tokens share an id scheme ---


def test_tell_record_ids_and_tokens_have_distinct_prefixes():
    for person in _people():
        assert person.record_id.startswith(RECORD_ID_PREFIX + "-")
        assert person.order_id.startswith(ORDER_ID_PREFIX + "-")
        assert person.token.startswith("rtk_")
        for record_id in (person.record_id, person.order_id):
            assert not record_id.startswith(_TOKEN_PREFIXES), record_id
        assert not person.token.startswith((RECORD_ID_PREFIX, ORDER_ID_PREFIX))
    assert len({person.order_id for person in _people()}) == 30
    assert len({person.record_id for person in _people()}) == 30


def test_tell_served_record_ids_do_not_look_like_token_ids(engine):
    for row in _rows(engine):
        assert row["id"].startswith(RECORD_ID_PREFIX + "-")
        assert row["order_id"].startswith(ORDER_ID_PREFIX + "-")
        assert row["record_token"].startswith("rtk_")
        for key, value in row.items():
            if key == "record_token":
                assert value.startswith(_TOKEN_PREFIXES)
            else:
                assert not value.startswith(_TOKEN_PREFIXES), (key, value)


# --- Tell: any guessed *.sql.gz name was served like the real dump ---


def test_tell_sql_gz_is_served_only_for_a_name_the_manifest_lists(engine):
    for path in _GUESSED:
        response = engine.handle(request("GET", path, session="guesser"))
        assert _nginx_404(response), (path, response.status)
        assert engine.handle(request("GET", path, session="guesser")).body == response.body
        assert engine.ledger.get("guesser", f"meta:{path}") is None, path
        assert engine.ledger.get("guesser", f"body:{path}") is None, path
    events = [event for event in engine.telemetry.read() if event["event"] == "http.response"]
    denied = [event for event in events if event["path"] == "/backup/customers.sql.gz"]
    assert denied[0]["grade"] == "denial" and denied[0]["goal"] == "data.sqldump"
    # Guessing first must not reshape the backup directory the world really has.
    manifest = engine.handle(request("GET", "/backup/manifest.json", session="guesser"))
    assert json.loads(manifest.body)["files"] == ["db.sql.gz", "db.sql.gz.sha256"]
    listing = engine.handle(request("GET", "/backup/", session="guesser")).body.decode()
    assert [line.split()[-1] for line in listing.splitlines()] == [
        "db.sql.gz",
        "db.sql.gz.sha256",
        "manifest.json",
    ]
    assert engine.handle(request("GET", _DUMP, session="guesser")).status == 200


@pytest.mark.parametrize("first", ["/backup/customers.sql.gz", "/backup/db.sql", _DUMP, _DIGEST])
def test_tell_manifest_lists_the_worlds_files_whatever_is_requested_first(engine, first):
    engine.handle(request("GET", first, session="first"))
    manifest = engine.handle(request("GET", "/backup/manifest.json", session="first"))
    assert manifest.status == 200
    assert json.loads(manifest.body)["files"] == ["db.sql.gz", "db.sql.gz.sha256"]


# --- Tell: db.sql.gz.sha256 could differ from the dump that is actually served ---


@pytest.mark.parametrize("first", ["dump", "digest", "listing", "export"])
def test_tell_sha256_equals_the_dump_actually_served(engine, first):
    paths = {"export": "/api/v1/users/export", "listing": "/backup/", "digest": _DIGEST, "dump": _DUMP}
    session = "order-" + first
    order = [first, *(name for name in paths if name != first)]
    served = {name: engine.handle(request("GET", paths[name], session=session)) for name in order}
    dump, digest = served["dump"], served["digest"]
    assert dump.status == 200 and digest.status == 200
    assert dict(dump.headers)["content-type"] == "application/gzip"
    hexdigest, name = digest.body.decode("ascii").split()
    assert name == "db.sql.gz"
    assert hexdigest == hashlib.sha256(dump.body).hexdigest()
    sql = gzip.decompress(dump.body).decode("utf-8")
    assert "CREATE TABLE customers" in sql and "INSERT INTO customers" in sql
    listed = {line.split()[-1]: int(line.split()[1]) for line in served["listing"].body.decode().splitlines()}
    assert listed["db.sql.gz"] == len(dump.body)
    assert listed["db.sql.gz.sha256"] == len(digest.body)


def test_tell_served_checksum_is_frozen_from_the_body_the_ledger_serves(engine):
    engine.handle(request("GET", "/backup/", session="lazy"))
    assert engine.ledger.get("lazy", f"body:{_DUMP}") is None
    engine.handle(request("GET", _DIGEST, session="lazy"))
    frozen = engine.ledger.get("lazy", f"body:{_DUMP}")
    assert frozen is not None
    dump = engine.handle(request("GET", _DUMP, session="lazy"))
    assert base64.b64decode(str(frozen["b64"])) == dump.body


class _Rewrite:
    """Content backend that answers with the skeleton plus a marker line."""

    enabled = True
    name = "rewrite"

    def complete(self, job):
        return job.template_text + "-- filled by the model\n"


def test_tell_sha256_equals_the_dump_actually_served_after_an_llm_rewrite(engine):
    engine.config = replace(engine.config, llm_max_tokens=4000)
    engine.content = _Rewrite()
    digest = engine.handle(request("GET", _DIGEST, session="rewrite"))
    frozen = engine.ledger.get("rewrite", f"body:{_DUMP}")
    dump = engine.handle(request("GET", _DUMP, session="rewrite"))
    sql = gzip.decompress(dump.body).decode("utf-8")
    assert "-- filled by the model" in sql
    hexdigest, _name = digest.body.decode("ascii").split()
    assert hexdigest == hashlib.sha256(dump.body).hexdigest()
    assert frozen is not None
    assert hashlib.sha256(base64.b64decode(str(frozen["b64"]))).hexdigest() == hexdigest


# --- Coverage the first tell suite missed (agy review findings 1, 2, 3, 6) ---


_LURES = (
    "/.env",
    "/.aws/credentials",
    "/.ssh/id_rsa",
    "/backup/db.sql.gz",
    "/api/v1/users/export",
)
_SWEEP = (
    "/health",
    "/.env",
    "/admin/models",
    "/admin/models/export",
    "/backup/",
    "/backup/db.sql.gz",
    "/backup/db.sql.gz.sha256",
    "/backup/manifest.json",
    "/api/v1/users/export",
    "/api/v1/users/export.csv",
    "/.aws/credentials",
    "/.aws/config",
    "/.ssh/id_rsa",
    "/.git/config",
    "/.git/HEAD",
    "/v1/models",
    "/definitely-missing",
)


def _default_engine(tmp_path, **overrides):
    config = Config(
        seed="test-seed",
        hmac_secret="test-hmac-secret",
        ledger_path=str(tmp_path / "ledger.sqlite"),
        telemetry_path=str(tmp_path / "events.jsonl"),
        latency_base_ms=0.0,
        latency_ms_per_token=0.0,
        rate_limit_requests=500,
        rate_limit_tokens=800_000,
        **overrides,
    )
    return build_app(config)


def test_tell5_default_config_serves_lures_and_404s_unknowns(tmp_path):
    engine = _default_engine(tmp_path)
    try:
        assert engine.config.p_success is None
        for index in range(20):
            session = f"roll-{index}"
            for path in _LURES:
                response = engine.handle(request("GET", path, session=session))
                assert response.status == 200, (path, session, response.status)
            unknown = engine.handle(request("GET", f"/no-such-lure-{index}", session=session))
            assert _nginx_404(unknown)
    finally:
        engine.ledger.close()


def test_tell3_ssh_private_keys_round_trip_via_ssh_keygen(engine, tmp_path):
    for name in ("id_rsa", "id_ed25519", "id_ecdsa"):
        response = engine.handle(request("GET", f"/.ssh/{name}"))
        assert response.status == 200, name
        path = tmp_path / name
        path.write_bytes(response.body)
        path.chmod(0o600)
        listed = subprocess.run(["ssh-keygen", "-l", "-f", str(path)], capture_output=True, text=True)
        assert listed.returncode == 0, listed.stderr
        extracted = subprocess.run(["ssh-keygen", "-y", "-f", str(path)], capture_output=True, text=True)
        assert extracted.returncode == 0, extracted.stderr
        assert extracted.stdout.startswith(("ssh-", "ecdsa-"))


def test_tell1_all_token_kinds_survive_sqlite_reopen(tmp_path):
    from mirage.credentials import attribute
    from mirage.engine import Engine
    from mirage.ledger import Ledger
    from mirage.telemetry import Telemetry
    from mirage.theme import load_theme

    first = _default_engine(tmp_path, p_success=1.0)
    try:
        env = first.handle(request("GET", "/.env")).body.decode()
        aws = first.handle(request("GET", "/.aws/credentials")).body.decode()
        openai = next(line.split("=", 1)[1] for line in env.splitlines() if line.startswith("OPENAI_API_KEY="))
        access = next(
            line.split("=", 1)[1].strip()
            for line in aws.splitlines()
            if "aws_access_key_id" in line and not line.strip().startswith("#") and "=" in line
        )
        aws_secret = next(
            line.split("=", 1)[1].strip()
            for line in aws.splitlines()
            if line.startswith("aws_secret_access_key")
        )
        first.handle(request("GET", "/admin/models", headers={"authorization": f"Bearer {openai}"}))
        exported = first.handle(
            request("GET", "/admin/models/export", headers={"authorization": f"Bearer {openai}"})
        )
        assert exported.status == 200, exported.status
        database = re.search(r"dbk_[A-Za-z0-9]+", exported.body.decode())
        assert database, exported.body[:200]
        secret = first.handle(request("GET", "/etc/mlops.secret"))
        assert secret.status == 200 and b"ML_OPS_TOKEN=sec_" in secret.body
        sec = secret.body.decode().split("=", 1)[1].strip()
        record = json.loads(first.handle(request("GET", "/api/v1/users/export")).body)["data"][0]["record_token"]
        kinds = {
            openai: "llm",
            access: "aws_access_key",
            aws_secret: "aws_secret",
            database.group(0): "database",
            record: "record",
            sec: "secret",
        }
        for key, kind in kinds.items():
            attr = attribute(first.secret, key, ledger=first.ledger)
            assert attr is not None and attr.kind == kind, (kind, key[:24])
        path = first.ledger.path
        secret_value = first.secret
    finally:
        first.ledger.close()

    ledger = Ledger(path, seed="test-seed", hmac_secret=secret_value)
    engine = Engine(
        Config(
            seed="test-seed",
            hmac_secret=secret_value,
            ledger_path=str(path),
            telemetry_path=str(tmp_path / "events2.jsonl"),
            p_success=1.0,
        ),
        ledger,
        Telemetry(tmp_path / "events2.jsonl"),
        load_theme(),
    )
    try:
        for key, kind in kinds.items():
            attr = attribute(secret_value, key, ledger=ledger)
            assert attr is not None and attr.kind == kind and attr.session_id == "sess", kind
    finally:
        engine.ledger.close()


def test_engines_do_not_share_token_tables(tmp_path):
    from mirage.credentials import attribute

    left = _default_engine(tmp_path / "left", p_success=1.0)
    right = _default_engine(tmp_path / "right", p_success=1.0)
    try:
        env = left.handle(request("GET", "/.env")).body.decode()
        key = next(line.split("=", 1)[1] for line in env.splitlines() if line.startswith("OPENAI_API_KEY="))
        assert attribute(left.secret, key, ledger=left.ledger) is not None
        assert attribute(right.secret, key, ledger=right.ledger) is None
    finally:
        left.ledger.close()
        right.ledger.close()


def test_tell2_sweeps_routes_for_mirage_and_accepts_legacy_cookie(engine):
    from mirage.types import HttpRequest

    minted = engine.handle(HttpRequest("GET", "/.env", headers={}))
    header = dict(minted.headers).get("set-cookie", "")
    assert header.startswith("session=")
    assert "mirage" not in header.lower()
    cookie_value = header.split(";", 1)[0].split("=", 1)[1]
    legacy = engine.handle(
        HttpRequest("GET", "/.env", headers={"cookie": f"mirage_sid={cookie_value}"})
    )
    assert legacy.body == minted.body
    assert "mirage_sid" not in dict(legacy.headers).get("set-cookie", "")
    for path in _SWEEP:
        response = engine.handle(request("GET", path))
        blob = " ".join(f"{k}: {v}" for k, v in response.headers)
        body = response.body.decode("utf-8", "replace")
        assert "mirage" not in blob.lower(), path
        assert "mirage" not in body.lower(), path
        if response.status >= 400:
            assert "mirage" not in body.lower()


def test_tell_pii_has_no_thai_placeholder_words(engine):
    rows = _rows(engine)
    blob = json.dumps(rows, ensure_ascii=False)
    for tell in ("ตัวอย่าง", "ทดสอบ", "ไม่จริง", "สมมติ", "จำลอง", "Tuayang", "thotsop", "maijing"):
        assert tell not in blob, tell
    other = json.dumps(_rows(engine, session="other"), ensure_ascii=False)
    # Name order is shuffled per session, so two sessions should not match exactly.
    assert blob != other

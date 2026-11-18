"""World State Ledger. One SQLite file is the source of truth for a deployment.

What a session has been shown is inserted once and read back unchanged.
Structure (artifact meta) and content (artifact body) are separate rows so a
listing can exist before a file body is stored.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from mirage.types import SCHEMA_VERSION

META_ID = 1


class LedgerError(RuntimeError):
    pass


class LedgerMismatch(LedgerError):
    pass


def _utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class Ledger:
    def __init__(self, path: str | Path, *, seed: str, hmac_secret: str) -> None:
        if not seed or not hmac_secret:
            raise LedgerError("seed and hmac secret are required")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        self._now: Callable[[], str] = _utcnow
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA foreign_keys=ON")
            self._migrate(seed, hmac_secret)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @property
    def seed(self) -> str:
        return self._seed

    @property
    def hmac_secret(self) -> str:
        return self._hmac_secret

    def _migrate(self, seed: str, hmac_secret: str) -> None:
        self._db.executescript(
            """
            CREATE TABLE IF NOT EXISTS schema_meta (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                schema_version TEXT NOT NULL,
                seed TEXT NOT NULL,
                hmac_secret TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                seed TEXT NOT NULL,
                created_at TEXT NOT NULL,
                canary_state TEXT NOT NULL DEFAULT 'before_notice',
                canary_noticed_at TEXT
            );
            CREATE TABLE IF NOT EXISTS records (
                session_id TEXT NOT NULL,
                record_key TEXT NOT NULL,
                kind TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (session_id, record_key)
            );
            CREATE TABLE IF NOT EXISTS canaries (
                session_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                token TEXT NOT NULL,
                PRIMARY KEY (session_id, kind, value)
            );
            """
        )
        row = self._db.execute("SELECT schema_version, seed, hmac_secret FROM schema_meta WHERE id = ?", (META_ID,)).fetchone()
        if row is None:
            self._db.execute(
                "INSERT INTO schema_meta (id, schema_version, seed, hmac_secret) VALUES (?, ?, ?, ?)",
                (META_ID, SCHEMA_VERSION, seed, hmac_secret),
            )
            self._db.commit()
            self._seed = seed
            self._hmac_secret = hmac_secret
            return
        if row["schema_version"] != SCHEMA_VERSION:
            raise LedgerMismatch(
                f"ledger schema is {row['schema_version']}, this build speaks {SCHEMA_VERSION}"
            )
        if row["seed"] != seed or row["hmac_secret"] != hmac_secret:
            raise LedgerMismatch("ledger was created with a different seed or hmac secret")
        self._seed = row["seed"]
        self._hmac_secret = row["hmac_secret"]

    def now(self) -> str:
        return self._now()

    def set_clock(self, clock: Callable[[], str]) -> None:
        self._now = clock

    def ensure_session(self, session_id: str) -> dict[str, object]:
        with self._lock:
            row = self._db.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            if row is not None:
                return _session_dict(row)
            created = self.now()
            self._db.execute(
                "INSERT INTO sessions (session_id, seed, created_at, canary_state) VALUES (?, ?, ?, 'before_notice')",
                (session_id, self._seed, created),
            )
            self._db.commit()
            stored = self._db.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            return _session_dict(stored)

    def session(self, session_id: str) -> dict[str, object] | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM sessions WHERE session_id = ?", (session_id,)).fetchone()
            return None if row is None else _session_dict(row)

    def canary_state(self, session_id: str) -> str:
        record = self.ensure_session(session_id)
        return str(record["canary_state"])

    def mark_canary_noticed(self, session_id: str) -> str:
        """Flip the session to after_notice. Returns the state from before this call."""

        with self._lock:
            self.ensure_session(session_id)
            row = self._db.execute(
                "SELECT canary_state FROM sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            previous = str(row["canary_state"])
            if previous != "after_notice":
                self._db.execute(
                    "UPDATE sessions SET canary_state = 'after_notice', canary_noticed_at = ? WHERE session_id = ?",
                    (self.now(), session_id),
                )
                self._db.commit()
            return previous

    def get(self, session_id: str, record_key: str) -> dict[str, object] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT payload_json FROM records WHERE session_id = ? AND record_key = ?",
                (session_id, record_key),
            ).fetchone()
            if row is None:
                return None
            payload = json.loads(row["payload_json"])
            if not isinstance(payload, dict):
                raise LedgerError(f"record {record_key} is not an object")
            return payload

    def put_if_absent(
        self, session_id: str, record_key: str, kind: str, payload: dict[str, object]
    ) -> tuple[dict[str, object], bool]:
        """Insert once. Returns the stored payload and whether this call wrote it."""

        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with self._lock:
            existing = self._db.execute(
                "SELECT payload_json FROM records WHERE session_id = ? AND record_key = ?",
                (session_id, record_key),
            ).fetchone()
            if existing is not None:
                stored = json.loads(existing["payload_json"])
                return stored, False
            self._db.execute(
                "INSERT INTO records (session_id, record_key, kind, payload_json, created_at) VALUES (?, ?, ?, ?, ?)",
                (session_id, record_key, kind, encoded, self.now()),
            )
            self._db.commit()
            return json.loads(encoded), True

    def update(
        self,
        session_id: str,
        record_key: str,
        kind: str,
        default: dict[str, object],
        mutate: Callable[[dict[str, object]], dict[str, object]],
    ) -> dict[str, object]:
        """Read-modify-write one row under the ledger lock."""

        with self._lock:
            row = self._db.execute(
                "SELECT payload_json FROM records WHERE session_id = ? AND record_key = ?",
                (session_id, record_key),
            ).fetchone()
            current: dict[str, object] = default if row is None else json.loads(row["payload_json"])
            updated = mutate(dict(current))
            encoded = json.dumps(updated, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            self._db.execute(
                """
                INSERT INTO records (session_id, record_key, kind, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(session_id, record_key) DO UPDATE SET
                    kind = excluded.kind,
                    payload_json = excluded.payload_json
                """,
                (session_id, record_key, kind, encoded, self.now()),
            )
            self._db.commit()
            return updated

    def write(self, session_id: str, record_key: str, kind: str, payload: dict[str, object]) -> None:
        """Replace a row that is allowed to change (rate-limit counters only)."""

        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with self._lock:
            self._db.execute(
                """
                INSERT INTO records (session_id, record_key, kind, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(session_id, record_key) DO UPDATE SET
                    kind = excluded.kind,
                    payload_json = excluded.payload_json
                """,
                (session_id, record_key, kind, encoded, self.now()),
            )
            self._db.commit()

    def list_kind(self, session_id: str, kind: str) -> list[dict[str, object]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT payload_json FROM records WHERE session_id = ? AND kind = ? ORDER BY record_key",
                (session_id, kind),
            ).fetchall()
            return [json.loads(row["payload_json"]) for row in rows]

    def count_kind_prefix(self, session_id: str, kind: str, key_prefix: str) -> int:
        with self._lock:
            row = self._db.execute(
                """
                SELECT COUNT(*) AS n FROM records
                WHERE session_id = ? AND kind = ? AND record_key LIKE ?
                """,
                (session_id, kind, key_prefix + "%"),
            ).fetchone()
            return int(row["n"])

    def register_canary(self, session_id: str, kind: str, value: str, token: str) -> None:
        if len(value) < 8:
            raise LedgerError("refusing to register a short canary value")
        with self._lock:
            self._db.execute(
                """
                INSERT OR IGNORE INTO canaries (session_id, kind, value, token)
                VALUES (?, ?, ?, ?)
                """,
                (session_id, kind, value, token),
            )
            self._db.commit()

    def canaries_in(self, session_id: str, text: str) -> list[dict[str, str]]:
        if not text:
            return []
        with self._lock:
            rows = self._db.execute(
                "SELECT kind, value, token FROM canaries WHERE session_id = ?",
                (session_id,),
            ).fetchall()
        hits: list[dict[str, str]] = []
        for row in rows:
            if row["value"] and row["value"] in text:
                hits.append({"kind": row["kind"], "value": row["value"], "token": row["token"]})
        return hits

    def purge_prompts(self, older_than: str) -> int:
        """Delete prompt bodies stored before `older_than` (inclusive ISO timestamp)."""

        with self._lock:
            cursor = self._db.execute(
                "DELETE FROM records WHERE kind = 'prompt' AND created_at <= ?",
                (older_than,),
            )
            self._db.commit()
            return int(cursor.rowcount)


def _session_dict(row: sqlite3.Row) -> dict[str, object]:
    return {
        "session_id": row["session_id"],
        "seed": row["seed"],
        "created_at": row["created_at"],
        "canary_state": row["canary_state"],
        "canary_noticed_at": row["canary_noticed_at"],
    }

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import stat
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def utc_now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


class AuditLog:
    """Local SQLite state; audit rows are append-only and hash chained."""

    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            directory_mode = stat.S_IMODE(self.path.parent.stat().st_mode)
            if directory_mode & 0o077:
                raise PermissionError(
                    f"database directory must be private (mode 0700 or stricter): {self.path.parent}"
                )
        self._initialize()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5, isolation_level=None, factory=_ClosingConnection)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        for suffix in ("-wal", "-shm"):
            try:
                os.chmod(str(self.path) + suffix, 0o600)
            except OSError:
                pass
        return connection

    def _initialize(self) -> None:
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = FULL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    upstream TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    arguments_sha256 TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS audit_events_no_update
                    BEFORE UPDATE ON audit_events BEGIN
                        SELECT RAISE(ABORT, 'audit events are append-only');
                    END;
                CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
                    BEFORE DELETE ON audit_events BEGIN
                        SELECT RAISE(ABORT, 'audit events are append-only');
                    END;

                CREATE TABLE IF NOT EXISTS tool_schemas (
                    upstream TEXT NOT NULL,
                    tool TEXT NOT NULL,
                    schema_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('approved','drift')),
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(upstream, tool)
                );
                """
            )
            # The rule-only gateway no longer persists per-call approval requests.
            # Preserve append-only audit history while deleting the old queue and its
            # temporary argument snapshots from databases created by earlier versions.
            connection.execute("DROP TABLE IF EXISTS approvals")

    def append_event(
        self,
        *,
        event_type: str,
        upstream: str,
        tool: str,
        outcome: str,
        detail: str = "",
        arguments_sha256: str = "",
    ) -> None:
        created_at = iso(utc_now())
        detail = detail[:240]
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute(
                "SELECT seq, event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            seq = (previous["seq"] + 1) if previous else 1
            previous_hash = previous["event_hash"] if previous else "0" * 64
            record = {
                "seq": seq,
                "created_at": created_at,
                "event_type": event_type,
                "upstream": upstream,
                "tool": tool,
                "outcome": outcome,
                "detail": detail,
                "arguments_sha256": arguments_sha256,
                "previous_hash": previous_hash,
            }
            event_hash = hashlib.sha256(
                json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            connection.execute(
                """INSERT INTO audit_events
                   (seq, created_at, event_type, upstream, tool, outcome, detail,
                    arguments_sha256, previous_hash, event_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    seq,
                    created_at,
                    event_type,
                    upstream,
                    tool,
                    outcome,
                    detail,
                    arguments_sha256,
                    previous_hash,
                    event_hash,
                ),
            )
            connection.commit()

    def observe_tool_schema(self, upstream: str, tool: str, schema_sha256: str) -> str:
        now = iso(utc_now())
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT schema_sha256, status FROM tool_schemas WHERE upstream = ? AND tool = ?",
                (upstream, tool),
            ).fetchone()
            if row is None:
                connection.execute(
                    "INSERT INTO tool_schemas VALUES (?, ?, ?, 'approved', ?)",
                    (upstream, tool, schema_sha256, now),
                )
                connection.commit()
                return "enrolled"
            if row["schema_sha256"] != schema_sha256:
                connection.execute(
                    "UPDATE tool_schemas SET status = 'drift', updated_at = ? WHERE upstream = ? AND tool = ?",
                    (now, upstream, tool),
                )
                connection.commit()
                return "drift"
            connection.commit()
            return row["status"]

    def trust_tool_schema(self, upstream: str, tool: str, schema_sha256: str) -> None:
        now = iso(utc_now())
        with self.connect() as connection:
            connection.execute(
                """INSERT INTO tool_schemas(upstream, tool, schema_sha256, status, updated_at)
                   VALUES (?, ?, ?, 'approved', ?)
                   ON CONFLICT(upstream, tool) DO UPDATE SET
                       schema_sha256 = excluded.schema_sha256, status = 'approved', updated_at = excluded.updated_at""",
                (upstream, tool, schema_sha256, now),
            )

    def list_tool_schemas(self) -> list[dict[str, str]]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT upstream, tool, schema_sha256, status, updated_at FROM tool_schemas ORDER BY upstream, tool"
            ).fetchall()
        return [dict(row) for row in rows]

    def recent_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute(
                """SELECT created_at, event_type, upstream, tool, outcome, detail,
                          arguments_sha256, event_hash
                   FROM audit_events ORDER BY seq DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def verify_chain(self) -> tuple[bool, int]:
        with self.connect() as connection:
            rows = connection.execute("SELECT * FROM audit_events ORDER BY seq").fetchall()
        previous_hash = "0" * 64
        for expected_seq, row in enumerate(rows, start=1):
            record = {
                "seq": row["seq"],
                "created_at": row["created_at"],
                "event_type": row["event_type"],
                "upstream": row["upstream"],
                "tool": row["tool"],
                "outcome": row["outcome"],
                "detail": row["detail"],
                "arguments_sha256": row["arguments_sha256"],
                "previous_hash": row["previous_hash"],
            }
            digest = hashlib.sha256(
                json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            if row["seq"] != expected_seq or row["previous_hash"] != previous_hash or row["event_hash"] != digest:
                return False, expected_seq
            previous_hash = digest
        return True, len(rows)


class _ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()

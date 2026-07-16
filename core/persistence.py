"""SQLite persistence and CSV export for the operation audit trail."""

from __future__ import annotations

import csv
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator

DEFAULT_DATABASE = Path(__file__).resolve().parent.parent / "data" / "history.db"
VALID_ACTIONS = {"Encode", "Decode"}
VALID_STATUSES = {"Success", "Failed"}


@dataclass(frozen=True, slots=True)
class OperationRecord:
    """One immutable row from the operation history."""

    id: int
    timestamp: str
    action_type: str
    image_path: str
    output_path: str
    status: str
    message_bytes: int
    encrypted: bool
    duration_ms: float
    detail: str


class DatabaseManager:
    """Manage a thread-safe, parameterised SQLite operation log."""

    _MIGRATION_COLUMNS = {
        "output_path": "TEXT NOT NULL DEFAULT ''",
        "message_bytes": "INTEGER NOT NULL DEFAULT 0",
        "encrypted": "INTEGER NOT NULL DEFAULT 0",
        "duration_ms": "REAL NOT NULL DEFAULT 0",
        "detail": "TEXT NOT NULL DEFAULT ''",
    }

    def __init__(self, db_path: str | Path = DEFAULT_DATABASE) -> None:
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db_path, timeout=5)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def _init_db(self) -> None:
        """Create the schema and migrate databases made by version 1."""
        with self._connection() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS operations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    image_path TEXT NOT NULL,
                    output_path TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    message_bytes INTEGER NOT NULL DEFAULT 0,
                    encrypted INTEGER NOT NULL DEFAULT 0,
                    duration_ms REAL NOT NULL DEFAULT 0,
                    detail TEXT NOT NULL DEFAULT ''
                )
                """
            )
            existing = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(operations)")
            }
            for name, definition in self._MIGRATION_COLUMNS.items():
                if name not in existing:
                    connection.execute(
                        f"ALTER TABLE operations ADD COLUMN {name} {definition}"
                    )

            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_operations_timestamp
                ON operations(timestamp DESC)
                """
            )

    def log_operation(
        self,
        action_type: str,
        image_path: str,
        status: str = "Success",
        *,
        output_path: str = "",
        message_bytes: int = 0,
        encrypted: bool = False,
        duration_ms: float = 0,
        detail: str = "",
    ) -> int:
        """Insert one validated, parameterised audit record and return its ID."""
        if action_type not in VALID_ACTIONS:
            raise ValueError(f"Unsupported action type: {action_type}")
        if status not in VALID_STATUSES:
            raise ValueError(f"Unsupported operation status: {status}")
        if message_bytes < 0 or duration_ms < 0:
            raise ValueError("Byte counts and durations cannot be negative.")

        timestamp = datetime.now().astimezone().isoformat(sep=" ", timespec="seconds")
        with self._connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO operations (
                    timestamp, action_type, image_path, output_path, status,
                    message_bytes, encrypted, duration_ms, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    action_type,
                    image_path,
                    output_path,
                    status,
                    message_bytes,
                    int(encrypted),
                    round(duration_ms, 2),
                    detail,
                ),
            )
            return int(cursor.lastrowid)

    def get_history(
        self,
        *,
        limit: int | None = 500,
        query: str = "",
        action: str = "All",
        status: str = "All",
    ) -> list[OperationRecord]:
        """Return filtered records, newest first."""
        if limit is not None and limit <= 0:
            raise ValueError("History limit must be positive or None.")
        if action != "All" and action not in VALID_ACTIONS:
            raise ValueError(f"Unsupported action filter: {action}")
        if status != "All" and status not in VALID_STATUSES:
            raise ValueError(f"Unsupported status filter: {status}")

        conditions: list[str] = []
        parameters: list[object] = []
        if query.strip():
            pattern = f"%{query.strip()}%"
            conditions.append(
                "(image_path LIKE ? OR output_path LIKE ? OR detail LIKE ?)"
            )
            parameters.extend((pattern, pattern, pattern))
        if action != "All":
            conditions.append("action_type = ?")
            parameters.append(action)
        if status != "All":
            conditions.append("status = ?")
            parameters.append(status)

        statement = "SELECT * FROM operations"
        if conditions:
            statement += " WHERE " + " AND ".join(conditions)
        statement += " ORDER BY timestamp DESC, id DESC"
        if limit is not None:
            statement += " LIMIT ?"
            parameters.append(limit)

        with self._connection() as connection:
            rows = connection.execute(statement, parameters).fetchall()
        return [self._to_record(row) for row in rows]

    def get_statistics(self) -> dict[str, int]:
        """Return compact counts for dashboard summary cards."""
        with self._connection() as connection:
            row = connection.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    COALESCE(SUM(status = 'Success'), 0) AS successful,
                    COALESCE(SUM(action_type = 'Encode'), 0) AS encoded,
                    COALESCE(SUM(action_type = 'Decode'), 0) AS decoded,
                    COALESCE(SUM(encrypted = 1), 0) AS encrypted
                FROM operations
                """
            ).fetchone()
        return {name: int(row[name]) for name in row.keys()}

    def clear_history(self) -> int:
        """Delete the audit trail and return the number of removed rows."""
        with self._connection() as connection:
            cursor = connection.execute("DELETE FROM operations")
            return max(0, cursor.rowcount)

    def export_history_csv(self, output_path: str | Path) -> int:
        """Export all history rows to a portable UTF-8 CSV file."""
        destination = Path(output_path).expanduser()
        destination.parent.mkdir(parents=True, exist_ok=True)
        records = self.get_history(limit=None)
        headers = [
            "id",
            "timestamp",
            "action_type",
            "image_path",
            "output_path",
            "status",
            "message_bytes",
            "encrypted",
            "duration_ms",
            "detail",
        ]
        with destination.open("w", encoding="utf-8", newline="") as csv_file:
            writer = csv.writer(csv_file)
            writer.writerow(headers)
            for record in records:
                writer.writerow(
                    [
                        record.id,
                        record.timestamp,
                        record.action_type,
                        record.image_path,
                        record.output_path,
                        record.status,
                        record.message_bytes,
                        "Yes" if record.encrypted else "No",
                        record.duration_ms,
                        record.detail,
                    ]
                )
        return len(records)

    @staticmethod
    def _to_record(row: sqlite3.Row) -> OperationRecord:
        return OperationRecord(
            id=int(row["id"]),
            timestamp=str(row["timestamp"]),
            action_type=str(row["action_type"]),
            image_path=str(row["image_path"]),
            output_path=str(row["output_path"]),
            status=str(row["status"]),
            message_bytes=int(row["message_bytes"]),
            encrypted=bool(row["encrypted"]),
            duration_ms=float(row["duration_ms"]),
            detail=str(row["detail"]),
        )

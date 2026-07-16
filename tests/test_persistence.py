"""Tests for database migration, filtering, statistics, and CSV persistence."""

import csv
import sqlite3
from pathlib import Path

import pytest

from core.persistence import DatabaseManager


def test_log_filter_statistics_export_and_clear(tmp_path: Path):
    database = DatabaseManager(tmp_path / "history.db")
    first_id = database.log_operation(
        "Encode",
        "/images/carrier.png",
        output_path="/images/protected.png",
        message_bytes=128,
        encrypted=True,
        duration_ms=12.345,
        detail="Verified",
    )
    second_id = database.log_operation(
        "Decode",
        "/images/protected.png",
        "Failed",
        duration_ms=4.5,
        detail="Wrong password",
    )
    assert second_id > first_id

    records = database.get_history()
    assert [record.id for record in records] == [second_id, first_id]
    assert records[1].encrypted
    assert records[1].message_bytes == 128
    assert database.get_history(query="carrier")[0].id == first_id
    assert database.get_history(action="Encode")[0].id == first_id
    assert database.get_history(status="Failed")[0].id == second_id
    assert database.get_history(limit=1)[0].id == second_id

    statistics = database.get_statistics()
    assert statistics == {
        "total": 2,
        "successful": 1,
        "encoded": 1,
        "decoded": 1,
        "encrypted": 1,
    }

    output = tmp_path / "exports" / "history.csv"
    assert database.export_history_csv(output) == 2
    with output.open(encoding="utf-8", newline="") as csv_file:
        rows = list(csv.reader(csv_file))
    assert rows[0][0:3] == ["id", "timestamp", "action_type"]
    assert rows[2][7] == "Yes"

    assert database.clear_history() == 2
    assert database.get_history() == []


@pytest.mark.parametrize(
    "call",
    [
        lambda db: db.log_operation("Invalid", "image.png"),
        lambda db: db.log_operation("Encode", "image.png", "Unknown"),
        lambda db: db.log_operation("Encode", "image.png", message_bytes=-1),
        lambda db: db.get_history(limit=0),
        lambda db: db.get_history(action="Invalid"),
        lambda db: db.get_history(status="Invalid"),
    ],
)
def test_invalid_database_inputs_are_rejected(tmp_path: Path, call):
    with pytest.raises(ValueError):
        call(DatabaseManager(tmp_path / "invalid.db"))


def test_version_one_schema_is_migrated_without_losing_rows(tmp_path: Path):
    path = tmp_path / "legacy.db"
    with sqlite3.connect(path) as connection:
        connection.execute(
            """
            CREATE TABLE operations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                action_type TEXT NOT NULL,
                image_path TEXT NOT NULL,
                status TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "INSERT INTO operations (action_type, image_path, status) VALUES (?, ?, ?)",
            ("Encode", "old.png", "Success"),
        )

    database = DatabaseManager(path)
    record = database.get_history()[0]
    assert record.image_path == "old.png"
    assert record.output_path == ""
    assert record.message_bytes == 0

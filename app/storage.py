"""SQLite persistence for review reports (stdlib sqlite3)."""
from __future__ import annotations

import json
import os
import sqlite3
import time
from typing import List, Optional

_SCHEMA = """
CREATE TABLE IF NOT EXISTS reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    language TEXT NOT NULL,
    score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    finding_count INTEGER NOT NULL,
    by_severity TEXT NOT NULL,
    report TEXT NOT NULL
);
"""


def _db_path() -> str:
    return os.environ.get("DB_PATH", os.path.join(os.path.dirname(__file__), "..", "data", "reviews.db"))


def _connect() -> sqlite3.Connection:
    path = _db_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(_SCHEMA)
    return conn


def save_review(source: str, target: str, report: dict) -> int:
    conn = _connect()
    try:
        cur = conn.execute(
            "INSERT INTO reviews (created_at, source, target, language, score, grade,"
            " finding_count, by_severity, report) VALUES (?,?,?,?,?,?,?,?,?)",
            (
                time.time(),
                source,
                target,
                report["language"],
                report["score"],
                report["grade"],
                report["finding_count"],
                json.dumps(report["by_severity"]),
                json.dumps(report),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def get_review(review_id: int) -> Optional[dict]:
    conn = _connect()
    try:
        row = conn.execute("SELECT * FROM reviews WHERE id = ?", (review_id,)).fetchone()
        if not row:
            return None
        return _row_to_dict(row, full=True)
    finally:
        conn.close()


def list_reviews(limit: int = 50) -> List[dict]:
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT * FROM reviews ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_row_to_dict(r, full=False) for r in rows]
    finally:
        conn.close()


def aggregate_metrics() -> dict:
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS n, AVG(score) AS avg_score, SUM(finding_count) AS findings"
            " FROM reviews"
        ).fetchone()
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for r in conn.execute("SELECT by_severity FROM reviews").fetchall():
            data = json.loads(r["by_severity"])
            for key, value in data.items():
                by_severity[key] = by_severity.get(key, 0) + value
        return {
            "total_reviews": row["n"],
            "avg_score": round(row["avg_score"], 1) if row["avg_score"] is not None else None,
            "total_findings": row["findings"] or 0,
            "by_severity": by_severity,
        }
    finally:
        conn.close()


def _row_to_dict(row: sqlite3.Row, full: bool) -> dict:
    data = {
        "id": row["id"],
        "created_at": row["created_at"],
        "source": row["source"],
        "target": row["target"],
        "language": row["language"],
        "score": row["score"],
        "grade": row["grade"],
        "finding_count": row["finding_count"],
    }
    if full:
        data["report"] = json.loads(row["report"])
    return data

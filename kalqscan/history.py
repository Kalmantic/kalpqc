"""Local SQLite run history. Nothing is uploaded."""

from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  id TEXT PRIMARY KEY,
  started_at TEXT NOT NULL,
  profile TEXT NOT NULL,
  readiness INTEGER,
  weak_today INTEGER,
  quantum_risk INTEGER,
  failed INTEGER,
  report_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS results (
  run_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  check_id TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  status TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  title TEXT NOT NULL
);
"""


def connect(path: str | Path) -> sqlite3.Connection:
    db = Path(path)
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db)
    conn.executescript(SCHEMA)
    return conn


def save_run(path: str | Path, report: dict[str, Any]) -> str:
    run_id = report.get("run_id") or uuid.uuid4().hex[:12]
    report["run_id"] = run_id
    scores = report.get("scores", {})
    conn = connect(path)
    with conn:
        conn.execute(
            "INSERT OR REPLACE INTO runs VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id,
                report.get("generated_at"),
                report.get("profile"),
                scores.get("readiness"),
                scores.get("weak_today"),
                scores.get("quantum_risk"),
                scores.get("failed"),
                json.dumps(report),
            ),
        )
        conn.execute("DELETE FROM results WHERE run_id = ?", (run_id,))
        for row in report.get("results", []):
            conn.execute(
                "INSERT INTO results VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    row["fingerprint"],
                    row["check_id"],
                    row["asset_id"],
                    row["status"],
                    row["severity"],
                    row["category"],
                    row["title"],
                ),
            )
    conn.close()
    return run_id


def load_run(path: str | Path, run_id: str | None = None) -> dict[str, Any] | None:
    if not Path(path).exists():
        return None
    conn = connect(path)
    if run_id:
        row = conn.execute("SELECT report_json FROM runs WHERE id = ?", (run_id,)).fetchone()
    else:
        row = conn.execute("SELECT report_json FROM runs ORDER BY started_at DESC LIMIT 1").fetchone()
    conn.close()
    return json.loads(row[0]) if row else None


def trend(path: str | Path, profile: str, limit: int = 12) -> list[dict[str, Any]]:
    if not Path(path).exists():
        return []
    conn = connect(path)
    rows = conn.execute(
        """
        SELECT id, started_at, readiness, weak_today, quantum_risk, failed
        FROM runs WHERE profile = ? ORDER BY started_at DESC LIMIT ?
        """,
        (profile, limit),
    ).fetchall()
    conn.close()
    trend_rows = [
        {
            "run_id": r[0],
            "started_at": r[1],
            "readiness": r[2],
            "weak_today": r[3],
            "quantum_risk": r[4],
            "failed": r[5],
        }
        for r in rows
    ]
    trend_rows.reverse()
    return trend_rows

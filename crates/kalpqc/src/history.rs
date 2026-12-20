//! Local SQLite run history. Nothing is uploaded.

use rusqlite::Connection;
use serde_json::Value;
use std::path::Path;

pub fn save_run(path: &Path, report: &Value) -> Result<String, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    let conn = open(path)?;
    let run_id = uuid::Uuid::new_v4().simple().to_string()[..12].to_string();
    let scores = report.get("scores").cloned().unwrap_or(Value::Null);
    conn.execute(
        "INSERT INTO runs (id, started_at, profile, readiness, failed, report_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            run_id,
            report.get("generated_at").and_then(Value::as_str).unwrap_or(""),
            report.get("profile").and_then(Value::as_str).unwrap_or(""),
            scores.get("readiness").and_then(Value::as_i64).unwrap_or(0),
            scores.get("failed").and_then(Value::as_i64).unwrap_or(0),
            report.to_string(),
        ],
    ).map_err(|err| err.to_string())?;
    Ok(run_id)
}

pub fn latest(path: &Path) -> Option<Value> {
    let conn = open(path).ok()?;
    let text: String = conn.query_row("SELECT report_json FROM runs ORDER BY started_at DESC LIMIT 1", [], |row| row.get(0)).ok()?;
    serde_json::from_str(&text).ok()
}

fn open(path: &Path) -> Result<Connection, String> {
    let conn = Connection::open(path).map_err(|err| err.to_string())?;
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS runs (
            id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            profile TEXT NOT NULL,
            readiness INTEGER,
            failed INTEGER,
            report_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS schedule (
            id INTEGER PRIMARY KEY,
            targets TEXT NOT NULL,
            paths TEXT NOT NULL,
            profile TEXT NOT NULL,
            interval_hours INTEGER NOT NULL,
            last_run TEXT,
            out_dir TEXT NOT NULL DEFAULT 'kalpqc-out'
        );",
    ).map_err(|err| err.to_string())?;
    Ok(conn)
}

/// One saved daily rescan.
pub struct Schedule {
    pub targets: String,
    pub paths: String,
    pub profile: String,
    pub out_dir: String,
    pub last_run: Option<String>,
}

pub fn remember_schedule(path: &Path, targets: &str, paths: &str, profile: &str, out_dir: &str) -> Result<(), String> {
    let conn = open(path)?;
    // Older databases may not have the output column yet.
    let _ = conn.execute("ALTER TABLE schedule ADD COLUMN out_dir TEXT NOT NULL DEFAULT 'kalpqc-out'", []);
    conn.execute("DELETE FROM schedule", []).map_err(|err| err.to_string())?;
    conn.execute(
        "INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir) VALUES (?1, ?2, ?3, 24, ?4)",
        rusqlite::params![targets, paths, profile, out_dir],
    ).map_err(|err| err.to_string())?;
    Ok(())
}

pub fn load_schedule(path: &Path) -> Option<Schedule> {
    let conn = open(path).ok()?;
    let _ = conn.execute("ALTER TABLE schedule ADD COLUMN out_dir TEXT NOT NULL DEFAULT 'kalpqc-out'", []);
    conn.query_row(
        "SELECT targets, paths, profile, out_dir, last_run FROM schedule ORDER BY id DESC LIMIT 1",
        [],
        |row| Ok(Schedule {
            targets: row.get(0)?,
            paths: row.get(1)?,
            profile: row.get(2)?,
            out_dir: row.get(3)?,
            last_run: row.get(4)?,
        }),
    ).ok()
}

pub fn mark_schedule_run(path: &Path, when: &str) -> Result<(), String> {
    let conn = open(path)?;
    conn.execute("UPDATE schedule SET last_run = ?1", rusqlite::params![when]).map_err(|err| err.to_string())?;
    Ok(())
}

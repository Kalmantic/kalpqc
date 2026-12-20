//! Local SQLite run history. Nothing is uploaded.

use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::path::Path;

pub fn save_run(path: &Path, report: &Value) -> Result<String, String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
    }
    let conn = open(path)?;
    // Prefer the run id already stamped on the report so every artifact shares it.
    let run_id = report.get("run_id").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()[..12].to_string());
    let scores = report.get("scores").cloned().unwrap_or(Value::Null);
    // Empty assessments store NULL readiness, not zero.
    let readiness = scores.get("readiness").and_then(Value::as_i64);
    conn.execute(
        "INSERT INTO runs (id, started_at, profile, readiness, failed, report_json) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            run_id,
            report.get("generated_at").and_then(Value::as_str).unwrap_or(""),
            report.get("profile").and_then(Value::as_str).unwrap_or(""),
            readiness,
            scores.get("failed").and_then(Value::as_i64).unwrap_or(0),
            report.to_string(),
        ],
    ).map_err(|err| err.to_string())?;
    Ok(run_id)
}

/// Read the latest run. This never creates a database.
pub fn latest(path: &Path) -> Result<Option<Value>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|err| err.to_string())?;
    let text: Result<String, _> = conn.query_row("SELECT report_json FROM runs ORDER BY started_at DESC LIMIT 1", [], |row| row.get(0));
    match text {
        Ok(text) => serde_json::from_str(&text).map(Some).map_err(|err| err.to_string()),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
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
            out_dir TEXT NOT NULL DEFAULT 'kalpqc-out',
            dns INTEGER NOT NULL DEFAULT 1,
            timeout REAL NOT NULL DEFAULT 8,
            sites TEXT,
            geoip TEXT
        );",
    ).map_err(|err| err.to_string())?;
    // Older databases may not have the newer schedule columns yet.
    let _ = conn.execute("ALTER TABLE schedule ADD COLUMN out_dir TEXT NOT NULL DEFAULT 'kalpqc-out'", []);
    let _ = conn.execute("ALTER TABLE schedule ADD COLUMN dns INTEGER NOT NULL DEFAULT 1", []);
    let _ = conn.execute("ALTER TABLE schedule ADD COLUMN timeout REAL NOT NULL DEFAULT 8", []);
    let _ = conn.execute("ALTER TABLE schedule ADD COLUMN sites TEXT", []);
    let _ = conn.execute("ALTER TABLE schedule ADD COLUMN geoip TEXT", []);
    Ok(conn)
}

/// One saved rescan schedule.
pub struct Schedule {
    pub targets: String,
    pub paths: String,
    pub profile: String,
    pub out_dir: String,
    pub last_run: Option<String>,
    pub interval_hours: i64,
    pub dns: bool,
    pub timeout: f64,
    pub sites: Option<String>,
    pub geoip: Option<String>,
}

/// Values stored for the next local rescan.
pub struct ScheduleWrite<'a> {
    pub targets: &'a str,
    pub paths: &'a str,
    pub profile: &'a str,
    pub out_dir: &'a str,
    pub interval_hours: u32,
    pub dns: bool,
    pub timeout: f64,
    pub sites: Option<&'a str>,
    pub geoip: Option<&'a str>,
}

/// Replace the schedule in one transaction so a failed insert keeps the old row.
pub fn remember_schedule(path: &Path, row: &ScheduleWrite<'_>) -> Result<(), String> {
    let mut conn = open(path)?;
    let tx = conn.transaction().map_err(|err| err.to_string())?;
    tx.execute("DELETE FROM schedule", []).map_err(|err| err.to_string())?;
    tx.execute(
        "INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, sites, geoip) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![row.targets, row.paths, row.profile, row.interval_hours as i64, row.out_dir, row.dns as i64, row.timeout, row.sites, row.geoip],
    ).map_err(|err| err.to_string())?;
    tx.commit().map_err(|err| err.to_string())?;
    Ok(())
}

pub fn load_schedule(path: &Path) -> Result<Option<Schedule>, String> {
    if !path.exists() {
        return Ok(None);
    }
    let conn = open(path)?;
    let row = conn.query_row(
        "SELECT targets, paths, profile, out_dir, last_run, interval_hours, dns, timeout, sites, geoip FROM schedule ORDER BY id DESC LIMIT 1",
        [],
        |row| Ok(Schedule {
            targets: row.get(0)?,
            paths: row.get(1)?,
            profile: row.get(2)?,
            out_dir: row.get(3)?,
            last_run: row.get(4)?,
            interval_hours: row.get(5)?,
            dns: row.get::<_, i64>(6)? != 0,
            timeout: row.get(7)?,
            sites: row.get(8)?,
            geoip: row.get(9)?,
        }),
    );
    match row {
        Ok(schedule) => Ok(Some(schedule)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

pub fn mark_schedule_run(path: &Path, when: &str) -> Result<(), String> {
    let conn = open(path)?;
    conn.execute("UPDATE schedule SET last_run = ?1", rusqlite::params![when]).map_err(|err| err.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_14_latest_does_not_create_a_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.db");
        assert!(latest(&path).unwrap().is_none());
        assert!(!path.exists());
        let bad = dir.path().join("not-sqlite");
        std::fs::write(&bad, "not a database").unwrap();
        assert!(latest(&bad).is_err());
    }

    #[test]
    fn review_25_failed_schedule_insert_keeps_the_previous_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.db");
        remember_schedule(&path, &ScheduleWrite {
            targets: "[]", paths: "[]", profile: "bank-baseline", out_dir: "out",
            interval_hours: 24, dns: false, timeout: 1.0, sites: None, geoip: None,
        }).unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TRIGGER fail_insert BEFORE INSERT ON schedule BEGIN SELECT RAISE(ABORT, 'no'); END;").unwrap();
        drop(conn);
        let error = remember_schedule(&path, &ScheduleWrite {
            targets: "[1]", paths: "[]", profile: "bank-baseline", out_dir: "out",
            interval_hours: 12, dns: false, timeout: 1.0, sites: None, geoip: None,
        });
        assert!(error.is_err());
        let kept = load_schedule(&path).unwrap().unwrap();
        assert_eq!(kept.targets, "[]");
        assert_eq!(kept.interval_hours, 24);
    }
}

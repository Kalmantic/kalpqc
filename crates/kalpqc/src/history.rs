//! Local SQLite run history. Nothing is uploaded.
//! All SQL stays in this module. Callers use the storage operations below.

use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Current schema version stored in PRAGMA user_version.
pub const SCHEMA_VERSION: i32 = 4;

const BUSY_MS: u32 = 5_000;

/// One saved rescan schedule.
#[derive(Debug, Clone, PartialEq)]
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
    /// Directory the scan ran from. Relative schedule paths resolve against this, not the current cwd.
    pub scan_cwd: Option<String>,
    /// Absolute path of the operator's CA bundle, when the scan trusted one.
    pub ca_bundle: Option<String>,
    /// Check ids the scan left out.
    pub skip_checks: Vec<String>,
    /// Whether the scan also wrote `findings.sarif`.
    pub sarif: bool,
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
    pub last_run: Option<&'a str>,
    /// Absolute path of the operator's CA bundle, if the scan trusted one.
    pub ca_bundle: Option<&'a str>,
    /// Check ids the scan left out.
    pub skip_checks: &'a [String],
    /// Whether the outputs include `findings.sarif`.
    pub sarif: bool,
}

/// Open history for writing. Creates or migrates the database.
pub struct Store {
    conn: Connection,
    path: PathBuf,
}

impl Store {
    /// Open an existing database read-only. Never creates or migrates it.
    pub fn open_read(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Err(format!("history database does not exist: {}", path.display()));
        }
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|err| format!("cannot open history database {}: {err}", path.display()))?;
        harden(&conn, false)?;
        check_readable(&conn, path)?;
        Ok(Self { conn, path: path.to_path_buf() })
    }

    /// Open for writing. Existing databases are backed up and migrated first.
    pub fn open_write(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
            }
        }
        let existed = path.exists();
        if existed {
            // Refuse a newer schema before any write, including a WAL change.
            reject_if_newer_or_corrupt(path)?;
            migrate_existing(path)?;
        }
        let conn = Connection::open(path).map_err(|err| format!("cannot open history database {}: {err}", path.display()))?;
        harden(&conn, true)?;
        if !existed {
            apply_fresh_schema(&conn)?;
        }
        restrict_perms(path);
        Ok(Self { conn, path: path.to_path_buf() })
    }

    /// Latest stored report. Selection matches the previous started_at order.
    pub fn read_latest_run(&self) -> Result<Option<Value>, String> {
        let text: Result<String, _> = self.conn.query_row(
            "SELECT report_json FROM runs ORDER BY started_at DESC LIMIT 1",
            [],
            |row| row.get(0),
        );
        match text {
            Ok(text) => {
                let mut report: Value = serde_json::from_str(&text).map_err(|err| err.to_string())?;
                // Older runs stored path spellings. Compare them with today's canonical ids.
                crate::identity::normalize_report(&mut report);
                Ok(Some(report))
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    /// Load the saved rescan schedule, if one exists.
    pub fn load_schedule(&self) -> Result<Option<Schedule>, String> {
        read_schedule(&self.conn)
    }

    /// Insert the run and replace the schedule in one BEGIN IMMEDIATE transaction.
    pub fn commit_run_with_schedule(&mut self, report: &Value, schedule: &ScheduleWrite<'_>) -> Result<String, String> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|err| err.to_string())?;
        let run_id = insert_run(&tx, report)?;
        write_schedule(&tx, schedule)?;
        tx.commit().map_err(|err| err.to_string())?;
        restrict_perms(&self.path);
        Ok(run_id)
    }

    /// Record export and alert outcomes after a successful commit. Does not change the run row's report.
    pub fn record_export_status(&self, run_id: &str, export_status: &str, alert_status: &str) -> Result<(), String> {
        let changed = self.conn.execute(
            "UPDATE runs SET export_status = ?1, alert_status = ?2 WHERE id = ?3",
            rusqlite::params![export_status, alert_status, run_id],
        ).map_err(|err| format!("export status update failed: {err}"))?;
        if changed != 1 {
            return Err(format!("export status update failed: no run row for {run_id}"));
        }
        Ok(())
    }

    /// Record a terminal commit status. Zero updated rows is an error.
    pub fn record_commit_status(&self, run_id: &str, commit_status: &str) -> Result<(), String> {
        let changed = self.conn.execute(
            "UPDATE runs SET commit_status = ?1 WHERE id = ?2",
            rusqlite::params![commit_status, run_id],
        ).map_err(|err| format!("commit status update failed: {err}"))?;
        if changed != 1 {
            return Err(format!("commit status update failed: no run row for {run_id}"));
        }
        Ok(())
    }
}

/// Read the latest run. Missing files return None and are not created.
pub fn latest(path: &Path) -> Result<Option<Value>, String> {
    read_latest_run(path)
}

/// Read-only latest-run lookup. Does not create or migrate the database.
pub fn read_latest_run(path: &Path) -> Result<Option<Value>, String> {
    if !path.exists() {
        return Ok(None);
    }
    Store::open_read(path)?.read_latest_run()
}

/// Read-only schedule lookup. Does not create or migrate the database.
pub fn load_schedule(path: &Path) -> Result<Option<Schedule>, String> {
    if !path.exists() {
        return Ok(None);
    }
    Store::open_read(path)?.load_schedule()
}

/// Commit one run and its schedule together.
pub fn commit_run_with_schedule(path: &Path, report: &Value, schedule: &ScheduleWrite<'_>) -> Result<String, String> {
    Store::open_write(path)?.commit_run_with_schedule(report, schedule)
}

/// Prepare storage for a monitored scan: create or migrate, then leave the file ready.
pub fn prepare_write(path: &Path) -> Result<(), String> {
    Store::open_write(path).map(|_| ())
}

fn insert_run(conn: &Connection, report: &Value) -> Result<String, String> {
    let run_id = report.get("run_id").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| uuid::Uuid::new_v4().simple().to_string()[..12].to_string());
    let scores = report.get("scores").cloned().unwrap_or(Value::Null);
    // Empty assessments store NULL readiness, not zero.
    let readiness = scores.get("readiness").and_then(Value::as_i64);
    let changed = conn.execute(
        "INSERT INTO runs (id, started_at, profile, readiness, failed, report_json, commit_status, export_status, alert_status) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        rusqlite::params![
            run_id,
            report.get("generated_at").and_then(Value::as_str).unwrap_or(""),
            report.get("profile").and_then(Value::as_str).unwrap_or(""),
            readiness,
            scores.get("failed").and_then(Value::as_i64).unwrap_or(0),
            report.to_string(),
            "recorded",
            "pending",
            "pending",
        ],
    ).map_err(|err| format!("commit status update failed: {err}"))?;
    if changed != 1 {
        return Err("commit status update failed: run row was not inserted".into());
    }
    Ok(run_id)
}

fn write_schedule(conn: &Connection, row: &ScheduleWrite<'_>) -> Result<(), String> {
    // Read the original scan directory before the old schedule row is replaced.
    let existing_cwd: Option<String> = match conn.query_row(
        "SELECT scan_cwd FROM schedule ORDER BY id DESC LIMIT 1",
        [],
        |row| row.get(0),
    ) {
        Ok(value) => value,
        Err(rusqlite::Error::QueryReturnedNoRows) => None,
        Err(error) => return Err(format!("schedule update failed: {error}")),
    };
    conn.execute("DELETE FROM schedule", []).map_err(|err| format!("schedule update failed: {err}"))?;
    let scan_cwd = existing_cwd.filter(|value| !value.is_empty()).unwrap_or_else(|| {
        std::env::current_dir().map(|cwd| cwd.to_string_lossy().into_owned()).unwrap_or_default()
    });
    let changed = conn.execute(
        "INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, sites, geoip, last_run, scan_cwd, ca_bundle, skip_checks, sarif) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        rusqlite::params![row.targets, row.paths, row.profile, row.interval_hours as i64, row.out_dir, row.dns as i64, row.timeout, row.sites, row.geoip, row.last_run, scan_cwd, row.ca_bundle, encode_skip_checks(row.skip_checks), row.sarif as i64],
    ).map_err(|err| format!("schedule update failed: {err}"))?;
    if changed != 1 {
        return Err("schedule update failed: schedule row was not inserted".into());
    }
    Ok(())
}

/// Check ids as a JSON array, so that an id can hold any character.
pub fn encode_skip_checks(ids: &[String]) -> String {
    serde_json::to_string(ids).unwrap_or_else(|_| "[]".into())
}

/// Read check ids saved by `encode_skip_checks`. An empty or damaged value reads as none.
pub fn decode_skip_checks(text: Option<String>) -> Vec<String> {
    let Some(text) = text.filter(|text| !text.is_empty()) else { return Vec::new() };
    serde_json::from_str(&text).unwrap_or_default()
}

fn read_schedule(conn: &Connection) -> Result<Option<Schedule>, String> {
    // During the migration that anchors legacy paths, the option columns do not exist yet.
    let has_options = column_exists(conn, "schedule", "sarif")?;
    let sql = if has_options {
        "SELECT targets, paths, profile, out_dir, last_run, interval_hours, dns, timeout, sites, geoip, scan_cwd, ca_bundle, skip_checks, sarif FROM schedule ORDER BY id DESC LIMIT 1"
    } else {
        "SELECT targets, paths, profile, out_dir, last_run, interval_hours, dns, timeout, sites, geoip, scan_cwd, NULL, '[]', 0 FROM schedule ORDER BY id DESC LIMIT 1"
    };
    let row = conn.query_row(
        sql,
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
            scan_cwd: row.get(10)?,
            ca_bundle: row.get(11)?,
            skip_checks: decode_skip_checks(row.get(12).ok()),
            sarif: row.get::<_, i64>(13)? != 0,
        }),
    );
    match row {
        Ok(schedule) => Ok(Some(schedule)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn harden(conn: &Connection, writable: bool) -> Result<(), String> {
    conn.busy_timeout(Duration::from_millis(BUSY_MS as u64)).map_err(|err| err.to_string())?;
    conn.pragma_update(None, "foreign_keys", "ON").map_err(|err| err.to_string())?;
    if writable {
        // WAL is preferred. Some filesystems cannot use it, so fall back and continue.
        if conn.pragma_update(None, "journal_mode", "WAL").is_err() {
            let _ = conn.pragma_update(None, "journal_mode", "DELETE");
        }
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
    }
    let check: String = conn.query_row("PRAGMA quick_check", [], |row| row.get(0)).map_err(|err| format!("history database integrity check failed: {err}"))?;
    if check != "ok" {
        return Err(format!("history database failed integrity check: {check}"));
    }
    Ok(())
}

fn check_readable(conn: &Connection, path: &Path) -> Result<(), String> {
    let version = user_version(conn)?;
    if version > SCHEMA_VERSION {
        return Err(format!(
            "history database {} has schema version {version}, newer than this KalPQC ({SCHEMA_VERSION}); file left unchanged",
            path.display()
        ));
    }
    if version < SCHEMA_VERSION {
        let label = detect_legacy(conn)?;
        return Err(format!(
            "history database {} needs migration from {label} (schema {version}) to {SCHEMA_VERSION}; read-only mode will not migrate it",
            path.display()
        ));
    }
    Ok(())
}

fn reject_if_newer_or_corrupt(path: &Path) -> Result<(), String> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|err| format!("cannot open history database {}: {err}", path.display()))?;
    harden(&conn, false).map_err(|err| format!("{err}; file left unchanged"))?;
    let version = user_version(&conn)?;
    if version > SCHEMA_VERSION {
        return Err(format!(
            "history database {} has schema version {version}, newer than this KalPQC ({SCHEMA_VERSION}); file left unchanged",
            path.display()
        ));
    }
    Ok(())
}

fn user_version(conn: &Connection) -> Result<i32, String> {
    conn.pragma_query_value(None, "user_version", |row| row.get(0)).map_err(|err| err.to_string())
}

fn detect_legacy(conn: &Connection) -> Result<&'static str, String> {
    if !table_exists(conn, "runs")? {
        return Ok("empty");
    }
    if table_exists(conn, "schedule")? && !column_exists(conn, "schedule", "sites")? {
        return Ok("0.4.0");
    }
    // 0.4.4 and 0.4.5 stamped their schema version. Earlier files carry 0.
    match user_version(conn)? {
        2 => return Ok("0.4.4"),
        3 => return Ok("0.4.5"),
        _ => {}
    }
    // 0.4.1 and 0.4.2 share this schema. 0.4.2 started storing NULL readiness.
    if readiness_has_null(conn)? {
        Ok("0.4.2")
    } else {
        Ok("0.4.1")
    }
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, String> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [name],
        |row| row.get(0),
    ).map_err(|err| err.to_string())?;
    Ok(count > 0)
}

fn column_exists(conn: &Connection, table: &str, column: &str) -> Result<bool, String> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})")).map_err(|err| err.to_string())?;
    let names = stmt.query_map([], |row| row.get::<_, String>(1)).map_err(|err| err.to_string())?;
    for name in names {
        if name.map_err(|err| err.to_string())? == column {
            return Ok(true);
        }
    }
    Ok(false)
}

fn readiness_has_null(conn: &Connection) -> Result<bool, String> {
    if !table_exists(conn, "runs")? {
        return Ok(false);
    }
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM runs WHERE readiness IS NULL", [], |row| row.get(0)).unwrap_or(0);
    Ok(count > 0)
}

fn migrate_existing(path: &Path) -> Result<(), String> {
    let conn = Connection::open(path).map_err(|err| err.to_string())?;
    let version = user_version(&conn)?;
    if version == SCHEMA_VERSION {
        return Ok(());
    }
    if version > SCHEMA_VERSION {
        return Err(format!(
            "history database {} has schema version {version}, newer than this KalPQC ({SCHEMA_VERSION}); file left unchanged",
            path.display()
        ));
    }
    let label = detect_legacy(&conn)?;
    drop(conn);
    let backup = backup_database(path, label)?;
    match apply_migrations(path, version) {
        Ok(()) => Ok(()),
        Err(error) => {
            // Put the pre-migration bytes back so the original file stays usable.
            let _ = std::fs::copy(&backup, path);
            let _ = std::fs::remove_file(format!("{}-wal", path.display()));
            let _ = std::fs::remove_file(format!("{}-shm", path.display()));
            restrict_perms(path);
            Err(format!("history migration failed: {error}; original restored from backup {}", backup.display()))
        }
    }
}

fn backup_database(path: &Path, old_version: &str) -> Result<PathBuf, String> {
    let stamp = time::OffsetDateTime::now_utc().unix_timestamp();
    let backup = path.with_file_name(format!(
        "{}.bak-{}-{}",
        path.file_name().and_then(|name| name.to_str()).unwrap_or("history.db"),
        old_version,
        stamp
    ));
    let src = Connection::open(path).map_err(|err| err.to_string())?;
    let mut dst = Connection::open(&backup).map_err(|err| err.to_string())?;
    {
        let backup_job = Backup::new(&src, &mut dst).map_err(|err| format!("cannot back up history database: {err}"))?;
        backup_job.run_to_completion(100, Duration::from_millis(50), None).map_err(|err| format!("history backup failed: {err}"))?;
    }
    restrict_perms(&backup);
    Ok(backup)
}

struct Migration {
    version: i32,
    sql: &'static str,
}

const MIGRATIONS: &[Migration] = &[
    // Version 1 adds the 0.4.1 schedule columns when a 0.4.0 database lacks them.
    Migration {
        version: 1,
        sql: "",
    },
    // Version 2 adds commit, export, and alert status columns.
    Migration {
        version: 2,
        sql: "ALTER TABLE runs ADD COLUMN commit_status TEXT;
              ALTER TABLE runs ADD COLUMN export_status TEXT;
              ALTER TABLE runs ADD COLUMN alert_status TEXT;",
    },
    // Version 3 stores the original scan directory so relative schedule paths stay anchored.
    Migration {
        version: 3,
        sql: "",
    },
    // Version 4 stores the CA bundle, the skipped checks, and the SARIF choice, so a rescan
    // repeats them.
    Migration {
        version: 4,
        sql: "",
    },
];

fn apply_fresh_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS runs (
            id TEXT PRIMARY KEY,
            started_at TEXT NOT NULL,
            profile TEXT NOT NULL,
            readiness INTEGER,
            failed INTEGER,
            report_json TEXT NOT NULL,
            commit_status TEXT,
            export_status TEXT,
            alert_status TEXT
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
            geoip TEXT,
            scan_cwd TEXT,
            ca_bundle TEXT,
            skip_checks TEXT NOT NULL DEFAULT '[]',
            sarif INTEGER NOT NULL DEFAULT 0
        );",
    ).map_err(|err| err.to_string())?;
    conn.pragma_update(None, "user_version", SCHEMA_VERSION).map_err(|err| err.to_string())?;
    Ok(())
}

fn apply_migrations(path: &Path, from: i32) -> Result<(), String> {
    let mut conn = Connection::open(path).map_err(|err| err.to_string())?;
    harden(&conn, true)?;
    for migration in MIGRATIONS {
        if migration.version <= from {
            continue;
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|err| err.to_string())?;
        if migration.version == 1 {
            add_column_if_missing(&tx, "schedule", "out_dir", "TEXT NOT NULL DEFAULT 'kalpqc-out'")?;
            add_column_if_missing(&tx, "schedule", "dns", "INTEGER NOT NULL DEFAULT 1")?;
            add_column_if_missing(&tx, "schedule", "timeout", "REAL NOT NULL DEFAULT 8")?;
            add_column_if_missing(&tx, "schedule", "sites", "TEXT")?;
            add_column_if_missing(&tx, "schedule", "geoip", "TEXT")?;
        } else if migration.version == 3 {
            add_column_if_missing(&tx, "schedule", "scan_cwd", "TEXT")?;
            anchor_legacy_schedule(&tx)?;
        } else if migration.version == 4 {
            add_column_if_missing(&tx, "schedule", "ca_bundle", "TEXT")?;
            add_column_if_missing(&tx, "schedule", "skip_checks", "TEXT NOT NULL DEFAULT '[]'")?;
            add_column_if_missing(&tx, "schedule", "sarif", "INTEGER NOT NULL DEFAULT 0")?;
        } else if !migration.sql.is_empty() {
            // A column may already exist if a previous interrupted attempt restored and retried.
            if !column_exists(&tx, "runs", "commit_status")? {
                tx.execute_batch(migration.sql).map_err(|err| err.to_string())?;
            }
        }
        fail_hook(migration.version)?;
        tx.pragma_update(None, "user_version", migration.version).map_err(|err| err.to_string())?;
        tx.commit().map_err(|err| err.to_string())?;
    }
    Ok(())
}

/// Copy scan_cwd from the latest report when the schedule lacks it, then rewrite relative paths.
fn anchor_legacy_schedule(conn: &Connection) -> Result<(), String> {
    if !table_exists(conn, "schedule")? {
        return Ok(());
    }
    let schedule = read_schedule(conn)?;
    let Some(schedule) = schedule else { return Ok(()) };
    let mut cwd = schedule.scan_cwd.clone().filter(|value| !value.is_empty());
    if cwd.is_none() {
        if let Ok(text) = conn.query_row("SELECT report_json FROM runs ORDER BY started_at DESC LIMIT 1", [], |row| row.get::<_, String>(0)) {
            if let Ok(report) = serde_json::from_str::<Value>(&text) {
                cwd = ["scan_cwd", "cwd", "scan_root"].iter().find_map(|key| {
                    report.get(*key).and_then(Value::as_str).filter(|value| !value.is_empty()).map(str::to_string)
                });
            }
        }
    }
    let Some(cwd) = cwd else { return Ok(()) };
    let entries = crate::targets::decode_path_entries(&schedule.paths);
    let mut anchored = Vec::new();
    for entry in entries {
        let open = if Path::new(&entry.open).is_absolute() {
            entry.open.clone()
        } else {
            // Join the stored scan directory. Do not use the process cwd.
            let joined = Path::new(&cwd).join(&entry.open);
            std::fs::canonicalize(&joined).unwrap_or(joined).to_string_lossy().into_owned()
        };
        anchored.push(crate::targets::PathEntry { open, spelling: entry.spelling });
    }
    let paths = crate::targets::encode_path_entries(&anchored);
    let changed = conn.execute(
        "UPDATE schedule SET paths = ?1, scan_cwd = ?2 WHERE id = (SELECT id FROM schedule ORDER BY id DESC LIMIT 1)",
        rusqlite::params![paths, cwd],
    ).map_err(|err| format!("schedule update failed: {err}"))?;
    if changed != 1 {
        return Err("schedule update failed: legacy schedule row was not updated".into());
    }
    Ok(())
}

fn add_column_if_missing(conn: &Connection, table: &str, column: &str, decl: &str) -> Result<(), String> {
    if !column_exists(conn, table, column)? {
        conn.execute(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"), []).map_err(|err| err.to_string())?;
    }
    Ok(())
}

fn fail_hook(version: i32) -> Result<(), String> {
    #[cfg(test)]
    {
        if std::env::var("KALPQC_TEST_FAIL_MIGRATION").ok().as_deref() == Some(&version.to_string()) {
            return Err(format!("injected migration failure at version {version}"));
        }
    }
    let _ = version;
    Ok(())
}

fn restrict_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::Permissions::from_mode(0o600);
        let _ = std::fs::set_permissions(path, mode.clone());
        let wal = PathBuf::from(format!("{}-wal", path.display()));
        let shm = PathBuf::from(format!("{}-shm", path.display()));
        let _ = std::fs::set_permissions(wal, mode.clone());
        let _ = std::fs::set_permissions(shm, mode);
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Snapshot used by migration tests. Not part of the scan path.
pub fn snapshot(path: &Path) -> Result<HistorySnapshot, String> {
    let store = if user_version_of(path)? == SCHEMA_VERSION {
        Store::open_read(path)?
    } else {
        // Tests read legacy files before migration through a raw read-only connection.
        return snapshot_legacy(path);
    };
    let latest = store.read_latest_run()?;
    let schedule = store.load_schedule()?;
    let runs = list_runs(&store.conn)?;
    Ok(HistorySnapshot { latest, schedule, runs })
}

fn user_version_of(path: &Path) -> Result<i32, String> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|err| err.to_string())?;
    user_version(&conn)
}

fn snapshot_legacy(path: &Path) -> Result<HistorySnapshot, String> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|err| err.to_string())?;
    let latest = {
        let text: Result<String, _> = conn.query_row("SELECT report_json FROM runs ORDER BY started_at DESC LIMIT 1", [], |row| row.get(0));
        match text {
            Ok(text) => Some(serde_json::from_str(&text).map_err(|err| err.to_string())?),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(error) => return Err(error.to_string()),
        }
    };
    let schedule = read_schedule_legacy(&conn)?;
    let runs = list_runs(&conn)?;
    Ok(HistorySnapshot { latest, schedule, runs })
}

fn read_schedule_legacy(conn: &Connection) -> Result<Option<Schedule>, String> {
    // A 0.4.5 file also holds the directory the schedule was anchored to.
    let (sites, geoip, scan_cwd) = if column_exists(conn, "schedule", "scan_cwd")? {
        ("sites", "geoip", "scan_cwd")
    } else if column_exists(conn, "schedule", "sites")? {
        ("sites", "geoip", "NULL")
    } else {
        ("NULL", "NULL", "NULL")
    };
    let sql = format!("SELECT targets, paths, profile, out_dir, last_run, interval_hours, dns, timeout, {sites}, {geoip}, {scan_cwd} FROM schedule ORDER BY id DESC LIMIT 1");
    let row = conn.query_row(&sql, [], |row| Ok(Schedule {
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
        scan_cwd: row.get(10)?,
        ca_bundle: None,
        skip_checks: Vec::new(),
        sarif: false,
    }));
    match row {
        Ok(schedule) => Ok(Some(schedule)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn list_runs(conn: &Connection) -> Result<Vec<RunRow>, String> {
    let mut stmt = conn.prepare("SELECT id, readiness, report_json FROM runs ORDER BY started_at ASC").map_err(|err| err.to_string())?;
    let rows = stmt.query_map([], |row| {
        Ok(RunRow {
            id: row.get(0)?,
            readiness: row.get(1)?,
            report_json: row.get(2)?,
        })
    }).map_err(|err| err.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|err| err.to_string())?);
    }
    Ok(out)
}

/// Comparable history contents before and after migration.
pub struct HistorySnapshot {
    pub latest: Option<Value>,
    pub schedule: Option<Schedule>,
    pub runs: Vec<RunRow>,
}

pub struct RunRow {
    pub id: String,
    pub readiness: Option<i64>,
    pub report_json: String,
}

/// Run SQLite quick_check. Used by concurrency tests.
pub fn quick_check(path: &Path) -> Result<String, String> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|err| err.to_string())?;
    conn.query_row("PRAGMA quick_check", [], |row| row.get(0)).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The migration fault is switched on through an environment variable, which is shared by
    /// the whole process. Tests that use it hold this lock, so that one does not switch the
    /// fault off under another.
    static MIGRATION_FAULT: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn hold_fault() -> std::sync::MutexGuard<'static, ()> {
        MIGRATION_FAULT.lock().unwrap_or_else(|error| error.into_inner())
    }

    #[test]
    fn missing_status_row_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.db");
        let report = serde_json::json!({"run_id":"aaa111","generated_at":"2026-12-20T00:00:00Z","profile":"bank-baseline","scores":{"readiness":10,"failed":1}});
        commit_run_with_schedule(&path, &report, &ScheduleWrite {
            targets: "[]", paths: "[]", profile: "bank-baseline", out_dir: "out",
            interval_hours: 24, dns: false, timeout: 1.0, sites: None, geoip: None, last_run: None, ca_bundle: None, skip_checks: &[], sarif: false,
        }).unwrap();
        let store = Store::open_write(&path).unwrap();
        let error = store.record_export_status("missing", "ok", "skipped").unwrap_err();
        assert!(error.contains("export status"), "{error}");
        let commit = store.record_commit_status("missing", "recorded").unwrap_err();
        assert!(commit.contains("commit status"), "{commit}");
    }

    #[test]
    fn review_14_latest_does_not_create_a_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.db");
        assert!(latest(&path).unwrap().is_none());
        assert!(!path.exists());
        let bad = dir.path().join("not-sqlite");
        std::fs::write(&bad, "not a database").unwrap();
        let before = std::fs::read(&bad).unwrap();
        assert!(latest(&bad).is_err());
        assert_eq!(std::fs::read(&bad).unwrap(), before);
    }

    #[test]
    fn review_25_failed_schedule_insert_keeps_the_previous_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.db");
        let report = serde_json::json!({"run_id":"aaa111","generated_at":"2026-12-20T00:00:00Z","profile":"bank-baseline","scores":{"readiness":10,"failed":1}});
        commit_run_with_schedule(&path, &report, &ScheduleWrite {
            targets: "[]", paths: "[]", profile: "bank-baseline", out_dir: "out",
            interval_hours: 24, dns: false, timeout: 1.0, sites: None, geoip: None, last_run: None, ca_bundle: None, skip_checks: &[], sarif: false,
        }).unwrap();
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TRIGGER fail_insert BEFORE INSERT ON schedule BEGIN SELECT RAISE(ABORT, 'no'); END;").unwrap();
        drop(conn);
        let report2 = serde_json::json!({"run_id":"bbb222","generated_at":"2026-12-20T01:00:00Z","profile":"bank-baseline","scores":{"readiness":11,"failed":1}});
        let error = commit_run_with_schedule(&path, &report2, &ScheduleWrite {
            targets: "[1]", paths: "[]", profile: "bank-baseline", out_dir: "out",
            interval_hours: 12, dns: false, timeout: 1.0, sites: None, geoip: None, last_run: None, ca_bundle: None, skip_checks: &[], sarif: false,
        });
        assert!(error.is_err());
        let kept = load_schedule(&path).unwrap().unwrap();
        assert_eq!(kept.targets, "[]");
        assert_eq!(kept.interval_hours, 24);
        let store = Store::open_read(&path).unwrap();
        let latest = store.read_latest_run().unwrap().unwrap();
        assert_eq!(latest["run_id"], "aaa111");
    }

    #[test]
    fn interrupted_migration_restores_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.db");
        write_legacy_042(&path);
        let before = std::fs::read(&path).unwrap();
        let _guard = hold_fault();
        std::env::set_var("KALPQC_TEST_FAIL_MIGRATION", "2");
        let error = prepare_write(&path).unwrap_err();
        std::env::remove_var("KALPQC_TEST_FAIL_MIGRATION");
        drop(_guard);
        assert!(error.contains("backup"), "{error}");
        let _ = before;
        let backups: Vec<_> = std::fs::read_dir(dir.path()).unwrap().filter_map(|entry| entry.ok()).filter(|entry| entry.file_name().to_string_lossy().contains(".bak-")).collect();
        assert!(!backups.is_empty());
        // The restored file is still a readable 0.4.2 database, with no partial new schema.
        let conn = Connection::open(&path).unwrap();
        let version: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, 0);
        let has_status: i64 = conn.query_row("SELECT COUNT(*) FROM pragma_table_info('runs') WHERE name = 'commit_status'", [], |row| row.get(0)).unwrap();
        assert_eq!(has_status, 0);
        drop(conn);
        let snap = snapshot(&path).unwrap();
        assert_eq!(snap.runs[0].id, "run0402");
    }

    fn legacy_connection(version: i32, with_sites: bool, readiness: Option<i64>) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE runs (id TEXT PRIMARY KEY, readiness INTEGER, report_json TEXT NOT NULL);").unwrap();
        conn.execute("INSERT INTO runs VALUES ('r', ?1, '{}')", [readiness]).unwrap();
        if with_sites {
            conn.execute_batch("CREATE TABLE schedule (targets TEXT NOT NULL, sites TEXT, geoip TEXT);").unwrap();
        } else {
            conn.execute_batch("CREATE TABLE schedule (targets TEXT NOT NULL);").unwrap();
        }
        conn.pragma_update(None, "user_version", version).unwrap();
        conn
    }

    #[test]
    fn a_database_is_named_for_the_release_that_wrote_it() {
        let conn = Connection::open_in_memory().unwrap();
        assert_eq!(detect_legacy(&conn).unwrap(), "empty");
        assert_eq!(detect_legacy(&legacy_connection(0, false, Some(40))).unwrap(), "0.4.0");
        assert_eq!(detect_legacy(&legacy_connection(0, true, Some(40))).unwrap(), "0.4.1");
        assert_eq!(detect_legacy(&legacy_connection(0, true, None)).unwrap(), "0.4.2");
        assert_eq!(detect_legacy(&legacy_connection(2, true, Some(40))).unwrap(), "0.4.4");
        // A 0.4.5 file also holds a NULL readiness. Its stamp tells the two apart.
        assert_eq!(detect_legacy(&legacy_connection(3, true, None)).unwrap(), "0.4.5");
    }

    #[test]
    fn interrupted_upgrade_from_045_restores_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.db");
        write_legacy_045(&path);
        let _guard = hold_fault();
        std::env::set_var("KALPQC_TEST_FAIL_MIGRATION", "4");
        let error = prepare_write(&path).unwrap_err();
        std::env::remove_var("KALPQC_TEST_FAIL_MIGRATION");
        drop(_guard);
        assert!(error.contains("backup"), "{error}");
        // The restored file is still a 0.4.5 database, with none of the new columns.
        let conn = Connection::open(&path).unwrap();
        let version: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, 3);
        assert!(!column_exists(&conn, "schedule", "skip_checks").unwrap());
        drop(conn);
        let backups: Vec<String> = std::fs::read_dir(dir.path()).unwrap().filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.contains(".bak-")).collect();
        assert!(backups.iter().any(|name| name.starts_with("history.db.bak-0.4.5-")), "{backups:?}");

        // The next attempt completes, and the schedule keeps its anchor with the options unset.
        prepare_write(&path).unwrap();
        let schedule = load_schedule(&path).unwrap().unwrap();
        assert_eq!(schedule.scan_cwd.as_deref(), Some("/srv/kalpqc"));
        assert_eq!(schedule.interval_hours, 12);
        assert!(schedule.ca_bundle.is_none() && schedule.skip_checks.is_empty() && !schedule.sarif);
        let conn = Connection::open(&path).unwrap();
        let version: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0)).unwrap();
        assert_eq!(version, SCHEMA_VERSION);
    }

    /// A 0.4.5 database: schema 3, with the scan directory and without the scan options.
    fn write_legacy_045(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE runs (
                id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                profile TEXT NOT NULL,
                readiness INTEGER,
                failed INTEGER,
                report_json TEXT NOT NULL,
                commit_status TEXT,
                export_status TEXT,
                alert_status TEXT
            );
            CREATE TABLE schedule (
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
                geoip TEXT,
                scan_cwd TEXT
            );
            INSERT INTO runs (id, started_at, profile, readiness, failed, report_json)
            VALUES ('run0405', '2026-12-20T00:00:00Z', 'bank-baseline', NULL, 0, '{\"scores\":{\"readiness\":null}}');
            INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, sites, geoip, scan_cwd, last_run)
            VALUES ('[]', '[]', 'bank-baseline', 12, 'out', 0, 1.5, 'sites.yaml', NULL, '/srv/kalpqc', '2026-12-20T00:00:00Z');
            PRAGMA user_version = 3;",
        ).unwrap();
    }

    fn write_legacy_042(path: &Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE runs (
                id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                profile TEXT NOT NULL,
                readiness INTEGER,
                failed INTEGER,
                report_json TEXT NOT NULL
            );
            CREATE TABLE schedule (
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
            );
            INSERT INTO runs (id, started_at, profile, readiness, failed, report_json)
            VALUES ('run0402', '2026-12-20T00:00:00Z', 'bank-baseline', NULL, 0, '{\"scores\":{\"readiness\":null}}');
            INSERT INTO schedule (targets, paths, profile, interval_hours, out_dir, dns, timeout, sites, geoip, last_run)
            VALUES ('[]', '[]', 'bank-baseline', 24, 'out', 0, 1.5, 'sites.yaml', NULL, '2026-12-20T00:00:00Z');",
        ).unwrap();
    }
}

//! Collect evidence, then evaluate declarative checks against the facts.

use crate::catalog;
use crate::dns::collect_dns;
use crate::http::collect_http;
use crate::matcher::{evaluate, explain};
use crate::model::{Asset, Check, ControlResult, Target};
use crate::ssh::collect_ssh;
use time::{Duration, OffsetDateTime};
use serde_json::{json, Map, Value};
use std::time::Duration as StdDuration;

pub struct ScanOptions {
    pub profile: String,
    pub paths: Vec<String>,
    pub timeout: f64,
    pub dns: bool,
    /// Bank site catalogue. Locate stays offline.
    pub sites: Option<String>,
    /// Optional offline GeoIP database. Public IPs only.
    pub geoip: Option<String>,
    /// True only when this run will record local history.
    pub history_recorded: bool,
    /// Optional fixed date for deadline tests. None means today in UTC.
    pub today: Option<time::Date>,
    /// Original path spellings, parallel to `paths`. Empty means use `paths` as written.
    pub path_spellings: Vec<String>,
    /// Sandbox container-to-host path pairs. Empty outside a mapped inner scan.
    pub path_map: Vec<(String, String)>,
    /// Check ids left out of this run. Their results are reported as skipped, never as passed.
    pub skip_checks: Vec<String>,
    /// PEM file with extra trust anchors, for listeners whose chain ends in a private CA.
    pub ca_bundle: Option<String>,
    /// Also write `findings.sarif` next to the other outputs.
    pub sarif: bool,
}

/// Collectors chosen for one target port. A declared protocol is never overridden by the port number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dispatch {
    pub tls: bool,
    pub ssh: bool,
    pub http: bool,
}

/// Choose collectors from the declared kind. Port 22 selects SSH only for auto targets.
pub fn dispatch(kind: &str, port: u16) -> Dispatch {
    match kind {
        "ssh" => Dispatch { tls: false, ssh: true, http: false },
        "tls" => Dispatch { tls: true, ssh: false, http: true },
        "http" => Dispatch { tls: port != 80, ssh: false, http: true },
        // Auto keeps the historical heuristic: port 22 is SSH, every other port is TLS and HTTP.
        _ => {
            if port == 22 {
                Dispatch { tls: false, ssh: true, http: false }
            } else {
                Dispatch { tls: true, ssh: false, http: true }
            }
        }
    }
}

/// Run one scan and return the report document.
pub fn run_scan(targets: &[Target], options: &ScanOptions) -> Result<Value, String> {
    let profiles = catalog::profiles();
    let profile = profiles.get(&options.profile).ok_or_else(|| format!("unknown profile {}", options.profile))?;
    let collectors: Vec<String> = profile
        .get("collectors")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let checks = catalog::select_checks(catalog::load_checks(None), profile);
    // A mistyped id must stop the scan. It would otherwise leave a check in that was meant to be out.
    let excluded = excluded_checks(&options.skip_checks)?;
    let extra_roots = match options.ca_bundle.as_deref() {
        Some(path) => Some(crate::tls::load_roots(path)?),
        None => None,
    };
    let timeout = StdDuration::from_secs_f64(options.timeout.max(1.0));
    // A new scan starts a new connection record. Proof rewrites read this record without clearing it.
    crate::tls::clear_connects();
    let mut assets = Vec::new();
    let mut scan_errors = Vec::new();
    let mut paths = options.paths.clone();
    let mut dns_seen = std::collections::BTreeSet::new();
    for target in targets {
        if target.kind == "path" {
            paths.push(target.host.clone());
            continue;
        }
        let ports = if target.ports.is_empty() { default_ports(&target.kind) } else { target.ports.clone() };
        for port in ports {
            let chosen = dispatch(&target.kind, port);
            if collectors.iter().any(|item| item == "tls") && chosen.tls {
                let tls = crate::tls::collect_tls_trusting(&target.host, port, timeout, extra_roots.as_deref().unwrap_or(&[]));
                let reachable = tls.facts.get("tls.reachable").and_then(Value::as_bool) == Some(true);
                if reachable || target.kind == "tls" || target.kind == "auto" {
                    assets.push(tls);
                }
            }
            if collectors.iter().any(|item| item == "ssh") && chosen.ssh {
                let ssh = collect_ssh(&target.host, port, timeout);
                let reachable = ssh.facts.get("ssh.reachable").and_then(Value::as_bool) == Some(true);
                if reachable || target.kind == "ssh" {
                    assets.push(ssh);
                }
            }
            // HTTP headers are read with GET only when dispatch selected HTTP.
            if collectors.iter().any(|item| item == "http") && chosen.http {
                assets.push(collect_http(&target.host, port, timeout, port != 80));
            }
        }
        // DNS checks use the system resolver and only the named domain.
        if options.dns && collectors.iter().any(|item| item == "dns") && target.host.parse::<std::net::IpAddr>().is_err() && dns_seen.insert(target.host.clone()) {
            assets.push(collect_dns(&target.host, timeout));
        }
    }
    for (index, path) in paths.iter().enumerate() {
        let spelling = options.path_spellings.get(index).map(String::as_str).unwrap_or(path);
        // Inside the sandbox the open path is a mount. Identity and site matching use the host path.
        let host_spelling = crate::identity::apply_map(std::path::Path::new(spelling), &options.path_map);
        let host_spelling = host_spelling.to_string_lossy().into_owned();
        if collectors.iter().any(|item| item == "files") {
            let (found, warnings) = crate::files::collect_files_mapped(path, &host_spelling, &options.path_map)?;
            assets.extend(found);
            scan_errors.extend(warnings);
        }
        if collectors.iter().any(|item| item == "code") {
            let (found, warnings) = crate::code::collect_code_mapped(path, &host_spelling, &options.path_map)?;
            assets.extend(found);
            scan_errors.extend(warnings);
        }
    }
    // Dedup uses the canonical asset id, so item.crt and ./item.crt are one component.
    let mut seen = std::collections::BTreeSet::new();
    assets.retain(|asset| seen.insert(asset.asset_id.clone()));
    // Reuse addresses the scan already resolved. Locate does not look anything up again.
    for asset in &mut assets {
        let host = ["tls.host", "ssh.host", "http.host"].iter().find_map(|key| asset.facts.get(*key).and_then(Value::as_str).map(str::to_string));
        if let Some(host) = host {
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                asset.set("net.ip", ip.to_string());
            } else if let Some(ip) = crate::tls::resolved_ip(&host) {
                asset.set("net.ip", ip);
            }
        }
    }
    assets.sort_by(|a, b| a.asset_id.cmp(&b.asset_id));
    let mut inventory = Asset::new("inventory:scan", "inventory", "scan inventory");
    inventory.set("inventory.cbom", true);
    // HISTORY-DIFF follows whether this run actually records history.
    inventory.set("history.enabled", options.history_recorded);
    assets.push(inventory);

    let results = evaluate_checks(&assets, &checks, &excluded);
    let scanned = assets.iter().any(|asset| asset.kind != "inventory");
    let scores = score(&results, scanned);
    let deadline_data = catalog::deadlines();
    let today = options.today.unwrap_or_else(|| OffsetDateTime::now_utc().date());
    let (soon, overdue) = deadline_hits(&assets, &deadline_data, today);
    let mut report = json!({
        "tool": "kalpqc",
        "tool_version": crate::VERSION,
        "generated_at": OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
        "scan_cwd": std::env::current_dir().map(|cwd| cwd.to_string_lossy().into_owned()).unwrap_or_default(),
        "profile": options.profile,
        "profile_title": profile.get("title").and_then(Value::as_str).unwrap_or(&options.profile),
        // What the operator asked for, so the exports and a rescan can repeat it.
        "options": json!({
            "skip_checks": excluded.iter().collect::<Vec<_>>(),
            "ca_bundle": options.ca_bundle,
            "sarif": options.sarif,
        }),
        "skipped_checks": excluded.iter().collect::<Vec<_>>(),
        "scores": scores,
        "assets": assets,
        "results": results,
        "scan_errors": scan_errors,
        "deadlines_soon": soon,
        "deadlines_overdue": overdue,
        "planning_milestones": milestones(&deadline_data),
        "deadline_notes": deadline_data.get("notes").cloned().unwrap_or(json!([])),
        "deadline_verified_on": deadline_data.get("verified_on").cloned().unwrap_or(Value::Null),
        "regulatory_coverage": coverage(&results),
        "agility": agility(&results),
        "executive": executive(&assets, &results, &scores),
    });
    crate::locate::apply(&mut report, options.sites.as_deref().map(std::path::Path::new), options.geoip.as_deref())?;
    Ok(report)
}

/// The check ids to leave out, after each is confirmed to be a check this release knows.
fn excluded_checks(ids: &[String]) -> Result<std::collections::BTreeSet<String>, String> {
    let known: std::collections::BTreeSet<String> = catalog::load_checks(None).into_iter().map(|check| check.id).collect();
    let unknown: Vec<&str> = ids.iter().filter(|id| !known.contains(*id)).map(String::as_str).collect();
    if let Some(first) = unknown.first() {
        return Err(format!("unknown check {first}; run `kalpqc checks` for the ids"));
    }
    Ok(ids.iter().cloned().collect())
}

fn evaluate_checks(assets: &[Asset], checks: &[Check], excluded: &std::collections::BTreeSet<String>) -> Vec<ControlResult> {
    let mut results = Vec::new();
    for asset in assets {
        for check in checks {
            if !check.applies_to.iter().any(|kind| kind == &asset.kind) {
                continue;
            }
            if excluded.contains(&check.id) {
                // An excluded check is not run. It is recorded as skipped, so that a diff does
                // not read a leaving-out as a fix.
                results.push(result_row(asset, check, "skipped", "Excluded on this run by --skip-check.".to_string()));
                continue;
            }
            results.push(evaluate_one(asset, check));
        }
    }
    results
}

fn evaluate_one(asset: &Asset, check: &Check) -> ControlResult {
    let (status, reason) = if check.requires.as_ref().is_some_and(|cond| !evaluate(Some(cond), &asset.facts)) {
        ("skipped", "Required evidence was not available.".to_string())
    } else if evaluate(check.pass_if.as_ref(), &asset.facts) {
        ("verified", format!("Control verified. {}", explain(check.pass_if.as_ref(), &asset.facts)))
    } else {
        ("failed", format!("{} Observed: {}", check.plain, explain(check.pass_if.as_ref(), &asset.facts)))
    };
    result_row(asset, check, status, reason)
}

fn result_row(asset: &Asset, check: &Check, status: &str, reason: String) -> ControlResult {
    ControlResult {
        check_id: check.id.clone(),
        title: check.title.clone(),
        asset_id: asset.asset_id.clone(),
        asset_name: asset.name.clone(),
        status: status.into(),
        severity: check.severity.clone(),
        category: check.category.clone(),
        reason,
        remediation: check.remediation.clone(),
        standards: check.standards.clone(),
        plain: check.plain.clone(),
        deadline_date: check.deadline_date.clone(),
        references: catalog::references_for(&check.id),
        mapping_note: catalog::unmapped_note(&check.id),
        fingerprint: format!("{}|{}", check.id, asset.asset_id),
    }
}

fn score(results: &[ControlResult], scanned: bool) -> Value {
    let weight = |severity: &str| match severity {
        "critical" => 12,
        "high" => 7,
        "medium" => 3,
        "low" => 1,
        _ => 0,
    };
    let score_of = |rows: Vec<&ControlResult>| -> Value {
        // An empty assessment is not a perfect score.
        if !scanned {
            return Value::Null;
        }
        let applicable: Vec<_> = rows.into_iter().filter(|row| row.status == "verified" || row.status == "failed").collect();
        if applicable.is_empty() {
            return json!(100);
        }
        let total: i32 = applicable.iter().map(|row| weight(&row.severity)).sum();
        let lost: i32 = applicable.iter().filter(|row| row.status == "failed").map(|row| weight(&row.severity)).sum();
        json!(if total == 0 { 100 } else { (100.0 * (1.0 - lost as f64 / total as f64)).round() as i32 })
    };
    json!({
        "readiness": score_of(results.iter().collect()),
        "weak_today": score_of(results.iter().filter(|row| row.category == "weak-today").collect()),
        "quantum_risk": score_of(results.iter().filter(|row| row.category == "quantum-risk").collect()),
        "verified": results.iter().filter(|row| row.status == "verified").count(),
        "failed": results.iter().filter(|row| row.status == "failed").count(),
        "skipped": results.iter().filter(|row| row.status == "skipped").count(),
        "empty": !scanned,
    })
}

/// Split deadlines into the next window and dates that have already passed.
pub fn deadline_hits(assets: &[Asset], data: &Value, today: time::Date) -> (Vec<Value>, Vec<Value>) {
    let horizon = data.get("horizon_days").and_then(Value::as_i64).unwrap_or(90);
    let end = today + Duration::days(horizon);
    let mut soon = Vec::new();
    let mut overdue = Vec::new();
    for item in data.get("deadlines").and_then(Value::as_array).into_iter().flatten() {
        let Some(date) = item.get("date").and_then(Value::as_str).and_then(parse_date) else {
            continue;
        };
        // Yesterday is overdue. Day 91 is outside the next-90-days window.
        if date > end {
            continue;
        }
        let hits: Vec<String> = assets.iter().filter(|asset| asset_hits(item, asset)).map(|asset| asset.name.clone()).collect();
        let row = json!({
            "id": item.get("id"),
            "date": item.get("date"),
            "days_remaining": (date - today).whole_days(),
            "title": item.get("title"),
            "plain": item.get("plain").and_then(Value::as_str).unwrap_or("").trim(),
            "severity": item.get("severity"),
            "source": item.get("source"),
            "assets": hits,
            "asset_count": hits.len(),
        });
        if date < today {
            overdue.push(row);
        } else {
            soon.push(row);
        }
    }
    soon.sort_by(|a, b| a.get("date").and_then(Value::as_str).cmp(&b.get("date").and_then(Value::as_str)));
    overdue.sort_by(|a, b| a.get("date").and_then(Value::as_str).cmp(&b.get("date").and_then(Value::as_str)));
    (soon, overdue)
}

/// Mark HISTORY-DIFF failed after a history write did not succeed.
pub fn mark_history_unrecorded(report: &mut Value) {
    if let Some(assets) = report.get_mut("assets").and_then(Value::as_array_mut) {
        for asset in assets {
            if asset.get("kind").and_then(Value::as_str) == Some("inventory") {
                asset["facts"]["history.enabled"] = json!(false);
            }
        }
    }
    if let Some(results) = report.get_mut("results").and_then(Value::as_array_mut) {
        for row in results {
            if row.get("check_id").and_then(Value::as_str) == Some("HISTORY-DIFF") {
                row["status"] = json!("failed");
                row["reason"] = json!("Local run history was not recorded, so this scan cannot be compared with a baseline.");
            }
        }
    }
    let scanned = report.get("assets").and_then(Value::as_array).map(|assets| assets.iter().any(|asset| asset.get("kind").and_then(Value::as_str) != Some("inventory"))).unwrap_or(false);
    let results: Vec<ControlResult> = report.get("results").and_then(Value::as_array).into_iter().flatten().filter_map(|row| serde_json::from_value(row.clone()).ok()).collect();
    report["scores"] = score(&results, scanned);
}

fn asset_hits(item: &Value, asset: &Asset) -> bool {
    let applies: Vec<&str> = item.get("applies_to").and_then(Value::as_array).map(|rows| rows.iter().filter_map(Value::as_str).collect()).unwrap_or_default();
    if !applies.is_empty() && !applies.iter().any(|kind| *kind == asset.kind) {
        return false;
    }
    item.get("match").is_some_and(|cond| evaluate(Some(cond), &asset.facts))
}

fn milestones(data: &Value) -> Vec<Value> {
    data.get("deadlines")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|item| item.get("milestone").and_then(Value::as_bool) == Some(true))
        .cloned()
        .collect()
}

fn coverage(results: &[ControlResult]) -> Value {
    let mut grouped = Map::new();
    for name in ["NIST", "RBI", "CERT-In", "DST", "CCA"] {
        grouped.insert(name.into(), json!([]));
    }
    for row in results {
        if row.status != "failed" && row.status != "verified" {
            continue;
        }
        for reference in &row.references {
            let framework = reference.get("framework").and_then(Value::as_str).unwrap_or("");
            let Some(list) = grouped.get_mut(framework).and_then(Value::as_array_mut) else { continue };
            list.push(json!({
                "clause": reference.get("clause"),
                "title": reference.get("title"),
                "status": reference.get("status"),
                "check": row.check_id,
                "result": row.status,
            }));
        }
    }
    Value::Object(grouped)
}

fn agility(results: &[ControlResult]) -> Value {
    let failed = results.iter().filter(|row| row.category == "agility" && row.status == "failed").count();
    json!({
        "notice": "Agility checks ask how hard an algorithm change would be if a break arrives sooner than planned. They do not claim that a named algorithm is broken.",
        "failed": failed,
    })
}

fn executive(assets: &[Asset], results: &[ControlResult], scores: &Value) -> Value {
    let scanned: Vec<_> = assets.iter().filter(|asset| asset.kind != "inventory").collect();
    let quantum: Vec<String> = scanned.iter().filter(|asset| {
        let key = asset.facts.get("cert.key_type").and_then(Value::as_str).unwrap_or("");
        matches!(key, "RSA" | "EC" | "DSA" | "Ed25519" | "Ed448")
            || asset.facts.get("tls.pq_hybrid").and_then(Value::as_bool) == Some(false)
            || asset.facts.get("ssh.pq_hybrid").and_then(Value::as_bool) == Some(false)
            || asset.facts.get("code.quantum_vulnerable").and_then(Value::as_bool) == Some(true)
    }).map(|asset| asset.name.clone()).collect();
    // Day 0 through day 60 are expiring. Negative days are already expired.
    let expiring: Vec<String> = scanned.iter().filter(|asset| {
        asset.facts.get("cert.days_remaining").and_then(Value::as_i64).is_some_and(|days| (0..=60).contains(&days))
    }).map(|asset| asset.name.clone()).collect();
    let expired: Vec<String> = scanned.iter().filter(|asset| {
        asset.facts.get("cert.days_remaining").and_then(Value::as_i64).is_some_and(|days| days < 0)
    }).map(|asset| asset.name.clone()).collect();
    let breaches = results.iter().filter(|row| {
        row.status == "failed" && row.references.iter().any(|reference| {
            reference.get("status").and_then(Value::as_str) == Some("binding")
                && reference.get("clause").and_then(Value::as_str).is_some_and(|clause| clause.contains("Para 24") || clause.contains("Para 140"))
        })
    }).count();
    let mut actions = Vec::new();
    if breaches > 0 {
        actions.push(format!("Replace weak or outdated protection on {breaches} checked items that do not meet the bank directions for strong, current protection."));
    }
    if !expired.is_empty() {
        actions.push(format!("Replace {} certificate(s) that have already expired.", expired.len()));
    }
    if !expiring.is_empty() {
        actions.push(format!("Renew {} certificate(s) that expire within 60 days, well before they lapse.", expiring.len()));
    }
    if !quantum.is_empty() {
        actions.push(format!("List {} system(s) that still rely on older protection a future quantum computer could break, and start with customer-facing and payment systems.", quantum.len()));
    }
    actions.push("Keep the inventory of protection in use current and repeat this review. A baseline inventory of critical systems is recommended by 31 December 2027.".into());
    json!({
        "readiness": scores.get("readiness"),
        "systems_scanned": scanned.iter().map(|asset| asset.name.clone()).collect::<std::collections::BTreeSet<_>>().len(),
        "quantum_vulnerable_systems": quantum.len(),
        "certificates_expiring_soon": expiring.len(),
        "certificates_expired": expired.len(),
        "direction_breaches": breaches,
        "actions": actions,
        "quantum_names": quantum.into_iter().take(8).collect::<Vec<_>>(),
        "expiring_names": expiring.into_iter().take(8).collect::<Vec<_>>(),
        "expired_names": expired.into_iter().take(8).collect::<Vec<_>>(),
    })
}

/// Require the report fields that later commands print or draft from.
pub fn validate_report(report: &Value) -> Result<(), String> {
    // A baseline may omit schema_version. A present version must be one this release can read.
    if let Some(version) = report.get("schema_version") {
        let version = version.as_str().ok_or("report schema_version must be a string")?;
        if !matches!(version, "1" | "1.0" | "1.0.0") {
            return Err(format!("unsupported report schema version {version}"));
        }
    }
    let scores = report.get("scores").ok_or("report is missing scores")?;
    if scores.get("verified").and_then(Value::as_u64).is_none() || scores.get("failed").and_then(Value::as_u64).is_none() {
        return Err("report scores are missing verified or failed counts".into());
    }
    if report.get("assets").and_then(Value::as_array).is_none() {
        return Err("report is missing assets".into());
    }
    if report.get("results").and_then(Value::as_array).is_none() {
        return Err("report is missing results".into());
    }
    let executive = report.get("executive").ok_or("report is missing executive")?;
    for key in ["quantum_vulnerable_systems", "certificates_expiring_soon", "direction_breaches"] {
        if executive.get(key).and_then(Value::as_u64).is_none() {
            return Err(format!("executive.{key} must be a number"));
        }
    }
    check_readiness(executive.get("readiness"), "executive.readiness")?;
    check_readiness(scores.get("readiness"), "scores.readiness")?;
    Ok(())
}

/// Readiness is null for an empty assessment, or an integer from 0 to 100.
fn check_readiness(value: Option<&Value>, field: &str) -> Result<(), String> {
    match value {
        None => Err(format!("{field} is missing")),
        Some(Value::Null) => Ok(()),
        Some(Value::Number(number)) if number.as_i64().is_some_and(|score| (0..=100).contains(&score)) => Ok(()),
        Some(_) => Err(format!("{field} must be null or an integer from 0 to 100")),
    }
}

fn parse_date(text: &str) -> Option<time::Date> {
    let format = time::format_description::parse_borrowed::<2>("[year]-[month]-[day]").ok()?;
    time::Date::parse(text, &format).ok()
}

fn default_ports(kind: &str) -> Vec<u16> {
    match kind {
        "ssh" => vec![22],
        "http" => vec![80],
        "auto" => vec![443, 22],
        _ => vec![443],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Asset;

    #[test]
    fn review_01_missing_root_and_empty_scan_are_not_perfect() {
        let missing = run_scan(&[], &ScanOptions {
            profile: "bank-baseline".into(),
            paths: vec!["/no/such/kalpqc-root".into()],
            timeout: 1.0,
            dns: false,
            sites: None,
            geoip: None,
            history_recorded: false,
            today: None,
            path_spellings: Vec::new(), path_map: Vec::new(),
            skip_checks: Vec::new(), ca_bundle: None, sarif: false,
        });
        assert!(missing.unwrap_err().contains("does not exist"));
        let dir = tempfile::tempdir().unwrap();
        let empty = run_scan(&[], &ScanOptions {
            profile: "bank-baseline".into(),
            paths: vec![dir.path().to_string_lossy().into_owned()],
            timeout: 1.0,
            dns: false,
            sites: None,
            geoip: None,
            history_recorded: false,
            today: None,
            path_spellings: Vec::new(), path_map: Vec::new(),
            skip_checks: Vec::new(), ca_bundle: None, sarif: false,
        }).unwrap();
        assert_eq!(empty["scores"]["empty"], true);
        assert!(empty["scores"]["readiness"].is_null());
    }

    #[test]
    fn review_11_duplicate_paths_count_once() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../samples/local/certs/rsa2048.crt");
        let path = root.to_string_lossy().into_owned();
        let report = run_scan(&[], &ScanOptions {
            profile: "bank-baseline".into(),
            paths: vec![path.clone(), path],
            timeout: 1.0,
            dns: false,
            sites: None,
            geoip: None,
            history_recorded: true,
            today: None,
            path_spellings: Vec::new(), path_map: Vec::new(),
            skip_checks: Vec::new(), ca_bundle: None, sarif: false,
        }).unwrap();
        let assets = report["assets"].as_array().unwrap();
        let files: Vec<_> = assets.iter().filter(|asset| asset["kind"] == "file").collect();
        assert_eq!(files.len(), 1);
        assert_eq!(report["executive"]["systems_scanned"], 1);
    }

    #[test]
    fn review_17_deadline_window_bounds() {
        let today = time::Date::from_calendar_date(2026, time::Month::December, 20).unwrap();
        let data = json!({
            "horizon_days": 90,
            "deadlines": [
                {"id": "yesterday", "date": "2026-12-19", "title": "yesterday"},
                {"id": "today", "date": "2026-12-20", "title": "today"},
                {"id": "day91", "date": "2027-03-21", "title": "day91"}
            ]
        });
        let (soon, overdue) = deadline_hits(&[], &data, today);
        assert_eq!(overdue.len(), 1);
        assert_eq!(overdue[0]["id"], "yesterday");
        assert_eq!(soon.len(), 1);
        assert_eq!(soon[0]["id"], "today");
    }

    #[test]
    fn review_18_executive_splits_expired_from_expiring() {
        let mut expired = Asset::new("file:old", "file", "old");
        expired.set("cert.days_remaining", -1);
        let mut today = Asset::new("file:now", "file", "now");
        today.set("cert.days_remaining", 0);
        let mut soon = Asset::new("file:soon", "file", "soon");
        soon.set("cert.days_remaining", 60);
        let mut later = Asset::new("file:later", "file", "later");
        later.set("cert.days_remaining", 61);
        let scores = json!({"readiness": 50});
        let summary = executive(&[expired, today, soon, later], &[], &scores);
        assert_eq!(summary["certificates_expired"], 1);
        assert_eq!(summary["certificates_expiring_soon"], 2);
        let actions = summary["actions"].as_array().unwrap().iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ");
        assert!(actions.contains("already expired"));
        assert!(actions.contains("expire within 60 days"));
    }

    #[test]
    fn review_m_declared_protocol_is_not_overridden_by_port() {
        let tls_on_ssh_port = dispatch("tls", 22);
        assert!(tls_on_ssh_port.tls);
        assert!(!tls_on_ssh_port.ssh);
        let ssh_on_tls_port = dispatch("ssh", 443);
        assert!(ssh_on_tls_port.ssh);
        assert!(!ssh_on_tls_port.tls);
        let auto_ssh = dispatch("auto", 22);
        assert!(auto_ssh.ssh);
        assert!(!auto_ssh.tls);
    }

    #[test]
    fn review_i_readiness_type_and_range_are_checked() {
        let mut report = json!({
            "scores": {"verified": 0, "failed": 0, "readiness": null},
            "assets": [],
            "results": [],
            "executive": {"readiness": null, "quantum_vulnerable_systems": 0, "certificates_expiring_soon": 0, "direction_breaches": 0}
        });
        assert!(validate_report(&report).is_ok());
        report["executive"]["readiness"] = json!("invalid");
        assert!(validate_report(&report).unwrap_err().contains("executive.readiness"));
        report["executive"]["readiness"] = json!(140);
        assert!(validate_report(&report).is_err());
    }
}

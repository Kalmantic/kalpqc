//! Collect evidence, then evaluate declarative checks against the facts.

use crate::catalog;
use crate::code::collect_code;
use crate::dns::collect_dns;
use crate::files::collect_files;
use crate::http::collect_http;
use crate::matcher::{evaluate, explain};
use crate::model::{Asset, Check, ControlResult, Target};
use crate::ssh::collect_ssh;
use crate::tls::collect_tls;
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
    let timeout = StdDuration::from_secs_f64(options.timeout.max(1.0));
    let mut assets = Vec::new();
    let mut paths = options.paths.clone();
    let mut dns_seen = std::collections::BTreeSet::new();
    for target in targets {
        if target.kind == "path" {
            paths.push(target.host.clone());
            continue;
        }
        let ports = if target.ports.is_empty() { default_ports(&target.kind) } else { target.ports.clone() };
        for port in ports {
            if collectors.iter().any(|item| item == "tls") && target.kind != "ssh" && port != 22 {
                let tls = collect_tls(&target.host, port, timeout);
                let reachable = tls.facts.get("tls.reachable").and_then(Value::as_bool) == Some(true);
                if reachable || target.kind == "tls" || target.kind == "auto" {
                    assets.push(tls);
                }
            }
            if collectors.iter().any(|item| item == "ssh") && (port == 22 || target.kind == "ssh") {
                let ssh = collect_ssh(&target.host, port, timeout);
                let reachable = ssh.facts.get("ssh.reachable").and_then(Value::as_bool) == Some(true);
                if reachable || target.kind == "ssh" {
                    assets.push(ssh);
                }
            }
            // HTTP headers are read with GET only. Port 22 is SSH, not HTTP.
            if collectors.iter().any(|item| item == "http") && port != 22 && target.kind != "ssh" {
                assets.push(collect_http(&target.host, port, timeout, port != 80));
            }
        }
        // DNS checks use the system resolver and only the named domain.
        if options.dns && collectors.iter().any(|item| item == "dns") && target.host.parse::<std::net::IpAddr>().is_err() && dns_seen.insert(target.host.clone()) {
            assets.push(collect_dns(&target.host, timeout));
        }
    }
    for path in &paths {
        if collectors.iter().any(|item| item == "files") {
            assets.extend(collect_files(path));
        }
        if collectors.iter().any(|item| item == "code") {
            assets.extend(collect_code(path));
        }
    }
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
    inventory.set("history.enabled", true);
    assets.push(inventory);

    let results = evaluate_checks(&assets, &checks);
    let scores = score(&results);
    let deadline_data = catalog::deadlines();
    let mut report = json!({
        "tool": "kalpqc",
        "tool_version": crate::VERSION,
        "generated_at": OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
        "profile": options.profile,
        "profile_title": profile.get("title").and_then(Value::as_str).unwrap_or(&options.profile),
        "scores": scores,
        "assets": assets,
        "results": results,
        "deadlines_soon": deadline_hits(&assets, &deadline_data),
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

fn evaluate_checks(assets: &[Asset], checks: &[Check]) -> Vec<ControlResult> {
    let mut results = Vec::new();
    for asset in assets {
        for check in checks {
            if !check.applies_to.iter().any(|kind| kind == &asset.kind) {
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

fn score(results: &[ControlResult]) -> Value {
    let weight = |severity: &str| match severity {
        "critical" => 12,
        "high" => 7,
        "medium" => 3,
        "low" => 1,
        _ => 0,
    };
    let score_of = |rows: Vec<&ControlResult>| {
        let applicable: Vec<_> = rows.into_iter().filter(|row| row.status == "verified" || row.status == "failed").collect();
        if applicable.is_empty() {
            return 100;
        }
        let total: i32 = applicable.iter().map(|row| weight(&row.severity)).sum();
        let lost: i32 = applicable.iter().filter(|row| row.status == "failed").map(|row| weight(&row.severity)).sum();
        if total == 0 { 100 } else { (100.0 * (1.0 - lost as f64 / total as f64)).round() as i32 }
    };
    json!({
        "readiness": score_of(results.iter().collect()),
        "weak_today": score_of(results.iter().filter(|row| row.category == "weak-today").collect()),
        "quantum_risk": score_of(results.iter().filter(|row| row.category == "quantum-risk").collect()),
        "verified": results.iter().filter(|row| row.status == "verified").count(),
        "failed": results.iter().filter(|row| row.status == "failed").count(),
        "skipped": results.iter().filter(|row| row.status == "skipped").count(),
    })
}

fn deadline_hits(assets: &[Asset], data: &Value) -> Vec<Value> {
    let today = OffsetDateTime::now_utc().date();
    let horizon = data.get("horizon_days").and_then(Value::as_i64).unwrap_or(90);
    let end = today + Duration::days(horizon);
    let mut rows = Vec::new();
    for item in data.get("deadlines").and_then(Value::as_array).into_iter().flatten() {
        let Some(date) = item.get("date").and_then(Value::as_str).and_then(parse_date) else {
            continue;
        };
        if date > end {
            continue;
        }
        let hits: Vec<String> = assets.iter().filter(|asset| asset_hits(item, asset)).map(|asset| asset.name.clone()).collect();
        rows.push(json!({
            "id": item.get("id"),
            "date": item.get("date"),
            "days_remaining": (date - today).whole_days(),
            "title": item.get("title"),
            "plain": item.get("plain").and_then(Value::as_str).unwrap_or("").trim(),
            "severity": item.get("severity"),
            "source": item.get("source"),
            "assets": hits,
            "asset_count": hits.len(),
        }));
    }
    rows.sort_by(|a, b| a.get("date").and_then(Value::as_str).cmp(&b.get("date").and_then(Value::as_str)));
    rows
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
    let expiring: Vec<String> = scanned.iter().filter(|asset| {
        asset.facts.get("cert.days_remaining").and_then(Value::as_i64).is_some_and(|days| days <= 60)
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
        "direction_breaches": breaches,
        "actions": actions,
        "quantum_names": quantum.into_iter().take(8).collect::<Vec<_>>(),
        "expiring_names": expiring.into_iter().take(8).collect::<Vec<_>>(),
    })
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

//! Diff two scan reports for continuous monitoring.
//! The diff names new weak crypto, fixed items, certificates nearing expiry,
//! and assets newly hit by a date in deadlines.yaml.

use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Certificates at or under this many days are listed as nearing expiry.
pub const EXPIRY_DAYS: i64 = 60;

/// Compare a previous report with the current report.
pub fn diff_reports(previous: &Value, current: &Value) -> Value {
    let before = failed_keys(previous);
    let current_status = status_map(current);
    let new_weak: Vec<Value> = failed_rows(current).into_iter().filter(|row| {
        let key = row_key(row);
        !before.contains(&key) && weak_category(row)
    }).map(brief).collect();
    // A fix needs the same asset and check to be verified now.
    let mut fixed = Vec::new();
    let mut missing = Vec::new();
    let mut skipped = Vec::new();
    for row in failed_rows(previous) {
        match current_status.get(&row_key(row)).map(String::as_str) {
            Some("verified") => fixed.push(brief(row)),
            Some("skipped") => skipped.push(brief(row)),
            Some("failed") => {}
            _ => missing.push(brief(row)),
        }
    }
    let previous_expiring = expiring_ids(previous);
    let certs: Vec<Value> = expiring_assets(current).into_iter().map(|(id, name, days)| {
        json!({"asset_id": id, "asset_name": name, "days_remaining": days, "newly": !previous_expiring.contains(&id)})
    }).collect();
    let expired: Vec<Value> = expired_assets(current).into_iter().map(|(id, name, days)| {
        json!({"asset_id": id, "asset_name": name, "days_remaining": days})
    }).collect();
    let previous_deadlines = deadline_keys(previous);
    let newly_hit: Vec<Value> = deadline_rows(current).into_iter().filter(|row| !previous_deadlines.contains(&deadline_key(row))).collect();
    json!({
        "new_weak_crypto": new_weak,
        "fixed": fixed,
        "missing": missing,
        "skipped": skipped,
        "certs_nearing_expiry": certs,
        "certs_expired": expired,
        "newly_hit_deadlines": newly_hit,
    })
}

fn status_map(report: &Value) -> std::collections::BTreeMap<String, String> {
    report.get("results").and_then(Value::as_array).into_iter().flatten().map(|row| {
        (row_key(row), row["status"].as_str().unwrap_or("").to_string())
    }).collect()
}

fn failed_rows(report: &Value) -> Vec<&Value> {
    report.get("results").and_then(Value::as_array).into_iter().flatten().filter(|row| row["status"] == "failed").collect()
}

fn failed_keys(report: &Value) -> BTreeSet<String> {
    failed_rows(report).into_iter().map(row_key).collect()
}

fn row_key(row: &Value) -> String {
    format!("{}|{}", row["check_id"].as_str().unwrap_or(""), row["asset_id"].as_str().unwrap_or(""))
}

fn weak_category(row: &Value) -> bool {
    matches!(row["category"].as_str(), Some("weak-today") | Some("quantum-risk"))
}

fn brief(row: &Value) -> Value {
    json!({
        "check_id": row["check_id"],
        "asset_id": row["asset_id"],
        "asset_name": row["asset_name"],
        "severity": row["severity"],
        "category": row["category"],
        "plain": row["plain"],
    })
}

fn expiring_assets(report: &Value) -> Vec<(String, String, i64)> {
    let mut rows = Vec::new();
    for asset in report.get("assets").and_then(Value::as_array).into_iter().flatten() {
        let Some(days) = asset["facts"]["cert.days_remaining"].as_i64() else { continue };
        // Expired certificates are listed separately. Day 0 is still expiring.
        if (0..=EXPIRY_DAYS).contains(&days) {
            rows.push((
                asset["asset_id"].as_str().unwrap_or("").to_string(),
                asset["name"].as_str().unwrap_or("").to_string(),
                days,
            ));
        }
    }
    rows
}

fn expired_assets(report: &Value) -> Vec<(String, String, i64)> {
    let mut rows = Vec::new();
    for asset in report.get("assets").and_then(Value::as_array).into_iter().flatten() {
        let Some(days) = asset["facts"]["cert.days_remaining"].as_i64() else { continue };
        if days < 0 {
            rows.push((
                asset["asset_id"].as_str().unwrap_or("").to_string(),
                asset["name"].as_str().unwrap_or("").to_string(),
                days,
            ));
        }
    }
    rows
}

fn expiring_ids(report: &Value) -> BTreeSet<String> {
    expiring_assets(report).into_iter().map(|row| row.0).collect()
}

fn deadline_rows(report: &Value) -> Vec<Value> {
    let mut rows = Vec::new();
    for item in report.get("deadlines_soon").and_then(Value::as_array).into_iter().flatten() {
        let id = item["id"].as_str().unwrap_or("");
        let date = item["date"].as_str().unwrap_or("");
        let title = item["title"].as_str().unwrap_or("");
        for asset in item["assets"].as_array().into_iter().flatten() {
            let name = asset.as_str().unwrap_or("");
            if name.is_empty() {
                continue;
            }
            rows.push(json!({"deadline_id": id, "date": date, "title": title, "asset": name}));
        }
    }
    rows
}

fn deadline_keys(report: &Value) -> BTreeSet<String> {
    deadline_rows(report).into_iter().map(|row| deadline_key(&row)).collect()
}

fn deadline_key(row: &Value) -> String {
    format!("{}|{}", row["deadline_id"].as_str().unwrap_or(""), row["asset"].as_str().unwrap_or(""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_lists_new_fixed_expiry_and_deadlines() {
        let previous = json!({
            "results": [{"check_id":"KQ-TLS-002","asset_id":"tls:a:443","asset_name":"a:443","status":"failed","severity":"high","category":"weak-today","plain":"TLS 1.0"}],
            "assets": [{"asset_id":"tls:a:443","name":"a:443","facts":{"cert.days_remaining": 90}}],
            "deadlines_soon": []
        });
        let current = json!({
            "results": [
                {"check_id":"KQ-TLS-002","asset_id":"tls:a:443","asset_name":"a:443","status":"verified","severity":"high","category":"weak-today","plain":"TLS 1.0"},
                {"check_id":"KQ-TLS-011","asset_id":"tls:a:443","asset_name":"a:443","status":"failed","severity":"critical","category":"weak-today","plain":"RSA-1024"}
            ],
            "assets": [{"asset_id":"tls:a:443","name":"a:443","facts":{"cert.days_remaining": 12}}],
            "deadlines_soon": [{"id":"cca-rsa","date":"2027-01-01","title":"RSA issuance","assets":["a:443"]}]
        });
        let delta = diff_reports(&previous, &current);
        assert_eq!(delta["new_weak_crypto"].as_array().unwrap().len(), 1);
        assert_eq!(delta["fixed"].as_array().unwrap().len(), 1);
        assert_eq!(delta["certs_nearing_expiry"][0]["newly"], true);
        assert_eq!(delta["newly_hit_deadlines"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn review_02_moved_or_skipped_results_are_not_fixes() {
        let previous = json!({
            "results": [{"check_id":"KQ-FILE-002","asset_id":"file:old.crt","asset_name":"old.crt","status":"failed","severity":"high","category":"weak-today","plain":"weak"}],
            "assets": [],
            "deadlines_soon": []
        });
        let moved = json!({
            "results": [{"check_id":"KQ-FILE-002","asset_id":"file:new.crt","asset_name":"new.crt","status":"failed","severity":"high","category":"weak-today","plain":"weak"}],
            "assets": [],
            "deadlines_soon": []
        });
        let skipped = json!({
            "results": [{"check_id":"KQ-FILE-002","asset_id":"file:old.crt","asset_name":"old.crt","status":"skipped","severity":"high","category":"weak-today","plain":"weak"}],
            "assets": [],
            "deadlines_soon": []
        });
        let verified = json!({
            "results": [{"check_id":"KQ-FILE-002","asset_id":"file:old.crt","asset_name":"old.crt","status":"verified","severity":"high","category":"weak-today","plain":"weak"}],
            "assets": [],
            "deadlines_soon": []
        });
        assert_eq!(diff_reports(&previous, &moved)["fixed"].as_array().unwrap().len(), 0);
        assert_eq!(diff_reports(&previous, &moved)["missing"].as_array().unwrap().len(), 1);
        assert_eq!(diff_reports(&previous, &skipped)["fixed"].as_array().unwrap().len(), 0);
        assert_eq!(diff_reports(&previous, &skipped)["skipped"].as_array().unwrap().len(), 1);
        assert_eq!(diff_reports(&previous, &verified)["fixed"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn review_18_expired_certs_are_not_nearing_expiry() {
        let report = |days: i64| json!({
            "results": [],
            "assets": [{"asset_id":"file:a","name":"a","facts":{"cert.days_remaining": days}}],
            "deadlines_soon": []
        });
        let empty = json!({"results": [], "assets": [], "deadlines_soon": []});
        assert_eq!(diff_reports(&empty, &report(-1))["certs_expired"].as_array().unwrap().len(), 1);
        assert_eq!(diff_reports(&empty, &report(-1))["certs_nearing_expiry"].as_array().unwrap().len(), 0);
        assert_eq!(diff_reports(&empty, &report(0))["certs_nearing_expiry"].as_array().unwrap().len(), 1);
        assert_eq!(diff_reports(&empty, &report(60))["certs_nearing_expiry"].as_array().unwrap().len(), 1);
        assert_eq!(diff_reports(&empty, &report(61))["certs_nearing_expiry"].as_array().unwrap().len(), 0);
    }
}

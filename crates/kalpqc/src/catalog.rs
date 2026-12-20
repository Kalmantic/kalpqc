//! Load checks, profiles, mappings, and deadlines.
//! The YAML files are the source of truth. Dates and clauses stay out of code.

use crate::model::Check;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

const TLS: &str = include_str!("../../../checks/tls.yaml");
const SSH: &str = include_str!("../../../checks/ssh.yaml");
const SURFACE: &str = include_str!("../../../checks/surface.yaml");
const AGILITY: &str = include_str!("../../../checks/agility.yaml");
const INVENTORY: &str = include_str!("../../../checks/inventory.yaml");
const MAPPINGS: &str = include_str!("../../../data/mappings.yaml");
const DEADLINES: &str = include_str!("../../../data/deadlines.yaml");
const BANK: &str = include_str!("../../../profiles/bank-baseline.yaml");
const TLS_HYGIENE: &str = include_str!("../../../profiles/tls-hygiene.yaml");
const PQC: &str = include_str!("../../../profiles/pqc-readiness.yaml");
const RBI: &str = include_str!("../../../profiles/rbi-qsafe.yaml");

pub fn mappings() -> Value {
    yaml_to_json(MAPPINGS)
}

pub fn deadlines() -> Value {
    yaml_to_json(DEADLINES)
}

pub fn profiles() -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for raw in [BANK, TLS_HYGIENE, PQC, RBI] {
        let value = yaml_to_json(raw);
        if let Some(id) = value.get("id").and_then(Value::as_str) {
            out.insert(id.to_string(), value);
        }
    }
    out
}

/// Built-in checks plus deadline controls, with later pack files able to override.
pub fn load_checks(extra_dir: Option<&Path>) -> Vec<Check> {
    let mut checks = Vec::new();
    for raw in [TLS, SSH, SURFACE, AGILITY, INVENTORY] {
        checks.extend(parse_checks(&yaml_to_json(raw)));
    }
    if let Some(dir) = extra_dir {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut paths: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
            paths.sort();
            for path in paths {
                if path.extension().and_then(|ext| ext.to_str()) == Some("yaml") {
                    if let Ok(text) = std::fs::read_to_string(&path) {
                        checks.extend(parse_checks(&yaml_to_json(&text)));
                    }
                }
            }
        }
    }
    checks.extend(deadline_checks());
    let mut by_id = BTreeMap::new();
    for check in checks {
        by_id.insert(check.id.clone(), check);
    }
    by_id.into_values().collect()
}

pub fn select_checks(checks: Vec<Check>, profile: &Value) -> Vec<Check> {
    let categories: Vec<String> = profile
        .get("categories")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    checks
        .into_iter()
        .filter(|check| categories.is_empty() || categories.iter().any(|item| item == &check.category))
        .collect()
}

pub fn references_for(check_id: &str) -> Vec<Value> {
    let data = mappings();
    let sources = data.get("sources").cloned().unwrap_or(Value::Null);
    let Some(rows) = data.get("mappings").and_then(Value::as_array) else {
        return Vec::new();
    };
    for row in rows {
        if row.get("check").and_then(Value::as_str) != Some(check_id) {
            continue;
        }
        let mut refs = Vec::new();
        for item in row.get("maps_to").and_then(Value::as_array).into_iter().flatten() {
            let source_id = item.get("source").and_then(Value::as_str).unwrap_or("");
            let source = sources.get(source_id).cloned().unwrap_or(Value::Null);
            refs.push(serde_json::json!({
                "framework": framework_for(source_id),
                "source": source_id,
                "clause": item.get("clause").and_then(Value::as_str).unwrap_or(""),
                "title": source.get("title").and_then(Value::as_str).unwrap_or(source_id),
                "url": source.get("url").and_then(Value::as_str).unwrap_or(""),
                "status": item.get("status").and_then(Value::as_str).unwrap_or("advisory"),
                "strength": item.get("strength").and_then(Value::as_str).unwrap_or("supporting"),
            }));
        }
        return refs;
    }
    Vec::new()
}

pub fn unmapped_note(check_id: &str) -> String {
    let data = mappings();
    for row in data.get("unmapped").and_then(Value::as_array).into_iter().flatten() {
        if row.get("check").and_then(Value::as_str) == Some(check_id) {
            return row.get("note").and_then(Value::as_str).unwrap_or("unmapped").to_string();
        }
    }
    String::new()
}

pub fn framework_for(source_id: &str) -> &'static str {
    if source_id.starts_with("nist") {
        "NIST"
    } else if source_id.starts_with("rbi") {
        "RBI"
    } else if source_id.starts_with("certin") {
        "CERT-In"
    } else if source_id.starts_with("dst") {
        "DST"
    } else if source_id.starts_with("cca") {
        "CCA"
    } else {
        "Other"
    }
}

fn deadline_checks() -> Vec<Check> {
    let data = deadlines();
    let mut checks = Vec::new();
    for item in data.get("deadlines").and_then(Value::as_array).into_iter().flatten() {
        // Milestones are planning dates. They are listed, not scored per asset.
        if item.get("milestone").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let id = item.get("id").and_then(Value::as_str).unwrap_or("");
        let applies = item
            .get("applies_to")
            .and_then(Value::as_array)
            .map(|rows| rows.iter().filter_map(|row| row.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let standards = item
            .get("standards")
            .and_then(Value::as_array)
            .map(|rows| rows.iter().filter_map(|row| row.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        checks.push(Check {
            id: format!("KQ-DL-{id}"),
            title: item.get("title").and_then(Value::as_str).unwrap_or(id).to_string(),
            severity: item.get("severity").and_then(Value::as_str).unwrap_or("medium").to_string(),
            category: "deadline".into(),
            applies_to: applies,
            remediation: item.get("remediation").and_then(Value::as_str).unwrap_or("").trim().to_string(),
            standards,
            plain: item.get("plain").and_then(Value::as_str).unwrap_or("").trim().to_string(),
            requires: None,
            pass_if: Some(serde_json::json!({"not": item.get("match").cloned().unwrap_or(Value::Null)})),
            deadline_id: Some(id.to_string()),
            deadline_date: item.get("date").and_then(Value::as_str).map(str::to_string),
        });
    }
    checks
}

fn parse_checks(data: &Value) -> Vec<Check> {
    let rows = if let Some(list) = data.as_array() {
        list.clone()
    } else if let Some(list) = data.get("checks").and_then(Value::as_array) {
        list.clone()
    } else if data.get("id").is_some() {
        vec![data.clone()]
    } else {
        Vec::new()
    };
    rows.iter().map(check_from).collect()
}

fn check_from(row: &Value) -> Check {
    let applies = match row.get("applies_to") {
        Some(Value::String(text)) => vec![text.clone()],
        Some(Value::Array(items)) => items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect(),
        _ => Vec::new(),
    };
    let standards = row
        .get("standards")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    let title = row.get("title").and_then(Value::as_str).unwrap_or("").to_string();
    Check {
        id: row.get("id").and_then(Value::as_str).unwrap_or("").to_string(),
        title: title.clone(),
        severity: row.get("severity").and_then(Value::as_str).unwrap_or("medium").to_string(),
        category: row.get("category").and_then(Value::as_str).unwrap_or("weak-today").to_string(),
        applies_to: applies,
        remediation: row.get("remediation").and_then(Value::as_str).unwrap_or("").trim().to_string(),
        standards,
        plain: row.get("plain").and_then(Value::as_str).unwrap_or(&title).trim().to_string(),
        requires: row.get("requires").cloned(),
        pass_if: row.get("pass_if").cloned(),
        deadline_id: None,
        deadline_date: None,
    }
}

pub fn yaml_to_json(text: &str) -> Value {
    let yaml: serde_yaml::Value = serde_yaml::from_str(text).unwrap_or(serde_yaml::Value::Null);
    serde_json::to_value(yaml).unwrap_or(Value::Null)
}

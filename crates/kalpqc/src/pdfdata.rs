//! JSON blocks for the bank PDF renderer. This stub writes data only. It does not render a PDF.

use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::Path;

/// Build summary, detail, map, and topology blocks from a scan report.
pub fn build(report: &Value) -> Value {
    json!({
        "summary": report.get("executive").cloned().unwrap_or(json!({})),
        "detail": detail(report),
        "map": map_block(report),
        "topology": topology(report),
    })
}

/// Write pdf-data.json next to the other reports.
pub fn write(report: &Value, out: &Path) -> Result<(), String> {
    crate::engine::validate_report(report)?;
    std::fs::create_dir_all(out).map_err(|err| err.to_string())?;
    let text = serde_json::to_string_pretty(&build(report)).unwrap_or_default() + "\n";
    std::fs::write(out.join("pdf-data.json"), text).map_err(|err| err.to_string())
}

fn detail(report: &Value) -> Vec<Value> {
    report.get("results").and_then(Value::as_array).into_iter().flatten().filter(|row| row["status"] == "failed").cloned().collect()
}

fn map_block(report: &Value) -> Value {
    let mut counts: BTreeMap<String, Map<String, Value>> = BTreeMap::new();
    for row in report.get("results").and_then(Value::as_array).into_iter().flatten() {
        if row["status"] != "failed" {
            continue;
        }
        let asset_id = row.get("asset_id").and_then(Value::as_str).unwrap_or("");
        let site_id = site_id_for(report, asset_id).unwrap_or_else(|| "unknown".into());
        let severity = row.get("severity").and_then(Value::as_str).unwrap_or("info");
        let entry = counts.entry(site_id).or_default();
        let next = entry.get(severity).and_then(Value::as_u64).unwrap_or(0) + 1;
        entry.insert(severity.to_string(), json!(next));
    }
    let mut sites = Vec::new();
    for site in report.get("sites").and_then(Value::as_array).into_iter().flatten() {
        let id = site.get("id").and_then(Value::as_str).unwrap_or("");
        let mut row = site.clone();
        row["severity_counts"] = json!(counts.remove(id).unwrap_or_default());
        sites.push(row);
    }
    if let Some(unknown) = counts.remove("unknown") {
        sites.push(json!({"id": "unknown", "name": "unknown", "severity_counts": unknown}));
    }
    json!({ "sites": sites })
}

fn topology(report: &Value) -> Value {
    let mut zones = Vec::new();
    let mut links = Vec::new();
    for site in report.get("sites").and_then(Value::as_array).into_iter().flatten() {
        let id = site.get("id").and_then(Value::as_str).unwrap_or("");
        zones.push(json!({"id": id, "name": site.get("name"), "type": site.get("type")}));
    }
    for asset in report.get("assets").and_then(Value::as_array).into_iter().flatten() {
        let Some(site_id) = asset.get("site").and_then(|site| site.get("id")).and_then(Value::as_str) else { continue };
        let asset_id = asset.get("asset_id").and_then(Value::as_str).unwrap_or("");
        links.push(json!({"from": site_id, "to": asset_id, "kind": asset.get("kind")}));
    }
    json!({ "zones": zones, "links": links })
}

fn site_id_for(report: &Value, asset_id: &str) -> Option<String> {
    report.get("assets").and_then(Value::as_array).into_iter().flatten().find(|asset| asset.get("asset_id").and_then(Value::as_str) == Some(asset_id)).and_then(|asset| {
        asset.get("site").and_then(|site| site.get("id")).and_then(Value::as_str).map(str::to_string)
    })
}

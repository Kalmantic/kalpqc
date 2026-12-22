//! SARIF 2.1.0 output: the failed results of one scan, for code-scanning viewers.
//! One rule per check, one result per failed check on an asset. The rule ids are the stable
//! `check_id` values, and every result carries a partial fingerprint so a viewer can match it
//! across runs. Nothing is sent anywhere. The file is written beside the other outputs.

use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The URI base of a path relative to the directory the scan ran from.
const SRCROOT: &str = "%SRCROOT%";
const SCHEMA: &str = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json";

/// A SARIF log file for the failed results in `report`.
pub fn sarif(report: &Value) -> Value {
    let cwd = report.get("scan_cwd").and_then(Value::as_str).unwrap_or("");
    let failed: Vec<&Value> = report.get("results").and_then(Value::as_array).into_iter().flatten()
        .filter(|row| matches!(row.get("status").and_then(Value::as_str), Some("failed") | Some("error")))
        .collect();
    let assets: BTreeMap<&str, &Value> = report.get("assets").and_then(Value::as_array).into_iter().flatten()
        .filter_map(|asset| Some((asset.get("asset_id").and_then(Value::as_str)?, asset)))
        .collect();

    let mut rules: Vec<Value> = Vec::new();
    let mut rule_index: BTreeMap<&str, usize> = BTreeMap::new();
    for row in &failed {
        let id = row.get("check_id").and_then(Value::as_str).unwrap_or("");
        if !rule_index.contains_key(id) {
            rule_index.insert(id, rules.len());
            rules.push(rule(row));
        }
    }
    let results: Vec<Value> = failed.iter().map(|row| result(row, assets.get(row.get("asset_id").and_then(Value::as_str).unwrap_or("")).copied(), &rule_index, cwd)).collect();
    let relative = results.iter().any(|item| item["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"] == SRCROOT);

    let mut invocation = json!({ "executionSuccessful": true, "properties": { "runId": report.get("run_id") } });
    if let Some(ended) = report.get("generated_at").filter(|value| value.is_string()) {
        invocation["endTimeUtc"] = ended.clone();
    }
    let mut run = json!({
        "tool": { "driver": {
            "name": "kalpqc",
            "version": crate::VERSION,
            "semanticVersion": crate::VERSION,
            "shortDescription": { "text": "Read-only cryptographic verification harness" },
            "rules": rules,
        } },
        "invocations": [invocation],
        "columnKind": "utf16CodeUnits",
        "results": results,
        "properties": {
            "profile": report.get("profile"),
            "skippedChecks": report.get("skipped_checks"),
            "telemetry": false,
        },
    });
    if relative {
        run["originalUriBaseIds"] = json!({ SRCROOT: { "uri": directory_uri(cwd), "description": { "text": "The directory the scan ran from." } } });
    }
    json!({ "version": "2.1.0", "$schema": SCHEMA, "runs": [run] })
}

/// A severity mapped to the three SARIF levels.
fn level(severity: &str) -> &'static str {
    match severity {
        "critical" | "high" => "error",
        "medium" => "warning",
        _ => "note",
    }
}

fn text(row: &Value, key: &str) -> String {
    row.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn rule(row: &Value) -> Value {
    let mut descriptor = json!({
        "id": row.get("check_id"),
        "shortDescription": { "text": text(row, "title") },
        "fullDescription": { "text": text(row, "plain") },
        "help": { "text": text(row, "remediation") },
        "defaultConfiguration": { "level": level(&text(row, "severity")) },
        "properties": {
            "severity": row.get("severity"),
            "category": row.get("category"),
        },
    });
    let standards: Vec<&str> = row.get("standards").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
    if !standards.is_empty() {
        descriptor["properties"]["tags"] = json!(standards);
    }
    if let Some(date) = row.get("deadline_date").filter(|date| !date.is_null()) {
        descriptor["properties"]["deadlineDate"] = date.clone();
    }
    descriptor
}

fn result(row: &Value, asset: Option<&Value>, rule_index: &BTreeMap<&str, usize>, cwd: &str) -> Value {
    let id = text(row, "check_id");
    let kind = asset.and_then(|asset| asset.get("kind")).and_then(Value::as_str).unwrap_or("");
    let facts = asset.map(|asset| asset.get("facts").cloned().unwrap_or(json!({}))).unwrap_or(json!({}));
    let name = text(row, "asset_name");
    let mut location = json!({});
    match kind {
        "code" => {
            let (uri, base) = artifact(&text(&facts, "code.path"), cwd);
            location["physicalLocation"] = json!({ "artifactLocation": place(&uri, base) });
            if let Some(line) = facts.get("code.line").and_then(Value::as_i64).filter(|line| *line > 0) {
                let mut region = json!({ "startLine": line });
                let snippet = text(&facts, "code.snippet");
                if !snippet.is_empty() {
                    region["snippet"] = json!({ "text": snippet });
                }
                location["physicalLocation"]["region"] = region;
            }
        }
        "file" => {
            let (uri, base) = artifact(&text(&facts, "file.path"), cwd);
            location["physicalLocation"] = json!({ "artifactLocation": place(&uri, base) });
        }
        "" | "inventory" => {}
        _ => {
            // A listener or a domain has no file. Its name is the location.
            location["logicalLocations"] = json!([{ "name": name, "fullyQualifiedName": format!("{kind}/{name}"), "kind": "resource" }]);
        }
    }
    let mut out = json!({
        "ruleId": id,
        "ruleIndex": rule_index.get(id.as_str()).copied().unwrap_or(0),
        "level": level(&text(row, "severity")),
        "message": { "text": text(row, "reason") },
        "partialFingerprints": { "kalpqcFinding/v1": row.get("fingerprint") },
        "properties": {
            "severity": row.get("severity"),
            "category": row.get("category"),
            "assetId": row.get("asset_id"),
        },
    });
    if location.as_object().is_some_and(|map| !map.is_empty()) {
        out["locations"] = json!([location]);
    }
    out
}

fn place(uri: &str, base: Option<&str>) -> Value {
    match base {
        Some(base) => json!({ "uri": uri, "uriBaseId": base }),
        None => json!({ "uri": uri }),
    }
}

/// Where a scanned file is: relative to the scan directory when it is inside it, which keeps
/// the log file the same across checkouts, and an absolute file URI otherwise.
fn artifact(path: &str, cwd: &str) -> (String, Option<&'static str>) {
    if let Some(relative) = relative_to(path, cwd) {
        return (escape(&slashes(relative)), Some(SRCROOT));
    }
    if is_absolute(path) {
        return (file_uri(path), None);
    }
    // A path as the operator wrote it, such as `deploy/notes`, is relative to the scan directory.
    (escape(&slashes(path)), Some(SRCROOT))
}

/// A directory as a file URI that ends with one slash.
fn directory_uri(cwd: &str) -> String {
    format!("{}/", file_uri(cwd.trim_end_matches(['/', '\\'])))
}

/// The part of `path` below the directory `cwd`, or None when `cwd` does not hold it.
fn relative_to<'a>(path: &'a str, cwd: &str) -> Option<&'a str> {
    let base = cwd.trim_end_matches(['/', '\\']);
    if !is_absolute(path) || base.is_empty() {
        return None;
    }
    let after = path.strip_prefix(base)?;
    let first = after.as_bytes().first()?;
    // `/repo2` is not inside `/repo`.
    (first == &b'/' || first == &b'\\').then(|| &after[1..])
}

fn is_absolute(path: &str) -> bool {
    path.starts_with('/') || path.as_bytes().get(1) == Some(&b':')
}

/// A file URI with forward slashes and without an authority.
fn file_uri(path: &str) -> String {
    let path = slashes(path);
    if path.starts_with('/') {
        format!("file://{path}")
    } else {
        format!("file:///{path}")
    }
}

/// Backslashes are path separators only on Windows. Elsewhere they are ordinary characters.
fn slashes(path: &str) -> std::borrow::Cow<'_, str> {
    if cfg!(windows) {
        std::borrow::Cow::Owned(path.replace('\\', "/"))
    } else {
        std::borrow::Cow::Borrowed(path)
    }
}

/// Percent-encode what a URI cannot hold. Path separators and unreserved characters stay.
fn escape(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_maps_to_three_levels() {
        assert_eq!(level("critical"), "error");
        assert_eq!(level("high"), "error");
        assert_eq!(level("medium"), "warning");
        assert_eq!(level("low"), "note");
        assert_eq!(level("info"), "note");
    }

    #[test]
    fn a_path_inside_the_scan_directory_is_relative_and_one_outside_is_absolute() {
        assert_eq!(artifact("/repo/src/app.py", "/repo"), ("src/app.py".to_string(), Some(SRCROOT)));
        assert_eq!(artifact("/repo/src/app.py", "/repo/"), ("src/app.py".to_string(), Some(SRCROOT)));
        assert_eq!(artifact("/repo/src/app.py", "/other"), ("file:///repo/src/app.py".to_string(), None));
        // A directory that shares a prefix is not the scan directory.
        assert_eq!(artifact("/repo2/x.pem", "/repo"), ("file:///repo2/x.pem".to_string(), None));
        // A path as the operator wrote it is relative to the directory the scan ran from.
        assert_eq!(artifact("deploy/notes", "/repo"), ("deploy/notes".to_string(), Some(SRCROOT)));
    }

    #[test]
    fn paths_are_encoded_as_uris() {
        assert_eq!(escape("/srv/my certs/site.pem"), "/srv/my%20certs/site.pem");
        assert_eq!(escape("/srv/100%/x"), "/srv/100%25/x");
        assert_eq!(escape("/srv/cla\u{301}s"), "/srv/cla%CC%81s");
        assert_eq!(directory_uri("/repo"), "file:///repo/");
        assert_eq!(directory_uri("/repo/"), "file:///repo/");
    }

    // A backslash is a path separator only on Windows.
    #[cfg(windows)]
    #[test]
    fn windows_paths_use_forward_slashes_in_uris() {
        assert_eq!(directory_uri("C:\\repo\\"), "file:///C:/repo/");
        assert_eq!(artifact("C:\\repo\\site.pem", "C:\\repo"), ("file:///C:/repo/site.pem".to_string(), None));
    }

    #[test]
    fn a_listener_has_a_logical_location_and_a_source_line_a_region() {
        let asset = json!({"asset_id": "tls:h:443", "kind": "tls", "name": "h:443", "facts": {"tls.trusted": false}});
        let row = json!({"check_id": "KQ-TLS-008", "asset_id": "tls:h:443", "asset_name": "h:443", "status": "failed", "severity": "medium", "category": "hygiene", "reason": "r", "fingerprint": "KQ-TLS-008|tls:h:443"});
        let index = BTreeMap::from([("KQ-TLS-008", 0)]);
        let out = result(&row, Some(&asset), &index, "/repo");
        assert_eq!(out["locations"][0]["logicalLocations"][0]["name"], "h:443");
        assert_eq!(out["locations"][0]["logicalLocations"][0]["kind"], "resource");
        assert!(out["locations"][0].get("physicalLocation").is_none());
        assert_eq!(out["partialFingerprints"]["kalpqcFinding/v1"], "KQ-TLS-008|tls:h:443");
        assert_eq!(out["level"], "warning");

        let code = json!({"asset_id": "code:/repo/a.py:3:MD5", "kind": "code", "name": "a.py:3", "facts": {"code.path": "/repo/a.py", "code.line": 3, "code.snippet": "hashlib.md5(x)"}});
        let row = json!({"check_id": "KQ-CODE-001", "asset_id": "code:/repo/a.py:3:MD5", "asset_name": "a.py:3", "status": "failed", "severity": "high", "category": "weak-today", "reason": "r", "fingerprint": "f"});
        let index = BTreeMap::from([("KQ-CODE-001", 1)]);
        let out = result(&row, Some(&code), &index, "/repo");
        let physical = &out["locations"][0]["physicalLocation"];
        assert_eq!(physical["artifactLocation"]["uri"], "a.py");
        assert_eq!(physical["artifactLocation"]["uriBaseId"], SRCROOT);
        assert_eq!(physical["region"]["startLine"], 3);
        assert_eq!(physical["region"]["snippet"]["text"], "hashlib.md5(x)");
        assert_eq!(out["ruleIndex"], 1);
        assert_eq!(out["level"], "error");
    }

    #[test]
    fn a_whole_report_holds_one_rule_per_check_and_the_base_of_relative_paths() {
        let report = json!({
            "scan_cwd": "/repo", "run_id": "abc", "generated_at": "2026-12-22T10:00:00Z", "profile": "bank-baseline",
            "skipped_checks": ["KQ-AGI-001"],
            "assets": [
                {"asset_id": "code:/repo/a.py:3:MD5", "kind": "code", "name": "a.py:3", "facts": {"code.path": "/repo/a.py", "code.line": 3, "code.snippet": "x"}},
                {"asset_id": "code:/repo/b.py:4:MD5", "kind": "code", "name": "b.py:4", "facts": {"code.path": "/repo/b.py", "code.line": 4}},
            ],
            "results": [
                {"check_id": "KQ-CODE-001", "asset_id": "code:/repo/a.py:3:MD5", "asset_name": "a.py:3", "status": "failed", "severity": "high", "category": "weak-today", "title": "t", "plain": "p", "remediation": "fix", "reason": "r1", "fingerprint": "f1", "standards": ["NIST"]},
                {"check_id": "KQ-CODE-002", "asset_id": "code:/repo/a.py:3:MD5", "asset_name": "a.py:3", "status": "verified", "severity": "medium", "reason": "r"},
                {"check_id": "KQ-CODE-001", "asset_id": "code:/repo/b.py:4:MD5", "asset_name": "b.py:4", "status": "skipped", "severity": "high", "reason": "r"},
                {"check_id": "KQ-AGI-001", "asset_id": "code:/repo/a.py:3:MD5", "asset_name": "a.py:3", "status": "failed", "severity": "medium", "category": "agility", "title": "a", "plain": "a", "remediation": "a", "reason": "r2", "fingerprint": "f2"},
                {"check_id": "KQ-AGI-001", "asset_id": "code:/repo/b.py:4:MD5", "asset_name": "b.py:4", "status": "failed", "severity": "medium", "category": "agility", "title": "a", "plain": "a", "remediation": "a", "reason": "r3", "fingerprint": "f3"},
                {"check_id": "HISTORY-DIFF", "asset_id": "inventory:scan", "asset_name": "scan inventory", "status": "failed", "severity": "info", "category": "inventory", "title": "h", "plain": "h", "remediation": "h", "reason": "r4", "fingerprint": "f4"},
            ],
        });
        let log = sarif(&report);
        assert_eq!(log["version"], "2.1.0");
        let run = &log["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0]["id"], "KQ-CODE-001");
        assert_eq!(rules[0]["defaultConfiguration"]["level"], "error");
        assert_eq!(rules[0]["properties"]["tags"], json!(["NIST"]));
        assert_eq!(rules[1]["id"], "KQ-AGI-001");
        assert_eq!(rules[1]["defaultConfiguration"]["level"], "warning");
        let results = run["results"].as_array().unwrap();
        assert_eq!(results.len(), 4);
        // Every result points at the rule with its id.
        for item in results {
            assert_eq!(rules[item["ruleIndex"].as_u64().unwrap() as usize]["id"], item["ruleId"]);
        }
        // The inventory row has no location. The others have a physical one.
        assert!(results[3].get("locations").is_none());
        assert_eq!(run["originalUriBaseIds"][SRCROOT]["uri"], "file:///repo/");
        assert_eq!(run["columnKind"], "utf16CodeUnits");
        assert_eq!(run["properties"]["skippedChecks"], json!(["KQ-AGI-001"]));
    }

    #[test]
    fn a_report_without_relative_paths_names_no_base() {
        let report = json!({
            "scan_cwd": "/repo",
            "assets": [{"asset_id": "tls:h:443", "kind": "tls", "name": "h:443", "facts": {}}],
            "results": [{"check_id": "KQ-TLS-008", "asset_id": "tls:h:443", "asset_name": "h:443", "status": "failed", "severity": "high", "reason": "r", "fingerprint": "f"}],
        });
        let run = &sarif(&report)["runs"][0];
        assert!(run.get("originalUriBaseIds").is_none());
        assert_eq!(run["results"].as_array().unwrap().len(), 1);
    }
}

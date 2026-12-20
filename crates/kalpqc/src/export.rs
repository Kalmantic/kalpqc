//! CycloneDX 1.6 CBOM, CERT-In CSV, and versioned findings.

use crate::VERSION;
use serde_json::{json, Value};
use std::path::Path;

pub const CSV_COLUMNS: &[&str] = &[
    "asset_id", "name", "asset_type", "primitive", "mode", "crypto_functions", "classical_security_level",
    "oid", "algorithm_list", "key_id", "key_state", "key_size", "creation_date", "activation_date",
    "protocol_version", "cipher_suites", "subject_name", "issuer_name", "not_valid_before", "not_valid_after",
    "signature_algorithm", "subject_public_key", "certificate_format", "certificate_extension", "system_name",
    "asset_layer", "business_criticality", "data_classification", "hosting_exposure", "system_owner",
    "algorithm_variant", "usage_context", "quantum_vulnerability_status", "hndl_risk", "crypto_agility",
    "pqc_hybrid_compatibility", "migration_status", "inferred_fields",
];

pub fn write_outputs(report: &Value, out: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(out)?;
    std::fs::write(out.join("report.json"), serde_json::to_string_pretty(report).unwrap_or_default() + "\n")?;
    std::fs::write(out.join("cbom.json"), serde_json::to_string_pretty(&cbom(report)).unwrap_or_default() + "\n")?;
    std::fs::write(out.join("cbom-certin.csv"), csv(report))?;
    std::fs::write(out.join("findings.json"), serde_json::to_string_pretty(&findings(report)).unwrap_or_default() + "\n")?;
    std::fs::write(out.join("report.html"), crate::report::render(report))?;
    Ok(())
}

pub fn cbom(report: &Value) -> Value {
    let mut components = Vec::new();
    for asset in report.get("assets").and_then(Value::as_array).into_iter().flatten() {
        let facts = asset.get("facts").cloned().unwrap_or(json!({}));
        let kind = asset.get("kind").and_then(Value::as_str).unwrap_or("");
        let id = asset.get("asset_id").and_then(Value::as_str).unwrap_or("");
        let name = asset.get("name").and_then(Value::as_str).unwrap_or("");
        if (kind == "tls" || kind == "file") && facts.get("cert.subject").is_some() {
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("cert:{id}"),
                "name": facts.get("cert.subject").and_then(Value::as_str).unwrap_or(name),
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": facts.get("cert.subject"),
                        "issuerName": facts.get("cert.issuer"),
                        "notValidBefore": facts.get("cert.not_before"),
                        "notValidAfter": facts.get("cert.not_after"),
                        "certificateFormat": "X.509"
                    }
                }
            }));
        }
        if kind == "tls" && facts.get("tls.reachable").and_then(Value::as_bool) == Some(true) {
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("proto:{id}"),
                "name": format!("TLS {name}"),
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                    "type": "tls",
                    "version": facts.get("tls.negotiated_version"),
                    "cipherSuites": [{"name": facts.get("tls.negotiated_cipher")}]
                }}
            }));
        }
        if kind == "ssh" && facts.get("ssh.reachable").and_then(Value::as_bool) == Some(true) {
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("proto:{id}"),
                "name": format!("SSH {name}"),
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "ssh", "version": facts.get("ssh.banner")}}
            }));
        }
        if kind == "code" {
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("alg:{id}"),
                "name": facts.get("code.algorithm").and_then(Value::as_str).unwrap_or(name),
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "other"}}
            }));
        }
        if kind == "file" && facts.get("file.kind").and_then(Value::as_str) == Some("private_key") {
            components.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": format!("key:{id}"),
                "name": name,
                "cryptoProperties": {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                    "type": "private-key",
                    "size": facts.get("cert.key_bits")
                }}
            }));
        }
    }
    // Site fields are inventory properties. They do not change the cryptographic identity of a component.
    for component in &mut components {
        let bom_ref = component.get("bom-ref").and_then(Value::as_str).unwrap_or("");
        let asset_id = bom_ref.split_once(':').map(|(_, id)| id).unwrap_or("");
        if let Some(asset) = report.get("assets").and_then(Value::as_array).into_iter().flatten().find(|asset| asset.get("asset_id").and_then(Value::as_str) == Some(asset_id)) {
            component["properties"] = site_properties(asset);
        }
    }
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "version": 1,
        "metadata": {
            "timestamp": report.get("generated_at"),
            "tools": {"components": [{"type": "application", "name": "kalpqc", "version": VERSION}]},
            "component": {"type": "application", "name": "kalpqc-inventory", "bom-ref": "kalpqc-inventory"},
            "run_id": report.get("run_id")
        },
        "components": components
    })
}

pub fn csv(report: &Value) -> String {
    let mut lines = vec![CSV_COLUMNS.join(",")];
    for asset in report.get("assets").and_then(Value::as_array).into_iter().flatten() {
        let kind = asset.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind == "inventory" {
            continue;
        }
        let facts = asset.get("facts").cloned().unwrap_or(json!({}));
        if (kind == "tls" || kind == "file") && facts.get("cert.subject").is_some() {
            lines.push(row(asset, &facts, "certificate"));
        }
        if kind == "file" && matches!(facts.get("file.kind").and_then(Value::as_str), Some("private_key" | "pkcs12")) {
            lines.push(row(asset, &facts, "key"));
        }
        if kind == "code" {
            lines.push(row(asset, &facts, "algorithm"));
        }
        if kind == "tls" && facts.get("tls.reachable").and_then(Value::as_bool) == Some(true) {
            lines.push(row(asset, &facts, "protocol"));
        }
        if kind == "ssh" && facts.get("ssh.reachable").and_then(Value::as_bool) == Some(true) {
            lines.push(row(asset, &facts, "protocol"));
        }
    }
    lines.join("\n") + "\n"
}

fn row(asset: &Value, facts: &Value, asset_type: &str) -> String {
    let mut cols = vec![String::new(); CSV_COLUMNS.len()];
    let set = |cols: &mut [String], name: &str, value: String| {
        if let Some(index) = CSV_COLUMNS.iter().position(|column| *column == name) {
            cols[index] = csv_escape(&value);
        }
    };
    set(&mut cols, "asset_id", asset.get("asset_id").and_then(Value::as_str).unwrap_or("").into());
    set(&mut cols, "system_name", asset.get("name").and_then(Value::as_str).unwrap_or("").into());
    set(&mut cols, "migration_status", "Discovered".into());
    set(&mut cols, "asset_type", asset_type.into());
    match asset_type {
        "certificate" => {
            let key = facts.get("cert.key_type").and_then(Value::as_str).unwrap_or("");
            set(&mut cols, "name", facts.get("cert.subject").and_then(Value::as_str).unwrap_or("").into());
            set(&mut cols, "subject_name", facts.get("cert.subject").and_then(Value::as_str).unwrap_or("").into());
            set(&mut cols, "issuer_name", facts.get("cert.issuer").and_then(Value::as_str).unwrap_or("").into());
            set(&mut cols, "not_valid_before", facts.get("cert.not_before").and_then(Value::as_str).unwrap_or("").into());
            set(&mut cols, "not_valid_after", facts.get("cert.not_after").and_then(Value::as_str).unwrap_or("").into());
            set(&mut cols, "signature_algorithm", facts.get("cert.sig_alg").and_then(Value::as_str).unwrap_or("").into());
            set(&mut cols, "key_size", facts.get("cert.key_bits").map(|value| value.to_string()).unwrap_or_default());
            set(&mut cols, "certificate_format", "X.509".into());
            set(&mut cols, "primitive", "digital signature".into());
            set(&mut cols, "quantum_vulnerability_status", quantum(key).into());
            set(&mut cols, "usage_context", "authentication".into());
            set(&mut cols, "inferred_fields", "primitive,usage_context,quantum_vulnerability_status".into());
        }
        "key" => {
            set(&mut cols, "name", asset.get("name").and_then(Value::as_str).unwrap_or("").into());
            set(&mut cols, "key_size", facts.get("cert.key_bits").map(|value| value.to_string()).unwrap_or_default());
            set(&mut cols, "key_state", if facts.get("file.encrypted").and_then(Value::as_bool) == Some(true) { "protected" } else { "active" }.into());
            set(&mut cols, "primitive", "public-key".into());
            set(&mut cols, "quantum_vulnerability_status", quantum(facts.get("cert.key_type").and_then(Value::as_str).unwrap_or("")).into());
        }
        "algorithm" => {
            let label = facts.get("code.algorithm").and_then(Value::as_str).unwrap_or("");
            set(&mut cols, "name", label.into());
            set(&mut cols, "algorithm_variant", label.into());
            set(&mut cols, "primitive", "other".into());
            set(&mut cols, "asset_layer", "application".into());
            set(&mut cols, "usage_context", "source code".into());
            set(&mut cols, "crypto_agility", "hardcoded".into());
            let status = if facts.get("code.quantum_vulnerable").and_then(Value::as_bool) == Some(true) { "quantum-vulnerable" } else { "yet to be assessed" };
            set(&mut cols, "quantum_vulnerability_status", status.into());
        }
        _ => {
            set(&mut cols, "name", format!("{} {}", asset.get("kind").and_then(Value::as_str).unwrap_or(""), asset.get("name").and_then(Value::as_str).unwrap_or("")));
            set(&mut cols, "primitive", "key establishment".into());
            set(&mut cols, "asset_layer", "network".into());
        }
    }
    cols.join(",")
}

fn quantum(key: &str) -> &'static str {
    if matches!(key, "ML-DSA" | "SLH-DSA" | "ML-KEM") {
        "quantum-resistant"
    } else if matches!(key, "RSA" | "EC" | "DSA" | "Ed25519" | "Ed448") {
        "quantum-vulnerable"
    } else {
        "yet to be assessed"
    }
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

pub fn findings(report: &Value) -> Value {
    let mut findings = Vec::new();
    for row in report.get("results").and_then(Value::as_array).into_iter().flatten() {
        let status = row.get("status").and_then(Value::as_str).unwrap_or("");
        if status != "failed" && status != "error" {
            continue;
        }
        let asset = report.get("assets").and_then(Value::as_array).into_iter().flatten().find(|asset| asset.get("asset_id") == row.get("asset_id"));
        findings.push(json!({
            "check_id": row.get("check_id"),
            "title": row.get("title"),
            "severity": row.get("severity"),
            "status": status,
            "category": row.get("category"),
            "asset": row.get("asset_name"),
            "reason": row.get("reason"),
            "fix_hint": row.get("remediation"),
            "references": row.get("references"),
            "site": asset.and_then(|item| item.get("site")).cloned().unwrap_or(Value::Null),
            "location_source": asset.and_then(|item| item.get("location_source")).cloned().unwrap_or(json!("none")),
            "confidence": asset.and_then(|item| item.get("confidence")).cloned().unwrap_or(json!("unknown")),
        }));
    }
    json!({
        "schema_version": "1.1.0",
        "tool": "kalpqc",
        "tool_version": VERSION,
        "profile": report.get("profile"),
        "sites": report.get("sites").cloned().unwrap_or(json!([])),
        "run_id": report.get("run_id"),
        "findings": findings,
    })
}

fn site_properties(asset: &Value) -> Value {
    let site = asset.get("site").cloned().unwrap_or(Value::Null);
    json!([
        {"name": "kalpqc:site_id", "value": site.get("id").and_then(Value::as_str).unwrap_or("")},
        {"name": "kalpqc:site_city", "value": site.get("city").and_then(Value::as_str).unwrap_or("")},
        {"name": "kalpqc:site_country", "value": site.get("country").and_then(Value::as_str).unwrap_or("")},
        {"name": "kalpqc:location_source", "value": asset.get("location_source").and_then(Value::as_str).unwrap_or("none")},
        {"name": "kalpqc:confidence", "value": asset.get("confidence").and_then(Value::as_str).unwrap_or("unknown")}
    ])
}

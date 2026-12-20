//! Draft RBI Q-SAFE feedback from a local scan. Writes files only. Never sends them.

use serde_json::Value;
use std::path::Path;

const RECS: &[(&str, &str)] = &[
    ("3", "Establish and maintain a living CBOM. Baseline inventory of critical systems by 31 December 2027."),
    ("5", "Establish crypto-agility as an ongoing institutional capability, including modular designs and automation."),
    ("6", "Strengthen automated key and certificate lifecycle management, integrated with the CBOM."),
    ("7", "Adopt a risk-based, phased migration. Phase out deprecated algorithms and outdated protocols now."),
    ("10", "Embed quantum readiness in procurement and outsourcing. Seek vendor CBOMs from FY 2026-27."),
    ("20", "The committee recommends a sector Quantum Fund. A bank scan cannot evidence a sector fund; this section records that limit."),
];

/// Write Markdown and print-ready HTML for a human reviewer.
pub fn write_draft(report: &Value, cbom: &Value, out: &Path) -> Result<(), String> {
    crate::engine::validate_report(report)?;
    std::fs::create_dir_all(out).map_err(|err| err.to_string())?;
    let markdown = render_markdown(report, cbom);
    let html = render_html(&markdown);
    std::fs::write(out.join("rbi-qsafe-draft.md"), markdown).map_err(|err| err.to_string())?;
    std::fs::write(out.join("rbi-qsafe-draft.html"), html).map_err(|err| err.to_string())?;
    Ok(())
}

/// Count components from a CBOM that belongs to this report, or from the report itself.
pub fn component_count(report: &Value, sibling: Option<&Value>) -> String {
    if let Some(cbom) = sibling {
        if cbom.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
            if let Some(items) = cbom.get("components").and_then(Value::as_array) {
                return items.len().to_string();
            }
        }
    }
    crate::export::cbom(report).get("components").and_then(Value::as_array).map(|items| items.len().to_string()).unwrap_or_else(|| "unavailable".into())
}

fn render_markdown(report: &Value, cbom: &Value) -> String {
    let executive = report.get("executive").cloned().unwrap_or(Value::Null);
    // Count from the selected report. A missing or unrelated sibling file is not used.
    let _ = cbom;
    let components = component_count(report, None);
    let mut text = String::from("# Draft feedback on the RBI Q-SAFE consultation\n\n");
    text.push_str("This draft was generated locally from a KalPQC scan. It has not been sent to RBI or anyone else. A person must review it before any submission.\n\n");
    text.push_str("The Q-SAFE report of 9 December 2026 is under consultation. Its recommendations are advisory until RBI issues a binding direction.\n\n");
    text.push_str("## CXO summary\n\n");
    text.push_str(&format!(
        "Readiness {}. Systems still using older protection: {}. Certificates expiring soon: {}. Items below the bank directions for strong protection: {}.\n\n",
        readiness_label(executive.get("readiness")),
        executive.get("quantum_vulnerable_systems").and_then(Value::as_u64).unwrap_or(0),
        executive.get("certificates_expiring_soon").and_then(Value::as_u64).unwrap_or(0),
        executive.get("direction_breaches").and_then(Value::as_u64).unwrap_or(0),
    ));
    text.push_str("## NIST position and deadlines\n\n");
    text.push_str("NIST IR 8547 is final (October 2026). RSA, ECDSA, EdDSA, Diffie-Hellman, and MQV are deprecated after 2030 and disallowed after 2035. Hybrid ML-KEM key exchange is the near-term step for recorded traffic.\n\n");
    for item in report.get("deadlines_soon").and_then(Value::as_array).into_iter().flatten() {
        text.push_str(&format!(
            "- {} ({} days): {}\n",
            item.get("date").and_then(Value::as_str).unwrap_or(""),
            item.get("days_remaining").and_then(Value::as_i64).unwrap_or(0),
            item.get("title").and_then(Value::as_str).unwrap_or(""),
        ));
    }
    text.push('\n');
    for (number, summary) in RECS {
        text.push_str(&format!("## Recommendation {number}\n\n{summary}\n\n"));
        text.push_str(&evidence(number, report, components.clone()));
        text.push('\n');
    }
    text.push_str("## Evidence limits\n\nKalPQC is read-only. It does not see business owners, data classification, or vendor contracts. Those fields stay blank for the reviewer.\n");
    text
}

fn evidence(number: &str, report: &Value, components: String) -> String {
    let failed = |prefix: &str| {
        report.get("results").and_then(Value::as_array).into_iter().flatten().filter(|row| {
            row.get("status").and_then(Value::as_str) == Some("failed")
                && row.get("check_id").and_then(Value::as_str).is_some_and(|id| id.starts_with(prefix))
        }).count()
    };
    match number {
        "3" => format!("The scan wrote a CBOM with {components} component(s). Failed inventory controls: {}.\n", failed("CBOM")),
        "5" => format!("Agility checks that failed: {}.\n", failed("KQ-AGI")),
        "6" => format!("Certificate and key lifecycle findings that failed: {}.\n", failed("KQ-TLS-007") + failed("KQ-FILE") + failed("KQ-AGI-007")),
        "7" => format!("Deprecated protocol or missing hybrid findings that failed: {}.\n", failed("KQ-TLS-002") + failed("KQ-TLS-003") + failed("KQ-TLS-013") + failed("KQ-SSH-005")),
        "10" => "This scan covers systems the operator listed. It does not read procurement files. Vendor CBOM requests remain a management action.\n".into(),
        _ => "A scanner cannot establish a sector fund. Record the institution's view separately.\n".into(),
    }
}

fn render_html(markdown: &str) -> String {
    let body = markdown.lines().map(|line| {
        if let Some(rest) = line.strip_prefix("# ") {
            format!("<h1>{}</h1>", esc(rest))
        } else if let Some(rest) = line.strip_prefix("## ") {
            format!("<h2>{}</h2>", esc(rest))
        } else if let Some(rest) = line.strip_prefix("- ") {
            format!("<li>{}</li>", esc(rest))
        } else if line.is_empty() {
            String::new()
        } else {
            format!("<p>{}</p>", esc(line))
        }
    }).collect::<Vec<_>>().join("\n");
    format!("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>RBI Q-SAFE draft</title>\
        <style>body{{font:16px/1.45 serif;max-width:800px;margin:32px auto;color:#142033}} @media print{{body{{margin:12mm}}}}</style>\
        </head><body>{body}<p>Draft only. Not submitted.</p></body></html>")
}

fn readiness_label(value: Option<&Value>) -> String {
    match value.and_then(Value::as_i64) {
        Some(score) => score.to_string(),
        None => "Not assessed".into(),
    }
}

fn esc(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

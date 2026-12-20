//! HTML report with a board summary. The page is printable to PDF.

use serde_json::Value;

pub fn render(report: &Value) -> String {
    let scores = report.get("scores").cloned().unwrap_or(Value::Null);
    let executive = report.get("executive").cloned().unwrap_or(Value::Null);
    let show_board = report.get("profile").and_then(Value::as_str) == Some("rbi-qsafe");
    let mut failed = String::new();
    for row in report.get("results").and_then(Value::as_array).into_iter().flatten() {
        if row.get("status").and_then(Value::as_str) != Some("failed") {
            continue;
        }
        let refs = row.get("references").and_then(Value::as_array).map(|items| {
            items.iter().map(|item| format!("{} {}", item.get("framework").and_then(Value::as_str).unwrap_or(""), item.get("clause").and_then(Value::as_str).unwrap_or(""))).collect::<Vec<_>>().join("; ")
        }).unwrap_or_default();
        failed.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(row.get("check_id").and_then(Value::as_str).unwrap_or("")),
            esc(row.get("severity").and_then(Value::as_str).unwrap_or("")),
            esc(row.get("asset_name").and_then(Value::as_str).unwrap_or("")),
            esc(row.get("plain").and_then(Value::as_str).unwrap_or("")),
            esc(&refs),
        ));
    }
    let mut overdue = String::new();
    for item in report.get("deadlines_overdue").and_then(Value::as_array).into_iter().flatten() {
        overdue.push_str(&format!(
            "<div class=\"card\"><strong>{}</strong> · {} days · {}<p>{}</p><p>{} asset(s)</p></div>",
            esc(item.get("date").and_then(Value::as_str).unwrap_or("")),
            item.get("days_remaining").and_then(Value::as_i64).unwrap_or(0),
            esc(item.get("title").and_then(Value::as_str).unwrap_or("")),
            esc(item.get("plain").and_then(Value::as_str).unwrap_or("")),
            item.get("asset_count").and_then(Value::as_u64).unwrap_or(0),
        ));
    }
    let mut deadlines = String::new();
    for item in report.get("deadlines_soon").and_then(Value::as_array).into_iter().flatten() {
        deadlines.push_str(&format!(
            "<div class=\"card\"><strong>{}</strong> · {} days · {}<p>{}</p><p>{} asset(s)</p></div>",
            esc(item.get("date").and_then(Value::as_str).unwrap_or("")),
            item.get("days_remaining").and_then(Value::as_i64).unwrap_or(0),
            esc(item.get("title").and_then(Value::as_str).unwrap_or("")),
            esc(item.get("plain").and_then(Value::as_str).unwrap_or("")),
            item.get("asset_count").and_then(Value::as_u64).unwrap_or(0),
        ));
    }
    let board = if show_board {
        let actions = executive.get("actions").and_then(Value::as_array).map(|items| {
            items.iter().map(|item| format!("<li>{}</li>", esc(item.as_str().unwrap_or("")))).collect::<String>()
        }).unwrap_or_default();
        format!(
            "<section class=\"card\"><h2>Board summary</h2><p>This page is for the board and senior management. It describes what the review found, in everyday language.</p>\
             <p>Readiness {}. Systems still using older protection: {}. Certificates expiring soon: {}. Items below the bank directions for strong protection: {}.</p>\
             <h3>Actions for the next 90 days</h3><ol>{actions}</ol>\
             <p>The RBI committee report is a recommendation under consultation, not a new binding direction by itself. The 2026 bank directions on strong, current protection are binding.</p></section>",
            readiness_label(executive.get("readiness")),
            executive.get("quantum_vulnerable_systems").and_then(Value::as_u64).unwrap_or(0),
            executive.get("certificates_expiring_soon").and_then(Value::as_u64).unwrap_or(0),
            executive.get("direction_breaches").and_then(Value::as_u64).unwrap_or(0),
        )
    } else {
        String::new()
    };
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>KalPQC report</title>\
         <style>body{{font:16px/1.45 sans-serif;color:#142033;margin:0;background:#f4f7fb}}header{{background:#10233f;color:#fff;padding:28px 32px}}\
         main{{max-width:1100px;margin:0 auto;padding:24px}}.card{{background:#fff;border:1px solid #d9e0ea;border-radius:12px;padding:16px;margin:10px 0}}\
         table{{width:100%;border-collapse:collapse;background:#fff}}td,th{{text-align:left;padding:8px;border-bottom:1px solid #d9e0ea;vertical-align:top}}\
         @media print{{body{{background:#fff}}}}</style></head><body>\
         <header><h1>KalPQC</h1><p>Find your weak crypto today, plan your quantum migration tomorrow.</p>\
         <p>Cryptographic verification report · {} · {}</p><p>Read-only scan. Scan only systems you are authorized to test.</p></header>\
         <main>{board}<section class=\"card\"><p>Overall readiness {} · Weak today {} · Quantum risk {} · {} verified · {} failed</p></section>\
         <h2>Overdue deadlines</h2>{overdue}\
         <h2>Deadlines in the next 90 days</h2>{deadlines}\
         <h2>Failed controls</h2><table><tr><th>Check</th><th>Severity</th><th>Asset</th><th>Finding</th><th>References</th></tr>{failed}</table>\
         </main></body></html>",
        esc(report.get("profile_title").and_then(Value::as_str).unwrap_or("")),
        esc(report.get("generated_at").and_then(Value::as_str).unwrap_or("")),
        readiness_label(scores.get("readiness")),
        readiness_label(scores.get("weak_today")),
        readiness_label(scores.get("quantum_risk")),
        scores.get("verified").and_then(Value::as_u64).unwrap_or(0),
        scores.get("failed").and_then(Value::as_u64).unwrap_or(0),
    )
}

/// Null scores mean the scan assessed nothing. Do not print that as zero.
fn readiness_label(value: Option<&Value>) -> String {
    match value.and_then(Value::as_i64) {
        Some(score) => score.to_string(),
        None => "Not assessed".into(),
    }
}

fn esc(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

"""JSON, JSON Lines, syslog, and SARIF exports for machines and SIEMs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def write_json(report: dict[str, Any], path: Path) -> None:
    path.write_text(json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8")


def write_jsonl(report: dict[str, Any], path: Path) -> None:
    """One control result per line. Easy for SIEM collectors."""
    lines = []
    for row in report.get("results", []):
        event = {
            "tool": "kalqscan",
            "run_id": report.get("run_id"),
            "time": report.get("generated_at"),
            "profile": report.get("profile"),
            "check_id": row["check_id"],
            "title": row["title"],
            "asset": row["asset_name"],
            "status": row["status"],
            "severity": row["severity"],
            "category": row["category"],
            "reason": row["reason"],
        }
        lines.append(json.dumps(event, default=str))
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def write_syslog(report: dict[str, Any], path: Path) -> None:
    """RFC 5424 style lines. Failed controls use a higher severity."""
    lines = []
    for row in report.get("results", []):
        if row["status"] not in {"failed", "error"}:
            continue
        pri = {"critical": 2, "high": 3, "medium": 4, "low": 5}.get(row["severity"], 6)
        # facility local0 (16) * 8 + severity
        syslog_pri = 16 * 8 + pri
        msg = (
            f"check={row['check_id']} status={row['status']} severity={row['severity']} "
            f"asset={row['asset_name']} category={row['category']} title={row['title']}"
        )
        lines.append(
            f"<{syslog_pri}>1 {report.get('generated_at')} kalqscan kalqscan - {row['check_id']} - {msg}"
        )
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def write_sarif(report: dict[str, Any], path: Path) -> None:
    rules = {}
    results = []
    for row in report.get("results", []):
        if row["status"] != "failed":
            continue
        rules[row["check_id"]] = {
            "id": row["check_id"],
            "shortDescription": {"text": row["title"]},
            "help": {"text": row.get("remediation", "")},
        }
        level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}.get(row["severity"], "warning")
        results.append(
            {
                "ruleId": row["check_id"],
                "level": level,
                "message": {"text": row["reason"]},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": row["asset_name"]}}}],
            }
        )
    sarif = {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {"driver": {"name": "kalqscan", "informationUri": "https://kalmantic.example", "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    path.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")

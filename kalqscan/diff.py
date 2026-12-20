"""Compare a scan with a previous run so CI can fail on new criticals."""

from __future__ import annotations

from typing import Any


def diff_reports(current: dict[str, Any], baseline: dict[str, Any] | None) -> dict[str, Any]:
    if not baseline:
        return {"baseline_run_id": None, "new_failures": [], "resolved": [], "new_criticals": []}
    before = _failed(baseline)
    after = _failed(current)
    new_ids = sorted(set(after) - set(before))
    resolved_ids = sorted(set(before) - set(after))
    new_failures = [after[key] for key in new_ids]
    return {
        "baseline_run_id": baseline.get("run_id"),
        "new_failures": new_failures,
        "resolved": [before[key] for key in resolved_ids],
        "new_criticals": [row for row in new_failures if row.get("severity") == "critical"],
    }


def _failed(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    rows = {}
    for row in report.get("results", []):
        if row.get("status") == "failed":
            rows[row["fingerprint"]] = row
    return rows

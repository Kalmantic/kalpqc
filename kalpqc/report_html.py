"""Render the standalone HTML report for engineers and CXOs."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

from kalpqc.models import ControlResult
from kalpqc.plan import migration_plan
from kalpqc.scoring import top_failures


def write_html(report: dict[str, Any], path: Path) -> None:
    path.write_text(render_html(report), encoding="utf-8")


def render_html(report: dict[str, Any]) -> str:
    results = [_as_result(row) for row in report.get("results", [])]
    template = resources.files("kalpqc.templates").joinpath("report.html").read_text(encoding="utf-8")
    env = Environment(autoescape=select_autoescape(["html"]))
    failed = [r for r in results if r.status == "failed"]
    verified = [r for r in results if r.status == "verified"]
    return env.from_string(template).render(
        report=report,
        scores=report.get("scores", {}),
        deadlines=report.get("deadlines_soon", []),
        notes=report.get("deadline_notes", []),
        top=top_failures(results),
        plan=migration_plan(results),
        failed=failed,
        verified_count=len(verified),
        failed_count=len(failed),
        assets=report.get("assets", []),
        diff=report.get("diff") or {},
        trend=report.get("trend") or [],
        executive=report.get("executive") or {},
        coverage=report.get("regulatory_coverage") or {},
        agility=report.get("agility") or {"notice": "", "average": "", "slow_assets": 0, "assets": []},
        milestones=report.get("planning_milestones") or [],
        show_executive=report.get("profile") == "rbi-qsafe",
    )


def _as_result(row: dict[str, Any]) -> ControlResult:
    return ControlResult(
        check_id=row["check_id"],
        title=row["title"],
        asset_id=row["asset_id"],
        asset_name=row["asset_name"],
        status=row["status"],
        severity=row["severity"],
        category=row["category"],
        reason=row["reason"],
        remediation=row.get("remediation", ""),
        standards=row.get("standards") or [],
        plain=row.get("plain", ""),
        deadline_date=row.get("deadline_date"),
        references=row.get("references") or [],
        mapping_note=row.get("mapping_note") or "",
    )

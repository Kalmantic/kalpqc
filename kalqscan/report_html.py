"""Render the standalone HTML report for engineers and CXOs."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any

from jinja2 import Environment, select_autoescape

from kalqscan.models import ControlResult
from kalqscan.plan import migration_plan
from kalqscan.scoring import top_failures


def write_html(report: dict[str, Any], path: Path) -> None:
    path.write_text(render_html(report), encoding="utf-8")


def render_html(report: dict[str, Any]) -> str:
    results = [_as_result(row) for row in report.get("results", [])]
    template = resources.files("kalqscan.templates").joinpath("report.html").read_text(encoding="utf-8")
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
    )

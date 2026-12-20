"""Load dated deadlines from the data file and turn them into checks."""

from __future__ import annotations

from datetime import date, datetime, timedelta
from importlib import resources
from typing import Any

import yaml

from kalpqc.match import evaluate
from kalpqc.models import Asset, Check, ControlResult


def load_deadline_data() -> dict[str, Any]:
    raw = resources.files("kalpqc.data").joinpath("deadlines.yaml").read_text(encoding="utf-8")
    return yaml.safe_load(raw)


def deadline_checks(data: dict[str, Any] | None = None) -> list[Check]:
    """Each deadline becomes a control. Dates stay in deadlines.yaml."""
    data = data or load_deadline_data()
    checks = []
    for item in data.get("deadlines", []):
        # Milestones are planning dates. They are listed in the report and are
        # not turned into a pass/fail control for every scanned asset.
        if item.get("milestone"):
            continue
        checks.append(
            Check(
                id=f"KQ-DL-{item['id']}",
                title=item["title"],
                severity=item.get("severity", "medium"),
                category="deadline",
                applies_to=list(item.get("applies_to", [])),
                remediation=item.get("remediation", "").strip(),
                standards=list(item.get("standards", [])),
                plain=item.get("plain", "").strip(),
                pass_if={"not": item["match"]},
                deadline_id=item["id"],
            )
        )
    return checks


def upcoming(data: dict[str, Any], today: date | None = None) -> list[dict[str, Any]]:
    """Deadlines that fall within horizon_days, including dates already reached."""
    today = today or date.today()
    horizon = int(data.get("horizon_days", 90))
    end = today + timedelta(days=horizon)
    rows = []
    for item in data.get("deadlines", []):
        when = datetime.strptime(item["date"], "%Y-%m-%d").date()
        if when <= end:
            row = dict(item)
            row["days_remaining"] = (when - today).days
            rows.append(row)
    rows.sort(key=lambda row: row["date"])
    return rows


def milestones(data: dict[str, Any], today: date | None = None) -> list[dict[str, Any]]:
    """Advisory planning dates that are not per-asset controls."""
    today = today or date.today()
    rows = []
    for item in data.get("deadlines", []):
        if not item.get("milestone"):
            continue
        when = datetime.strptime(item["date"], "%Y-%m-%d").date()
        row = dict(item)
        row["days_remaining"] = (when - today).days
        rows.append(row)
    rows.sort(key=lambda row: row["date"])
    return rows


def deadline_date_for(check: Check, data: dict[str, Any]) -> str | None:
    if not check.deadline_id:
        return None
    for item in data.get("deadlines", []):
        if item["id"] == check.deadline_id:
            return item["date"]
    return None


def asset_hits(item: dict[str, Any], asset: Asset) -> bool:
    if asset.kind not in item.get("applies_to", []):
        return False
    return evaluate(item.get("match"), asset.facts)

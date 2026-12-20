"""Load declarative checks and profiles from the package or an imported pack."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from kalqscan.deadlines import deadline_checks
from kalqscan.models import Check


def load_checks(extra_dirs: list[Path] | None = None) -> list[Check]:
    checks: list[Check] = []
    checks.extend(_load_dir(resources.files("kalqscan.checks")))
    for directory in extra_dirs or []:
        checks.extend(_load_path(directory))
    checks.extend(deadline_checks())
    # Later files with the same id replace earlier ones, so a pack can override.
    by_id = {check.id: check for check in checks}
    return list(by_id.values())


def load_profiles() -> dict[str, dict[str, Any]]:
    profiles = {}
    folder = resources.files("kalqscan.profiles")
    for item in folder.iterdir():
        if item.name.endswith(".yaml"):
            data = yaml.safe_load(item.read_text(encoding="utf-8"))
            profiles[data["id"]] = data
    return profiles


def select_checks(checks: list[Check], profile: dict[str, Any]) -> list[Check]:
    wanted = profile.get("checks", ["*"])
    categories = set(profile.get("categories", []))
    selected = []
    for check in checks:
        if wanted != ["*"] and check.id not in wanted:
            continue
        if categories and check.category not in categories:
            continue
        selected.append(check)
    return selected


def _load_dir(folder) -> list[Check]:
    checks: list[Check] = []
    for item in folder.iterdir():
        if item.name.endswith(".yaml"):
            checks.extend(_parse(yaml.safe_load(item.read_text(encoding="utf-8"))))
    return checks


def _load_path(directory: Path) -> list[Check]:
    checks: list[Check] = []
    if not directory.exists():
        return checks
    for path in sorted(directory.glob("*.yaml")):
        checks.extend(_parse(yaml.safe_load(path.read_text(encoding="utf-8"))))
    return checks


def _parse(data: Any) -> list[Check]:
    if data is None:
        return []
    if isinstance(data, list):
        rows = data
    elif isinstance(data, dict) and "checks" in data:
        rows = data["checks"]
    elif isinstance(data, dict) and "id" in data:
        rows = [data]
    else:
        return []
    return [_check(row) for row in rows]


def _check(row: dict[str, Any]) -> Check:
    applies = row.get("applies_to", [])
    if isinstance(applies, str):
        applies = [applies]
    return Check(
        id=row["id"],
        title=row["title"],
        severity=row.get("severity", "medium"),
        category=row.get("category", "weak-today"),
        applies_to=list(applies),
        remediation=(row.get("remediation") or "").strip(),
        standards=list(row.get("standards") or []),
        plain=(row.get("plain") or row["title"]).strip(),
        requires=row.get("requires"),
        pass_if=row.get("pass_if"),
        deadline_id=row.get("deadline_id"),
    )

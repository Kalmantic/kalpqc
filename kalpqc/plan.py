"""Build a short migration plan from failed controls."""

from __future__ import annotations

from kalpqc.models import SEVERITY_RANK, ControlResult

# Lower number means fix sooner. Weak-today criticals come before quantum work.
CATEGORY_ORDER = {"weak-today": 0, "deadline": 1, "agility": 2, "hygiene": 3, "quantum-risk": 4, "inventory": 5}


def migration_plan(results: list[ControlResult], limit: int = 12) -> list[dict]:
    failed = [r for r in results if r.status == "failed"]
    failed.sort(
        key=lambda r: (
            CATEGORY_ORDER.get(r.category, 9),
            SEVERITY_RANK.get(r.severity, 9),
            r.check_id,
        )
    )
    plan = []
    seen = set()
    for result in failed:
        if result.check_id in seen:
            continue
        seen.add(result.check_id)
        assets = [r.asset_name for r in failed if r.check_id == result.check_id]
        plan.append(
            {
                "priority": len(plan) + 1,
                "check_id": result.check_id,
                "title": result.title,
                "severity": result.severity,
                "category": result.category,
                "why": result.plain or result.reason,
                "remediation": result.remediation,
                "standards": result.standards,
                "assets": assets[:12],
                "asset_count": len(assets),
            }
        )
        if len(plan) >= limit:
            break
    return plan

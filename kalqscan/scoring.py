"""Score verified versus failed controls. Weak-today and quantum risk stay separate."""

from __future__ import annotations

from collections import Counter

from kalqscan.models import SEVERITY_RANK, ControlResult

WEIGHT = {"critical": 12, "high": 7, "medium": 3, "low": 1, "info": 0}


def score_results(results: list[ControlResult]) -> dict:
    failed = [r for r in results if r.status == "failed"]
    verified = [r for r in results if r.status == "verified"]
    return {
        "readiness": _score(results),
        "weak_today": _score([r for r in results if r.category == "weak-today"]),
        "quantum_risk": _score([r for r in results if r.category == "quantum-risk"]),
        "verified": len(verified),
        "failed": len(failed),
        "skipped": sum(1 for r in results if r.status == "skipped"),
        "failed_by_severity": dict(Counter(r.severity for r in failed)),
        "failed_by_category": dict(Counter(r.category for r in failed)),
    }


def _score(results: list[ControlResult]) -> int:
    applicable = [r for r in results if r.status in {"verified", "failed"}]
    if not applicable:
        return 100
    total = sum(WEIGHT.get(r.severity, 1) for r in applicable)
    lost = sum(WEIGHT.get(r.severity, 1) for r in applicable if r.status == "failed")
    if total == 0:
        return 100
    return max(0, round(100 * (1 - lost / total)))


def top_failures(results: list[ControlResult], limit: int = 8) -> list[ControlResult]:
    failed = [r for r in results if r.status == "failed"]
    failed.sort(key=lambda r: (SEVERITY_RANK.get(r.severity, 9), r.check_id, r.asset_name))
    return failed[:limit]

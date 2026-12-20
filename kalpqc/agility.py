"""Score how quickly each asset could change algorithm.

The score uses observed agility failures only. It does not claim that any
algorithm named in the 2 December 2026 NSA/CISA/ONCD notice is broken.
"""

from __future__ import annotations

from typing import Any

# Each failed agility signal lowers the asset score. Hybrid gaps weigh more
# because recorded traffic cannot be re-protected after the fact.
PENALTY = {
    "KQ-AGI-001": 15,
    "KQ-AGI-002": 20,
    "KQ-AGI-003": 15,
    "KQ-AGI-004": 10,
    "KQ-AGI-005": 25,
    "KQ-AGI-006": 25,
    "KQ-AGI-007": 15,
}


def agility_summary(assets: list[dict[str, Any]], results: list[dict[str, Any]]) -> dict[str, Any]:
    by_asset: dict[str, list[dict[str, Any]]] = {}
    for row in results:
        if row.get("category") != "agility" or row.get("status") != "failed":
            continue
        by_asset.setdefault(row["asset_id"], []).append(row)

    rows = []
    for asset in assets:
        if asset.get("kind") == "inventory":
            continue
        failures = by_asset.get(asset["asset_id"], [])
        if not failures and asset.get("kind") not in {"tls", "ssh", "file", "code"}:
            continue
        lost = sum(PENALTY.get(item["check_id"], 10) for item in failures)
        score = max(0, 100 - lost)
        rows.append(
            {
                "asset_id": asset["asset_id"],
                "asset_name": asset["name"],
                "kind": asset["kind"],
                "score": score,
                "failed": len(failures),
                "reasons": [item.get("plain") or item.get("title") for item in failures],
            }
        )
    rows.sort(key=lambda item: (item["score"], item["asset_name"]))
    scored = [item["score"] for item in rows]
    return {
        "notice": (
            "On 2 December 2026, NSA, CISA, and the Office of the National Cyber Director "
            "said AI laboratories had disclosed findings that affect some cryptography in use. "
            "They assessed that those advances do not present an immediate and widespread threat. "
            "This section scores how quickly each asset could change algorithm. It does not "
            "claim that any specific algorithm is broken."
        ),
        "assets": rows,
        "average": round(sum(scored) / len(scored)) if scored else 100,
        "slow_assets": sum(1 for item in rows if item["score"] < 70),
    }

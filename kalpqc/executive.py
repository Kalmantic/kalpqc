"""Plain-language board summary for the RBI Q-SAFE profile.

The sentences avoid protocol and algorithm names. Engineers still have the
detailed tables further down the report.
"""

from __future__ import annotations

from typing import Any

# Binding clauses that say keys, algorithms, certificates, and protocols must
# be strong and must not use deprecated standards.
STRONG_CLAUSES = ("Para 24", "Para 140")

# Board sentences avoid algorithm names. The detailed deadline cards keep the technical wording.
BOARD_DEADLINES = {
    "in-cca-dsc-2027": "Indian authorities stop issuing new signature certificates with the older key sizes. Plan replacements at the new required sizes, valid for at most one year.",
    "apple-p256-ca-sign-2027": "Apple will stop accepting new website certificates signed with one older type of authority key.",
    "windows-p256-root-2027": "Windows will stop trusting one older type of root certificate.",
    "browsers-p256-ca-2027": "Major browsers will stop trusting website certificates whose issuing authority uses one older key type.",
}


def executive_summary(report: dict[str, Any]) -> dict[str, Any]:
    assets = [a for a in report.get("assets", []) if a.get("kind") != "inventory"]
    results = report.get("results", [])
    quantum_systems = _quantum_systems(assets)
    expiring = _expiring_certs(assets)
    breaches = _direction_breaches(results)
    actions = _actions(report, quantum_systems, expiring, breaches)
    return {
        "readiness": report.get("scores", {}).get("readiness", 0),
        "systems_scanned": len({a.get("name") for a in assets}),
        "quantum_vulnerable_systems": len(quantum_systems),
        "certificates_expiring_soon": len(expiring),
        "direction_breaches": len(breaches),
        "actions": actions,
        "quantum_names": quantum_systems[:8],
        "expiring_names": expiring[:8],
    }


def _quantum_systems(assets: list[dict[str, Any]]) -> list[str]:
    names = []
    for asset in assets:
        facts = asset.get("facts") or {}
        vulnerable = facts.get("cert.key_type") in {"RSA", "EC", "DSA", "Ed25519", "Ed448"}
        no_hybrid = facts.get("tls.pq_hybrid") is False or facts.get("ssh.pq_hybrid") is False
        code_hit = facts.get("code.quantum_vulnerable") is True
        if vulnerable or no_hybrid or code_hit:
            names.append(asset.get("name") or asset.get("asset_id"))
    return names


def _expiring_certs(assets: list[dict[str, Any]]) -> list[str]:
    names = []
    for asset in assets:
        days = (asset.get("facts") or {}).get("cert.days_remaining")
        if isinstance(days, int) and days <= 60:
            names.append(asset.get("name") or "")
    return names


def _direction_breaches(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    hits = []
    for row in results:
        if row.get("status") != "failed":
            continue
        for ref in row.get("references") or []:
            clause = ref.get("clause") or ""
            if ref.get("status") == "binding" and any(token in clause for token in STRONG_CLAUSES):
                hits.append(row)
                break
    return hits


def _actions(report, quantum_systems, expiring, breaches) -> list[str]:
    actions = []
    if breaches:
        actions.append(
            f"Replace weak or outdated protection on {len(breaches)} checked items that do not meet the bank directions for strong, current protection."
        )
    if expiring:
        actions.append(
            f"Renew {len(expiring)} certificate(s) that expire within 60 days, well before they lapse."
        )
    if quantum_systems:
        actions.append(
            f"List {len(quantum_systems)} system(s) that still rely on older protection a future quantum computer could break, and start with customer-facing and payment systems."
        )
    soon = report.get("deadlines_soon") or []
    for item in soon:
        if item.get("asset_count"):
            # Use the plain sentence. Titles can name algorithms, which this section avoids.
            plain = BOARD_DEADLINES.get(item.get("id")) or "A dated change affects these systems."
            actions.append(
                f"By {item.get('date')}, {item.get('asset_count')} system(s) need attention. {plain}"
            )
            if len(actions) >= 4:
                break
    actions.append(
        "Keep the inventory of protection in use current and repeat this review. A baseline inventory of critical systems is recommended by 31 December 2027."
    )
    return actions[:5]

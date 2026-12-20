"""CERT-In Table 9 and RBI Q-SAFE Annex III inventory as a CSV.

Fields the scanner cannot observe are left blank and named in docs/cbom.md.
Values marked inferred are KalPQC readings, not text copied from a certificate.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

# Column order is stable so a bank can map the file into its own register.
COLUMNS = [
    "asset_id",
    "name",
    "asset_type",
    "primitive",
    "mode",
    "crypto_functions",
    "classical_security_level",
    "oid",
    "algorithm_list",
    "key_id",
    "key_state",
    "key_size",
    "creation_date",
    "activation_date",
    "protocol_version",
    "cipher_suites",
    "subject_name",
    "issuer_name",
    "not_valid_before",
    "not_valid_after",
    "signature_algorithm",
    "subject_public_key",
    "certificate_format",
    "certificate_extension",
    "system_name",
    "asset_layer",
    "business_criticality",
    "data_classification",
    "hosting_exposure",
    "system_owner",
    "algorithm_variant",
    "usage_context",
    "quantum_vulnerability_status",
    "hndl_risk",
    "crypto_agility",
    "pqc_hybrid_compatibility",
    "migration_status",
    "inferred_fields",
]


def write_cbom_csv(report: dict[str, Any], path: Path) -> None:
    rows = build_rows(report)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)


def build_rows(report: dict[str, Any]) -> list[dict[str, str]]:
    rows = []
    for asset in report.get("assets", []):
        if asset.get("kind") == "inventory":
            continue
        rows.extend(_rows_for(asset))
    return rows


def _rows_for(asset: dict[str, Any]) -> list[dict[str, str]]:
    facts = asset.get("facts") or {}
    kind = asset.get("kind")
    rows = []
    if kind in {"tls", "file"} and facts.get("cert.subject"):
        rows.append(_certificate_row(asset, facts))
    if kind == "tls" and facts.get("tls.reachable"):
        rows.append(_protocol_row(asset, facts, "TLS"))
    if kind == "ssh" and facts.get("ssh.reachable"):
        rows.append(_protocol_row(asset, facts, "SSH"))
    if kind == "file" and facts.get("file.kind") in {"private_key", "pkcs12"}:
        rows.append(_key_row(asset, facts))
    if kind == "code":
        rows.append(_algorithm_row(asset, facts))
    return rows


def _base(asset: dict[str, Any]) -> dict[str, str]:
    row = {column: "" for column in COLUMNS}
    row["asset_id"] = asset.get("asset_id", "")
    row["system_name"] = asset.get("name", "")
    row["migration_status"] = "Discovered"
    return row


def _certificate_row(asset: dict[str, Any], facts: dict[str, Any]) -> dict[str, str]:
    row = _base(asset)
    key_type = facts.get("cert.key_type") or ""
    bits = facts.get("cert.key_bits") or ""
    curve = facts.get("cert.curve") or ""
    row.update(
        {
            "name": facts.get("cert.subject") or asset.get("name", ""),
            "asset_type": "certificate",
            "subject_name": facts.get("cert.subject") or "",
            "issuer_name": facts.get("cert.issuer") or "",
            "not_valid_before": facts.get("cert.not_before") or "",
            "not_valid_after": facts.get("cert.not_after") or "",
            "signature_algorithm": facts.get("cert.sig_alg") or "",
            "subject_public_key": f"{key_type} {bits} {curve}".strip(),
            "certificate_format": "X.509",
            "certificate_extension": _extension(asset.get("name", "")),
            "key_size": str(bits),
            "algorithm_variant": f"{key_type}-{bits}".strip("-"),
            "primitive": "digital signature",
            "usage_context": "authentication",
            "asset_layer": "network" if asset.get("kind") == "tls" else "file",
            "quantum_vulnerability_status": _quantum_status(key_type),
            "pqc_hybrid_compatibility": "yes" if facts.get("tls.pq_hybrid") else "no",
            "crypto_agility": _agility_label(facts),
            "inferred_fields": "primitive,usage_context,quantum_vulnerability_status,crypto_agility,classical_security_level",
        }
    )
    row["classical_security_level"] = _classical_level(key_type, facts.get("cert.key_bits"))
    return row


def _protocol_row(asset: dict[str, Any], facts: dict[str, Any], protocol: str) -> dict[str, str]:
    row = _base(asset)
    if protocol == "TLS":
        version = facts.get("tls.negotiated_version") or ""
        suites = facts.get("tls.negotiated_cipher") or ""
        hybrid = facts.get("tls.pq_hybrid")
        groups = ",".join(facts.get("tls.groups") or [])
    else:
        version = facts.get("ssh.banner") or ""
        suites = ",".join(facts.get("ssh.ciphers") or [])
        hybrid = facts.get("ssh.pq_hybrid")
        groups = ",".join(facts.get("ssh.kex") or [])
    row.update(
        {
            "name": f"{protocol} {asset.get('name')}",
            "asset_type": "protocol",
            "protocol_version": str(version),
            "cipher_suites": str(suites),
            "algorithm_list": groups,
            "primitive": "key establishment",
            "usage_context": "data-in-transit",
            "asset_layer": "network",
            "quantum_vulnerability_status": "quantum-weakened" if hybrid else "quantum-vulnerable",
            "pqc_hybrid_compatibility": "yes" if hybrid else "no",
            "hndl_risk": "lower" if hybrid else "present",
            "crypto_agility": "hybrid available" if hybrid else "classical only",
            "inferred_fields": "primitive,usage_context,quantum_vulnerability_status,hndl_risk,crypto_agility",
        }
    )
    return row


def _key_row(asset: dict[str, Any], facts: dict[str, Any]) -> dict[str, str]:
    row = _base(asset)
    key_type = facts.get("cert.key_type") or "unknown"
    bits = facts.get("cert.key_bits") or ""
    state = "unknown"
    if facts.get("file.encrypted"):
        state = "protected"
    elif facts.get("file.unencrypted_private_key"):
        state = "active"
    row.update(
        {
            "name": asset.get("name", ""),
            "asset_type": "key",
            "key_id": asset.get("asset_id", ""),
            "key_state": state,
            "key_size": str(bits),
            "algorithm_variant": f"{key_type}-{bits}".strip("-"),
            "primitive": "public-key",
            "asset_layer": "file",
            "quantum_vulnerability_status": _quantum_status(key_type),
            "inferred_fields": "key_state,primitive,quantum_vulnerability_status",
        }
    )
    return row


def _algorithm_row(asset: dict[str, Any], facts: dict[str, Any]) -> dict[str, str]:
    row = _base(asset)
    label = facts.get("code.algorithm") or ""
    row.update(
        {
            "name": label or asset.get("name", ""),
            "asset_type": "algorithm",
            "algorithm_variant": label,
            "primitive": "other",
            "asset_layer": "application",
            "usage_context": "source code",
            "quantum_vulnerability_status": "quantum-vulnerable" if facts.get("code.quantum_vulnerable") else "yet to be assessed",
            "crypto_agility": "hardcoded" if facts.get("code.hardcoded_algorithm") else "pinned" if facts.get("code.pinned_cert") else "",
            "inferred_fields": "primitive,quantum_vulnerability_status,crypto_agility",
        }
    )
    return row


def _quantum_status(key_type: str) -> str:
    if key_type in {"ML-DSA", "SLH-DSA", "ML-KEM"}:
        return "quantum-resistant"
    if key_type in {"RSA", "EC", "DSA", "Ed25519", "Ed448"}:
        return "quantum-vulnerable"
    return "yet to be assessed"


def _classical_level(key_type: str, bits: Any) -> str:
    # Inferred classical strength bands. Not a FIPS validation result.
    if key_type == "RSA" and isinstance(bits, int):
        if bits >= 3072:
            return "128"
        if bits >= 2048:
            return "112"
        return "below-112"
    if key_type == "EC" and isinstance(bits, int):
        return "128" if bits >= 256 else "below-112"
    return ""


def _agility_label(facts: dict[str, Any]) -> str:
    days = facts.get("cert.validity_days")
    if isinstance(days, int) and days > 366:
        return "long-lived certificate"
    return "renewal within one year"


def _extension(name: str) -> str:
    suffix = Path(name).suffix.lower()
    return suffix if suffix in {".crt", ".cer", ".pem", ".der"} else ""

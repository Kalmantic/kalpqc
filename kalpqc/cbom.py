"""CycloneDX 1.6 cryptographic bill of materials."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from kalpqc import __version__


def write_cbom(report: dict[str, Any], path: Path) -> None:
    path.write_text(json.dumps(build_cbom(report), indent=2) + "\n", encoding="utf-8")


def build_cbom(report: dict[str, Any]) -> dict[str, Any]:
    components = []
    for asset in report.get("assets", []):
        facts = asset.get("facts", {})
        if asset["kind"] in {"tls", "file"} and facts.get("cert.subject"):
            components.append(_certificate(asset, facts))
        if asset["kind"] == "tls" and facts.get("tls.reachable"):
            components.append(_protocol(asset, facts))
        if asset["kind"] == "ssh" and facts.get("ssh.reachable"):
            components.append(_ssh_protocol(asset, facts))
        if asset["kind"] == "code":
            components.append(_algorithm(asset, facts))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": report.get("generated_at"),
            "tools": {"components": [{"type": "application", "name": "kalpqc", "version": __version__}]},
            "component": {"type": "application", "name": "kalpqc-inventory", "bom-ref": "kalpqc-inventory"},
        },
        "components": components,
    }


def _certificate(asset: dict, facts: dict) -> dict:
    ref = f"cert:{asset['asset_id']}"
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": facts.get("cert.subject") or asset["name"],
        "cryptoProperties": {
            "assetType": "certificate",
            "certificateProperties": {
                "subjectName": facts.get("cert.subject"),
                "issuerName": facts.get("cert.issuer"),
                "notValidBefore": facts.get("cert.not_before"),
                "notValidAfter": facts.get("cert.not_after"),
                "certificateFormat": "X.509",
            },
        },
    }


def _protocol(asset: dict, facts: dict) -> dict:
    suites = []
    if facts.get("tls.negotiated_cipher"):
        suites.append({"name": facts["tls.negotiated_cipher"]})
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"proto:{asset['asset_id']}",
        "name": f"TLS {asset['name']}",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {
                "type": "tls",
                "version": facts.get("tls.negotiated_version"),
                "cipherSuites": suites,
            },
        },
    }


def _ssh_protocol(asset: dict, facts: dict) -> dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"proto:{asset['asset_id']}",
        "name": f"SSH {asset['name']}",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {"type": "ssh", "version": facts.get("ssh.banner")},
        },
    }


def _algorithm(asset: dict, facts: dict) -> dict:
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"alg:{asset['asset_id']}",
        "name": facts.get("code.algorithm") or asset["name"],
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {"primitive": "other"},
        },
    }

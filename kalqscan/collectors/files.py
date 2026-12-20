"""Find certificate and key files on disk. Read-only. Private keys are not copied into the report."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from kalqscan.collectors.certinfo import cert_facts, public_key_info
from kalqscan.models import Asset

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
CERT_SUFFIXES = {".pem", ".crt", ".cer", ".cert", ".der", ".p12", ".pfx", ".jks", ".key"}
MAX_FILE_BYTES = 2_000_000


def collect_files(root: str) -> list[Asset]:
    """Walk a directory, or inspect one file, and return crypto assets."""
    path = Path(root)
    if path.is_file():
        asset = _inspect_file(path)
        return [asset] if asset else []
    assets: list[Asset] = []
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            file_path = Path(dirpath) / name
            if file_path.suffix.lower() not in CERT_SUFFIXES and not _maybe_pem(file_path):
                continue
            asset = _inspect_file(file_path)
            if asset:
                assets.append(asset)
    return assets


def _maybe_pem(path: Path) -> bool:
    try:
        if path.stat().st_size > MAX_FILE_BYTES or path.stat().st_size == 0:
            return False
        head = path.read_bytes()[:40]
    except OSError:
        return False
    return head.startswith(b"-----BEGIN")


def _inspect_file(path: Path) -> Asset | None:
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > MAX_FILE_BYTES:
        return None
    facts: dict[str, Any] = {
        "file.path": str(path),
        "file.mode": oct(path.stat().st_mode & 0o777),
        "file.world_readable": bool(path.stat().st_mode & 0o004),
    }
    kind = _classify(path, data, facts)
    if not kind:
        return None
    facts["file.kind"] = kind
    return Asset(f"file:{path}", "file", str(path), facts, evidence={"kind": kind})


def _classify(path: Path, data: bytes, facts: dict[str, Any]) -> str | None:
    suffix = path.suffix.lower()
    if suffix in {".p12", ".pfx"} or data[:2] == b"\x30\x82" and b"-----BEGIN" not in data[:20] and suffix in {".p12", ".pfx"}:
        return _pkcs12(data, facts)
    if suffix == ".jks" or data[:4] == b"\xfe\xed\xfe\xed":
        return _jks(data, facts)
    if b"PRIVATE KEY" in data:
        return _private_key(data, facts)
    if b"BEGIN CERTIFICATE" in data or suffix in {".crt", ".cer", ".der", ".cert"}:
        return _certificate(data, facts)
    if suffix == ".pem":
        return _certificate(data, facts) or _private_key(data, facts)
    return None


def _certificate(data: bytes, facts: dict[str, Any]) -> str | None:
    try:
        if b"BEGIN CERTIFICATE" in data:
            cert = x509.load_pem_x509_certificate(data)
        else:
            cert = x509.load_der_x509_certificate(data)
    except ValueError:
        return None
    facts.update(cert_facts(cert))
    facts["file.encrypted"] = False
    return "certificate"


def _private_key(data: bytes, facts: dict[str, Any]) -> str | None:
    encrypted = b"ENCRYPTED" in data or b"Proc-Type: 4,ENCRYPTED" in data
    facts["file.encrypted"] = encrypted
    facts["file.unencrypted_private_key"] = not encrypted
    if encrypted:
        facts["cert.key_type"] = "unknown"
        return "private_key"
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError):
        try:
            key = serialization.load_der_private_key(data, password=None)
        except (ValueError, TypeError):
            return "private_key"
    key_type, key_bits, curve = public_key_info(key.public_key())
    facts["cert.key_type"] = key_type
    facts["cert.key_bits"] = key_bits
    facts["cert.curve"] = curve
    facts["cert.p256"] = curve in {"secp256r1", "prime256v1"}
    return "private_key"


def _pkcs12(data: bytes, facts: dict[str, Any]) -> str | None:
    try:
        key, cert, extra = pkcs12.load_key_and_certificates(data, None)
    except ValueError:
        # Password-protected stores are inventoried without opening them.
        facts["file.encrypted"] = True
        facts["file.kind_detail"] = "pkcs12-protected"
        return "pkcs12"
    facts["file.encrypted"] = False
    if cert is not None:
        facts.update(cert_facts(cert))
    if key is not None:
        facts["file.unencrypted_private_key"] = True
        key_type, key_bits, curve = public_key_info(key.public_key())
        facts["cert.key_type"] = key_type
        facts["cert.key_bits"] = key_bits
        facts["cert.curve"] = curve
    facts["file.extra_certs"] = len(extra or [])
    return "pkcs12"


def _jks(data: bytes, facts: dict[str, Any]) -> str | None:
    """Record that a Java keystore is present. v1 does not decrypt JKS entries."""
    if data[:4] != b"\xfe\xed\xfe\xed":
        return None
    facts["file.encrypted"] = True
    facts["file.kind_detail"] = "jks"
    facts["file.jks"] = True
    return "jks"

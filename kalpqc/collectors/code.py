"""Heuristic search for weak or quantum-vulnerable crypto in source and config.

This is a text scan, not a full parser. Findings should be reviewed by an engineer.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from kalpqc.models import Asset

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "samples"}
TEXT_SUFFIXES = {
    ".py", ".java", ".go", ".js", ".ts", ".rb", ".php", ".cs", ".c", ".h", ".cpp",
    ".conf", ".cfg", ".ini", ".yml", ".yaml", ".json", ".xml", ".properties", ".env",
    ".toml", ".cnf",
}
MAX_FILE_BYTES = 1_000_000

# pattern, algorithm label, category hint
PATTERNS = (
    (re.compile(r"\bMD5\b|hashlib\.md5|MessageDigest\.getInstance\(\s*\"MD5\"", re.I), "MD5"),
    (re.compile(r"\bSHA-?1\b|hashlib\.sha1|MessageDigest\.getInstance\(\s*\"SHA-?1\"", re.I), "SHA-1"),
    (re.compile(r"\bRC4\b|\bARCFOUR\b", re.I), "RC4"),
    (re.compile(r"\bDES-CBC3\b|\b3DES\b|DESede", re.I), "3DES"),
    (re.compile(r"AES/ECB|MODE_ECB|\bECB\b", re.I), "ECB"),
    (re.compile(r"TLSv1\.0|TLSv1_0|PROTOCOL_TLSv1\b|sslv3|SSLv3", re.I), "legacy-TLS"),
    (re.compile(r"RSA\.generate\(\s*1024|key_size\s*=\s*1024|RSAKeyGenParameterSpec\(\s*1024", re.I), "RSA-1024"),
    (re.compile(r"KeyPairGenerator\.getInstance\(\s*\"RSA\"|rsa\.generate_private_key|RSA/ECB", re.I), "RSA"),
    (re.compile(r"SHA1withRSA|Signature\.getInstance\(\s*\"SHA1", re.I), "SHA1-RSA"),
    (re.compile(r"EC\.generate|secp256r1|prime256v1|ECDSA", re.I), "ECDSA"),
)

# Certificate or public-key pins. A pin makes certificate replacement harder.
PIN_PATTERNS = (
    re.compile(r"pin-sha256|PublicKeyPin|CertificatePinner|ssl[_-]?pinning|NSPinnedDomains", re.I),
)


def collect_code(root: str) -> list[Asset]:
    path = Path(root)
    files = [path] if path.is_file() else _walk(path)
    assets: list[Asset] = []
    for file_path in files:
        assets.extend(_scan_file(file_path))
    return assets


def _walk(root: Path) -> list[Path]:
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            file_path = Path(dirpath) / name
            if file_path.suffix.lower() in TEXT_SUFFIXES:
                found.append(file_path)
    return found


def _scan_file(path: Path) -> list[Asset]:
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            return []
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    assets: list[Asset] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        matched = False
        for pattern, label in PATTERNS:
            if pattern.search(line):
                asset_id = f"code:{path}:{line_no}:{label}"
                facts = {
                    "code.path": str(path),
                    "code.line": line_no,
                    "code.algorithm": label,
                    "code.snippet": stripped[:180],
                    "code.weak_today": label in {"MD5", "SHA-1", "RC4", "3DES", "ECB", "legacy-TLS", "RSA-1024", "SHA1-RSA"},
                    "code.quantum_vulnerable": label in {"RSA", "RSA-1024", "ECDSA", "SHA1-RSA"},
                    # The algorithm name is written in source, so a later change needs a code edit.
                    "code.hardcoded_algorithm": True,
                    "code.pinned_cert": False,
                }
                assets.append(Asset(asset_id, "code", f"{path}:{line_no}", facts))
                matched = True
                break
        if matched:
            continue
        for pattern in PIN_PATTERNS:
            if pattern.search(line):
                facts = {
                    "code.path": str(path),
                    "code.line": line_no,
                    "code.algorithm": "certificate-pin",
                    "code.snippet": stripped[:180],
                    "code.weak_today": False,
                    "code.quantum_vulnerable": False,
                    "code.hardcoded_algorithm": False,
                    "code.pinned_cert": True,
                }
                assets.append(Asset(f"code:{path}:{line_no}:pin", "code", f"{path}:{line_no}", facts))
                break
    return assets

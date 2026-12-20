"""Offline check packs with SHA-256 checksum verification.

v1 uses a checksum file, not a public-key signature. Verify before import.
"""

from __future__ import annotations

import hashlib
import shutil
from pathlib import Path


def write_checksums(pack_dir: Path) -> Path:
    """Write SHA256SUMS for every YAML file in the pack."""
    lines = []
    for path in sorted(pack_dir.rglob("*.yaml")):
        digest = _sha256(path)
        lines.append(f"{digest}  {path.relative_to(pack_dir).as_posix()}")
    out = pack_dir / "SHA256SUMS"
    out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return out


def verify_pack(pack_dir: Path) -> list[str]:
    """Return a list of problems. An empty list means the pack matches SHA256SUMS."""
    sums = pack_dir / "SHA256SUMS"
    if not sums.exists():
        return ["SHA256SUMS is missing"]
    problems = []
    expected = {}
    for line in sums.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, _, name = line.partition("  ")
        expected[name.strip()] = digest.strip()
    for name, digest in expected.items():
        path = pack_dir / name
        if not path.exists():
            problems.append(f"missing {name}")
        elif _sha256(path) != digest:
            problems.append(f"checksum mismatch {name}")
    return problems


def import_pack(pack_dir: Path, dest: Path) -> Path:
    problems = verify_pack(pack_dir)
    if problems:
        raise ValueError("pack verification failed: " + "; ".join(problems))
    dest.mkdir(parents=True, exist_ok=True)
    target = dest / pack_dir.name
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(pack_dir, target)
    return target


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()

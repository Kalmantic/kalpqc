"""Shared data shapes for assets, checks, and control results."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


# Severity order used when sorting findings for the CXO report.
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Target:
    """One host, address, or filesystem path the operator asked us to inspect."""

    host: str
    ports: list[int] = field(default_factory=list)
    kind: str = "auto"  # auto, tls, ssh, http, dns, path
    label: str = ""


@dataclass
class Asset:
    """Something we observed: a TLS endpoint, SSH endpoint, file, or DNS zone."""

    asset_id: str
    kind: str
    name: str
    facts: dict[str, Any] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    error: str | None = None


@dataclass
class Check:
    """A declarative defensive control loaded from YAML."""

    id: str
    title: str
    severity: str
    category: str
    applies_to: list[str]
    remediation: str
    standards: list[str] = field(default_factory=list)
    plain: str = ""
    requires: dict[str, Any] | None = None
    pass_if: dict[str, Any] | None = None
    deadline_id: str | None = None


@dataclass
class ControlResult:
    """Outcome of one check against one asset."""

    check_id: str
    title: str
    asset_id: str
    asset_name: str
    status: str  # verified, failed, skipped, error
    severity: str
    category: str
    reason: str
    remediation: str
    standards: list[str] = field(default_factory=list)
    plain: str = ""
    deadline_date: str | None = None
    # Regulatory references resolved from mappings.yaml. Empty when the check is unmapped.
    references: list[dict[str, str]] = field(default_factory=list)
    mapping_note: str = ""

    @property
    def fingerprint(self) -> str:
        """Stable id used by baseline diff. A new critical uses this key."""
        return f"{self.check_id}|{self.asset_id}"

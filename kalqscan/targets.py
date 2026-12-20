"""Load scan targets from a plain list, CSV, or CMDB-style export.

Accepted plain lines:
  example.com
  example.com:443
  10.0.0.8
  10.0.0.0/28
  /path/to/certs

CSV headers (any subset): host, ports, kind, label
ports may be a single port or a quoted list such as "443,22".
"""

from __future__ import annotations

import csv
import ipaddress
from pathlib import Path

from kalqscan.models import Target
from kalqscan.safety import DEFAULT_MAX_HOSTS

DEFAULT_PORTS = [443, 22]


def load_targets(path: str | Path, max_hosts: int = DEFAULT_MAX_HOSTS) -> list[Target]:
    """Read a target file and expand CIDR ranges up to max_hosts."""
    text = Path(path).read_text(encoding="utf-8")
    if _looks_like_csv(text):
        raw = _parse_csv(text)
    else:
        raw = _parse_lines(text)
    return _expand(raw, max_hosts)


def parse_target_token(token: str, max_hosts: int = DEFAULT_MAX_HOSTS) -> list[Target]:
    """Parse one CLI token such as host, host:port, or CIDR."""
    return _expand(_parse_lines(token), max_hosts)


def _looks_like_csv(text: str) -> bool:
    first = next((line for line in text.splitlines() if line.strip() and not line.startswith("#")), "")
    return "," in first and "host" in first.lower()


def _parse_csv(text: str) -> list[Target]:
    rows = csv.DictReader(line for line in text.splitlines() if line.strip() and not line.startswith("#"))
    targets: list[Target] = []
    for row in rows:
        host = (row.get("host") or row.get("Host") or "").strip()
        if not host:
            continue
        ports = _parse_ports(row.get("ports") or row.get("port") or "")
        kind = (row.get("kind") or "auto").strip() or "auto"
        label = (row.get("label") or row.get("name") or "").strip()
        targets.append(Target(host=host, ports=ports, kind=kind, label=label))
    return targets


def _parse_lines(text: str) -> list[Target]:
    targets: list[Target] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        targets.append(_parse_one(line))
    return targets


def _parse_one(line: str) -> Target:
    if line.startswith("/") or line.startswith("./") or Path(line).exists():
        return Target(host=line, kind="path")
    # host:port, but not IPv6. IPv6 literals can be written as [addr]:port.
    if line.startswith("[") and "]" in line:
        host, _, rest = line[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else ""
        return Target(host=host, ports=[int(port)] if port else [])
    if line.count(":") == 1 and not line.count("/"):
        host, port = line.split(":")
        if port.isdigit():
            return Target(host=host, ports=[int(port)])
    return Target(host=line)


def _parse_ports(value: str) -> list[int]:
    value = (value or "").strip().strip('"')
    if not value:
        return []
    return [int(part.strip()) for part in value.split(",") if part.strip()]


def _expand(targets: list[Target], max_hosts: int) -> list[Target]:
    expanded: list[Target] = []
    for target in targets:
        if "/" in target.host and target.kind != "path":
            network = ipaddress.ip_network(target.host, strict=False)
            hosts = list(network.hosts()) or [network.network_address]
            if len(expanded) + len(hosts) > max_hosts:
                raise ValueError(
                    f"CIDR {target.host} would exceed --max-hosts {max_hosts}. "
                    "Raise the limit only for ranges you are authorized to scan."
                )
            for host in hosts:
                expanded.append(Target(host=str(host), ports=target.ports, kind=target.kind, label=target.label))
        else:
            expanded.append(target)
        if len(expanded) > max_hosts:
            raise ValueError(f"Target list exceeds --max-hosts {max_hosts}.")
    return expanded

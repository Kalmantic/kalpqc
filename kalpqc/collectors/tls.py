"""Observe one TLS endpoint: protocols, certificate, trust, and key exchange.

Every probe is a normal handshake or a ClientHello. Nothing is exploited.
"""

from __future__ import annotations

import ipaddress
import ssl
from typing import Any

from kalpqc.collectors.certinfo import cert_facts, chain_facts, hostname_matches, load_cert
from kalpqc.collectors.tls_chain import fetch_chain
from kalpqc.collectors.tls_hello import (
    GROUP_NAMES,
    GROUP_SECP256_MLKEM768,
    GROUP_SECP384_MLKEM1024,
    GROUP_SECP384R1,
    GROUP_X25519,
    GROUP_X25519_MLKEM768,
    PQ_GROUPS,
    probe_group,
)
from kalpqc.collectors.tls_legacy import probe_selected_cipher
from kalpqc.collectors.tls_session import accepts_cipher, negotiate, read_hsts, speaks
from kalpqc.models import Asset
from kalpqc.safety import RateLimiter

VERSIONS = (
    ("TLSv1", ssl.TLSVersion.TLSv1),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
)

WEAK_CIPHERS = (
    "RC4-SHA",
    "RC4-MD5",
    "DES-CBC3-SHA",
    "ECDHE-RSA-DES-CBC3-SHA",
    "NULL-SHA",
    "EXP-RC4-MD5",
)


def collect_tls(host: str, port: int, timeout: float, limiter: RateLimiter) -> Asset:
    """Scan one TLS host:port and return an asset with flat facts."""
    asset_id = f"tls:{host}:{port}"
    facts: dict[str, Any] = {"tls.host": host, "tls.port": port, "tls.reachable": False}
    evidence: dict[str, Any] = {}
    sni = None if _is_ip(host) else host

    versions = []
    for label, version in VERSIONS:
        limiter.wait()
        if speaks(host, port, version, timeout, sni):
            versions.append(label)
    facts["tls.versions"] = versions
    facts["tls.reachable"] = bool(versions)
    if not versions:
        return _legacy_only(asset_id, host, port, timeout, limiter, sni, facts, evidence)

    limiter.wait()
    negotiated = negotiate(host, port, timeout, sni, host)
    facts.update(negotiated["facts"])
    evidence.update(negotiated["evidence"])

    limiter.wait()
    chain = fetch_chain(host, port, timeout, sni)
    if not chain and negotiated.get("leaf_der"):
        chain = [load_cert(negotiated["leaf_der"])]
    _add_chain(facts, evidence, chain, host)

    groups = []
    group_status = {}
    for group in (GROUP_X25519, GROUP_SECP384R1, GROUP_X25519_MLKEM768, GROUP_SECP256_MLKEM768, GROUP_SECP384_MLKEM1024):
        limiter.wait()
        status = probe_group(host, port, group, timeout, sni)
        group_status[GROUP_NAMES[group]] = status
        if status == "supported":
            groups.append(GROUP_NAMES[group])
    facts["tls.groups"] = groups
    facts["tls.group_status"] = group_status
    pq_checked = any(group_status[GROUP_NAMES[g]] != "unknown" for g in PQ_GROUPS)
    facts["tls.pq_probe"] = "checked" if pq_checked else "unavailable"
    facts["tls.pq_hybrid"] = any(GROUP_NAMES[g] in groups for g in PQ_GROUPS)
    # One family means the server has no second key-exchange algorithm to fall back to.
    families = _kex_families(groups)
    facts["tls.kex_families"] = families
    facts["tls.single_algorithm"] = len(families) <= 1

    weak = []
    for cipher in WEAK_CIPHERS:
        limiter.wait()
        if accepts_cipher(host, port, cipher, timeout, sni):
            weak.append(cipher)
    facts["tls.weak_ciphers"] = weak
    limiter.wait()
    facts["tls.hsts"] = read_hsts(host, port, timeout, sni)
    return Asset(asset_id, "tls", f"{host}:{port}", facts, evidence)


def _legacy_only(asset_id, host, port, timeout, limiter, sni, facts, evidence) -> Asset:
    """Handle servers whose only cipher this OpenSSL build cannot use."""
    limiter.wait()
    selected = probe_selected_cipher(host, port, timeout, sni)
    if not selected:
        return Asset(asset_id, "tls", f"{host}:{port}", facts, evidence, error="no TLS handshake")
    facts["tls.reachable"] = True
    facts["tls.versions"] = [selected["version"]]
    facts["tls.negotiated_version"] = selected["version"]
    facts["tls.negotiated_cipher"] = selected["cipher"]
    facts["tls.weak_ciphers"] = [selected["cipher"]] if selected["weak"] else []
    facts["tls.legacy_probe_only"] = True
    facts["tls.trusted"] = False
    evidence["legacy_probe"] = selected
    limiter.wait()
    chain = fetch_chain(host, port, timeout, sni)
    _add_chain(facts, evidence, chain, host)
    return Asset(asset_id, "tls", f"{host}:{port}", facts, evidence)


def _add_chain(facts, evidence, chain, host) -> None:
    if not chain:
        facts["chain.complete"] = False
        return
    facts.update(cert_facts(chain[0]))
    facts.update(chain_facts(chain))
    facts["cert.hostname_match"] = True if _is_ip(host) else hostname_matches(chain[0], host)
    evidence["chain_subjects"] = [c.subject.rfc4514_string() for c in chain]


def _kex_families(groups: list[str]) -> list[str]:
    """Collapse probed groups into algorithm families for the agility check."""
    families = set()
    for name in groups:
        upper = name.upper()
        if "MLKEM" in upper:
            families.add("hybrid-mlkem")
        elif "25519" in name:
            families.add("x25519")
        elif name.startswith("secp"):
            families.add("nist-ecdh")
        else:
            families.add(name)
    return sorted(families)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False

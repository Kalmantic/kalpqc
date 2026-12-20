"""Read public DNS records that describe email and certificate posture.

Queries go only to the domain under test, through the system resolver.
There is no call to a kalqscan service. Use --no-dns when the scan host
must not resolve names.
"""

from __future__ import annotations

from typing import Any

import dns.exception
import dns.resolver

from kalqscan.models import Asset

# Common DKIM selectors. A miss does not prove DKIM is absent.
DEFAULT_DKIM_SELECTORS = ("default", "google", "selector1", "selector2", "k1", "s1", "dkim", "mail")


def collect_dns(domain: str, timeout: float, selectors: tuple[str, ...] = DEFAULT_DKIM_SELECTORS) -> Asset:
    asset_id = f"dns:{domain}"
    facts: dict[str, Any] = {"dns.domain": domain, "dns.reachable": False}
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout

    txt = _txt(resolver, domain)
    facts["dns.spf"] = any(item.lower().startswith("v=spf1") for item in txt)
    facts["dns.spf_records"] = [item for item in txt if item.lower().startswith("v=spf1")]

    dmarc = _txt(resolver, f"_dmarc.{domain}")
    facts["dns.dmarc"] = any(item.lower().startswith("v=dmarc1") for item in dmarc)
    facts["dns.dmarc_policy"] = _dmarc_policy(dmarc)

    found = []
    for selector in selectors:
        records = _txt(resolver, f"{selector}._domainkey.{domain}")
        if any("v=dkim1" in item.lower() or "p=" in item.lower() for item in records):
            found.append(selector)
    facts["dns.dkim_selectors"] = found
    facts["dns.dkim_present"] = bool(found)

    caa = _query(resolver, domain, "CAA")
    facts["dns.caa"] = bool(caa)
    facts["dns.caa_records"] = caa

    dnskey = _query(resolver, domain, "DNSKEY")
    ds = _query(resolver, domain, "DS")
    facts["dns.dnssec"] = bool(dnskey or ds)
    facts["dns.reachable"] = True
    return Asset(asset_id, "dns", domain, facts)


def _txt(resolver: dns.resolver.Resolver, name: str) -> list[str]:
    answers = _query_raw(resolver, name, "TXT")
    values = []
    for item in answers:
        if hasattr(item, "strings"):
            values.append(b"".join(item.strings).decode("utf-8", "replace"))
        else:
            values.append(str(item).strip('"'))
    return values


def _query(resolver: dns.resolver.Resolver, name: str, rdtype: str) -> list[str]:
    return [item.to_text() for item in _query_raw(resolver, name, rdtype)]


def _query_raw(resolver, name: str, rdtype: str):
    try:
        return list(resolver.resolve(name, rdtype))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    except dns.exception.DNSException:
        return []


def _dmarc_policy(records: list[str]) -> str:
    for record in records:
        for part in record.split(";"):
            part = part.strip()
            if part.lower().startswith("p="):
                return part.split("=", 1)[1].strip().lower()
    return ""

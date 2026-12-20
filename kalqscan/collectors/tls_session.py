"""TLS handshake helpers used by the TLS collector."""

from __future__ import annotations

import socket
import ssl
from typing import Any


def speaks(host, port, version, timeout, sni) -> bool:
    ctx = tls_context(verify=False)
    try:
        ctx.minimum_version = version
        ctx.maximum_version = version
    except ValueError:
        return False
    return handshake(host, port, ctx, timeout, sni) is not None


def negotiate(host, port, timeout, sni, verify_name) -> dict[str, Any]:
    """Default handshake: negotiated version, cipher, trust, and leaf bytes."""
    trusted_ctx = ssl.create_default_context()
    trusted = handshake(host, port, trusted_ctx, timeout, verify_name)
    # A verification failure is not a successful trusted handshake.
    trusted_ok = bool(trusted and trusted.get("leaf") and not trusted.get("verify_failed"))
    plain = trusted if trusted_ok else handshake(host, port, tls_context(verify=False), timeout, sni)
    facts = {
        "tls.trusted": trusted_ok,
        "tls.negotiated_version": None,
        "tls.negotiated_cipher": None,
    }
    evidence: dict[str, Any] = {}
    leaf = None
    if plain and plain.get("leaf"):
        facts["tls.negotiated_version"] = plain["version"]
        facts["tls.negotiated_cipher"] = plain["cipher"]
        leaf = plain["leaf"]
        evidence["trust_error"] = None if trusted_ok else (trusted or {}).get("error")
    return {"facts": facts, "evidence": evidence, "leaf_der": leaf}


def handshake(host, port, ctx, timeout, sni) -> dict[str, Any] | None:
    try:
        with socket.create_connection((host, port), timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                cipher = tls.cipher()
                return {
                    "version": tls.version(),
                    "cipher": cipher[0] if cipher else None,
                    "leaf": tls.getpeercert(binary_form=True),
                }
    except ssl.SSLCertVerificationError as exc:
        return {"version": None, "cipher": None, "leaf": None, "error": str(exc), "verify_failed": True}
    except (ssl.SSLError, OSError, TimeoutError, ValueError):
        return None


def accepts_cipher(host, port, cipher, timeout, sni) -> bool:
    ctx = tls_context(verify=False)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(f"{cipher}:@SECLEVEL=0")
    except ssl.SSLError:
        return False
    result = handshake(host, port, ctx, timeout, sni)
    return bool(result and result.get("cipher"))


def read_hsts(host, port, timeout, sni) -> bool | None:
    """Read Strict-Transport-Security from one HTTPS GET. None if not HTTP."""
    ctx = tls_context(verify=False)
    try:
        with socket.create_connection((host, port), timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as tls:
                req = f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nUser-Agent: kalqscan\r\n\r\n"
                tls.sendall(req.encode("ascii"))
                data = tls.recv(8192).decode("latin1", "replace")
    except (ssl.SSLError, OSError, TimeoutError):
        return None
    if not data.startswith("HTTP/"):
        return None
    return "strict-transport-security:" in data.lower()


def tls_context(verify: bool) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED if verify else ssl.CERT_NONE
    if verify:
        ctx.check_hostname = True
    try:
        # ALL lets inventory finish on servers that only offer legacy suites.
        # Weak suites are still reported by the separate weak-cipher probe.
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass
    return ctx

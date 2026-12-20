"""Turn an X.509 certificate into flat facts used by checks and the CBOM."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtensionOID, NameOID


P256_NAMES = {"secp256r1", "prime256v1"}


def load_cert(data: bytes) -> x509.Certificate:
    """Load PEM or DER certificate bytes."""
    if b"-----BEGIN" in data:
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def cert_facts(cert: x509.Certificate, prefix: str = "cert") -> dict[str, Any]:
    """Describe one certificate: key, signature, names, and dates."""
    now = datetime.now(timezone.utc)
    not_after = _aware(cert.not_valid_after_utc)
    not_before = _aware(cert.not_valid_before_utc)
    key_type, key_bits, curve = public_key_info(cert.public_key())
    sig = cert.signature_algorithm_oid._name
    facts = {
        f"{prefix}.subject": cert.subject.rfc4514_string(),
        f"{prefix}.issuer": cert.issuer.rfc4514_string(),
        f"{prefix}.not_before": not_before.isoformat(),
        f"{prefix}.not_after": not_after.isoformat(),
        f"{prefix}.days_remaining": (not_after - now).days,
        # Lifetime in days. Used by the agility check for certificates longer than one year.
        f"{prefix}.validity_days": (not_after - not_before).days,
        f"{prefix}.expired": not_after < now,
        f"{prefix}.not_yet_valid": not_before > now,
        f"{prefix}.key_type": key_type,
        f"{prefix}.key_bits": key_bits,
        f"{prefix}.curve": curve,
        f"{prefix}.sig_alg": sig,
        f"{prefix}.sig_hash": _sig_hash(sig),
        f"{prefix}.self_signed": cert.subject == cert.issuer,
        f"{prefix}.sans": _sans(cert),
        f"{prefix}.serial": format(cert.serial_number, "x"),
        f"{prefix}.is_ca": _is_ca(cert),
        f"{prefix}.p256": curve in P256_NAMES,
    }
    return facts


def public_key_info(key) -> tuple[str, int | None, str | None]:
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.curve.key_size, key.curve.name
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, "ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 448, "ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, None
    return type(key).__name__, None, None


def chain_facts(certs: list[x509.Certificate]) -> dict[str, Any]:
    """Facts about issuing CAs. Leaf P-256 is tracked separately from CA P-256."""
    ca_curves: list[str] = []
    ca_keys: list[str] = []
    root_p256 = False
    any_ca_p256 = False
    for index, cert in enumerate(certs):
        if index == 0:
            continue
        key_type, _bits, curve = public_key_info(cert.public_key())
        ca_keys.append(key_type)
        if curve:
            ca_curves.append(curve)
        if curve in P256_NAMES:
            any_ca_p256 = True
            # The last certificate is treated as the root when it is self-signed
            # or when it is the final certificate the server sent.
            if index == len(certs) - 1 or cert.subject == cert.issuer:
                root_p256 = True
    return {
        "chain.length": len(certs),
        "chain.ca_curves": ca_curves,
        "chain.ca_key_types": ca_keys,
        "chain.has_p256_ca": any_ca_p256,
        "chain.has_p256_root": root_p256,
        "chain.complete": len(certs) > 1,
    }


def hostname_matches(cert: x509.Certificate, host: str) -> bool:
    """Check DNS SAN, then CN. IP targets are matched against IP SANs."""
    names = _sans(cert)
    cn = _cn(cert)
    if cn and cn not in names:
        names.append(cn)
    host = host.lower().rstrip(".")
    for name in names:
        if _match_name(host, name.lower().rstrip(".")):
            return True
    return False


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    except x509.ExtensionNotFound:
        return []
    names = [n.lower() for n in ext.value.get_values_for_type(x509.DNSName)]
    names.extend(str(ip) for ip in ext.value.get_values_for_type(x509.IPAddress))
    return names


def _cn(cert: x509.Certificate) -> str | None:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return attrs[0].value if attrs else None


def _match_name(host: str, pattern: str) -> bool:
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host.count(".") == pattern.count(".")
    return host == pattern


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca)
    except x509.ExtensionNotFound:
        return False


def _sig_hash(sig_name: str) -> str:
    lowered = sig_name.lower()
    for name in ("sha512", "sha384", "sha256", "sha224", "sha1", "md5"):
        if name in lowered:
            return name
    return lowered


def _aware(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value

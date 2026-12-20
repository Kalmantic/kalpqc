"""Minimal TLS 1.3 ClientHello used only to learn a server's key-exchange group.

We send one ClientHello that offers a single named group and read the
ServerHello. The ServerHello is not encrypted, so the selected group is
visible without finishing the handshake. No application data is sent.
"""

from __future__ import annotations

import os
import socket
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

# IANA TLS Supported Groups. Hybrid values are from RFC 10024.
GROUP_X25519 = 29
GROUP_SECP256R1 = 23
GROUP_SECP384R1 = 24
GROUP_X25519_MLKEM768 = 4588  # 0x11EC
GROUP_SECP256_MLKEM768 = 4587
GROUP_SECP384_MLKEM1024 = 4589

GROUP_NAMES = {
    GROUP_X25519: "x25519",
    GROUP_SECP256R1: "secp256r1",
    GROUP_SECP384R1: "secp384r1",
    GROUP_X25519_MLKEM768: "X25519MLKEM768",
    GROUP_SECP256_MLKEM768: "SecP256r1MLKEM768",
    GROUP_SECP384_MLKEM1024: "SecP384r1MLKEM1024",
}

PQ_GROUPS = {GROUP_X25519_MLKEM768, GROUP_SECP256_MLKEM768, GROUP_SECP384_MLKEM1024}


def probe_group(host: str, port: int, group: int, timeout: float, sni: str | None) -> str:
    """Return 'supported', 'unsupported', or 'unknown' for one named group."""
    try:
        share = _client_share(group)
    except Exception:
        return "unknown"
    try:
        status, selected = _exchange(host, port, group, share, timeout, sni or host)
    except OSError:
        return "unknown"
    if status == "ok" and selected == group:
        return "supported"
    if status in {"alert", "ok"}:
        return "unsupported"
    return "unknown"


def _client_share(group: int) -> bytes:
    """Build a real key share. A dummy share can be rejected even when the group works."""
    if group == GROUP_X25519:
        return _x25519_public()
    if group == GROUP_X25519_MLKEM768:
        # RFC 10024: ML-KEM-768 encapsulation key, then the X25519 share.
        return _mlkem_public(mlkem.MLKEM768PrivateKey) + _x25519_public()
    if group == GROUP_SECP256_MLKEM768:
        return _mlkem_public(mlkem.MLKEM768PrivateKey) + _ec_public("secp256r1")
    if group == GROUP_SECP384_MLKEM1024:
        return _mlkem_public(mlkem.MLKEM1024PrivateKey) + _ec_public("secp384r1")
    if group in {GROUP_SECP256R1, GROUP_SECP384R1}:
        name = "secp256r1" if group == GROUP_SECP256R1 else "secp384r1"
        return _ec_public(name)
    raise ValueError(f"unsupported probe group {group}")


def _x25519_public() -> bytes:
    key = x25519.X25519PrivateKey.generate()
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _mlkem_public(factory) -> bytes:
    return factory.generate().public_key().public_bytes_raw()


def _ec_public(curve_name: str) -> bytes:
    from cryptography.hazmat.primitives.asymmetric import ec

    curve = ec.SECP256R1() if curve_name == "secp256r1" else ec.SECP384R1()
    key = ec.generate_private_key(curve)
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def _exchange(host, port, group, share, timeout, sni) -> tuple[str, int | None]:
    hello = _client_hello(sni, group, share)
    with socket.create_connection((host, port), timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(hello)
        record = _read_record(sock)
    if not record:
        return "unknown", None
    rtype, payload = record
    if rtype == 21:
        return "alert", None
    if rtype == 22 and payload[:1] == b"\x02":
        return "ok", _selected_group(payload)
    return "unknown", None


def _client_hello(host: str, group: int, share: bytes) -> bytes:
    random = os.urandom(32)
    session_id = os.urandom(32)
    ciphers = b"".join(struct.pack("!H", c) for c in (0x1301, 0x1302, 0x1303))
    extensions = b"".join(
        [
            _ext(0, _sni(host)),
            _ext(10, struct.pack("!HH", 2, group)),
            _ext(13, _signature_algorithms()),
            _ext(43, b"\x02\x03\x04"),
            _ext(51, _key_share(group, share)),
        ]
    )
    body = (
        b"\x03\x03"
        + random
        + bytes([len(session_id)])
        + session_id
        + struct.pack("!H", len(ciphers))
        + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def _sni(host: str) -> bytes:
    raw = host.encode("idna")
    return struct.pack("!HBH", len(raw) + 3, 0, len(raw)) + raw


def _signature_algorithms() -> bytes:
    algs = (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201)
    packed = b"".join(struct.pack("!H", a) for a in algs)
    return struct.pack("!H", len(packed)) + packed


def _key_share(group: int, share: bytes) -> bytes:
    entry = struct.pack("!HH", group, len(share)) + share
    return struct.pack("!H", len(entry)) + entry


def _read_record(sock: socket.socket) -> tuple[int, bytes] | None:
    header = _read_exact(sock, 5)
    if len(header) < 5:
        return None
    length = int.from_bytes(header[3:5], "big")
    payload = _read_exact(sock, length)
    return header[0], payload


def _read_exact(sock: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _selected_group(handshake: bytes) -> int | None:
    """Read the key_share extension from a ServerHello or HelloRetryRequest."""
    if len(handshake) < 4:
        return None
    body = handshake[4:]
    if len(body) < 35:
        return None
    body = body[2 + 32 :]
    sid_len = body[0]
    body = body[1 + sid_len + 3 :]  # session id, cipher suite, compression
    if len(body) < 2:
        return None
    ext_len = int.from_bytes(body[:2], "big")
    ext = body[2 : 2 + ext_len]
    while len(ext) >= 4:
        ext_type = int.from_bytes(ext[:2], "big")
        ext_size = int.from_bytes(ext[2:4], "big")
        data = ext[4 : 4 + ext_size]
        ext = ext[4 + ext_size :]
        if ext_type == 51 and len(data) >= 2:
            return int.from_bytes(data[:2], "big")
    return None

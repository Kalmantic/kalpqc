"""See which TLS 1.2 cipher a server selects, even if this OpenSSL cannot use it.

Some builds cannot offer RC4. A raw ClientHello can still show that the server
chose RC4 or 3DES. The probe stops after ServerHello and sends no application data.
"""

from __future__ import annotations

import os
import socket
import struct

CIPHERS = (
    (0x0005, "RC4-SHA"),
    (0x0004, "RC4-MD5"),
    (0x000A, "DES-CBC3-SHA"),
    (0x002F, "AES128-SHA"),
    (0x0035, "AES256-SHA"),
    (0xC013, "ECDHE-RSA-AES128-SHA"),
    (0xC014, "ECDHE-RSA-AES256-SHA"),
)
WEAK = {"RC4-SHA", "RC4-MD5", "DES-CBC3-SHA"}


def probe_selected_cipher(host: str, port: int, timeout: float, sni: str | None) -> dict | None:
    """Return version and cipher chosen by the server, or None."""
    hello = _client_hello(sni or host)
    try:
        with socket.create_connection((host, port), timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(hello)
            record = _read_record(sock)
    except OSError:
        return None
    if not record or record[0] != 22:
        return None
    return _parse_server_hello(record[1])


def _client_hello(host: str) -> bytes:
    random = os.urandom(32)
    ciphers = b"".join(struct.pack("!H", code) for code, _name in CIPHERS)
    sni = host.encode("idna")
    sni_body = struct.pack("!HBH", len(sni) + 3, 0, len(sni)) + sni
    ext = struct.pack("!HH", 0, len(sni_body)) + sni_body
    body = (
        b"\x03\x03"
        + random
        + b"\x00"
        + struct.pack("!H", len(ciphers))
        + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(ext))
        + ext
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _parse_server_hello(payload: bytes) -> dict | None:
    if not payload or payload[0] != 2 or len(payload) < 40:
        return None
    body = payload[4:]
    version = int.from_bytes(body[:2], "big")
    sid_len = body[34]
    cipher_at = 35 + sid_len
    if len(body) < cipher_at + 2:
        return None
    cipher_id = int.from_bytes(body[cipher_at : cipher_at + 2], "big")
    names = dict(CIPHERS)
    label = {0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2"}.get(version, "TLSv1.2")
    name = names.get(cipher_id, f"0x{cipher_id:04x}")
    return {"version": label, "cipher": name, "weak": name in WEAK}


def _read_record(sock: socket.socket):
    header = _read_exact(sock, 5)
    if len(header) < 5:
        return None
    length = int.from_bytes(header[3:5], "big")
    return header[0], _read_exact(sock, length)


def _read_exact(sock: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf

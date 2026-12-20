"""Observe an SSH server's advertised algorithms.

The server sends its banner and KEXINIT before authentication. We read those
two messages and disconnect. No username, password, or key is sent.
"""

from __future__ import annotations

import socket
import struct
from typing import Any

from kalpqc.models import Asset
from kalpqc.safety import RateLimiter

PQ_KEX_MARKERS = ("sntrup761", "mlkem", "kyber")
WEAK_KEX = (
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "rsa1024-sha1",
)
WEAK_HOSTKEY = ("ssh-rsa", "ssh-dss", "ssh-dss-cert", "ssh-rsa-cert")
WEAK_CIPHER = ("arcfour", "arcfour128", "arcfour256", "3des-cbc", "blowfish-cbc", "cast128-cbc", "none")
WEAK_MAC = ("hmac-md5", "hmac-md5-96", "hmac-sha1-96", "hmac-ripemd160")


def collect_ssh(host: str, port: int, timeout: float, limiter: RateLimiter) -> Asset:
    limiter.wait()
    asset_id = f"ssh:{host}:{port}"
    facts: dict[str, Any] = {"ssh.host": host, "ssh.port": port, "ssh.reachable": False}
    try:
        banner, kex = _read_kexinit(host, port, timeout)
    except OSError as exc:
        return Asset(asset_id, "ssh", f"{host}:{port}", facts, error=str(exc))

    facts["ssh.reachable"] = True
    facts["ssh.banner"] = banner
    facts["ssh.kex"] = kex.get("kex", [])
    facts["ssh.host_keys"] = kex.get("host_keys", [])
    facts["ssh.ciphers"] = kex.get("ciphers", [])
    facts["ssh.macs"] = kex.get("macs", [])
    facts["ssh.pq_hybrid"] = any(_is_pq(name) for name in facts["ssh.kex"])
    facts["ssh.weak_kex"] = [n for n in facts["ssh.kex"] if n in WEAK_KEX or n.endswith("-sha1")]
    facts["ssh.weak_host_keys"] = [n for n in facts["ssh.host_keys"] if _weak_host_key(n)]
    facts["ssh.weak_ciphers"] = [n for n in facts["ssh.ciphers"] if _weak_cipher(n)]
    facts["ssh.weak_macs"] = [n for n in facts["ssh.macs"] if n in WEAK_MAC or n.startswith("hmac-md5")]
    families = sorted({_host_family(name) for name in facts["ssh.host_keys"]})
    facts["ssh.host_key_families"] = families
    # A single host-key family makes an algorithm change a coordinated cutover.
    facts["ssh.single_host_key"] = len(families) <= 1
    return Asset(asset_id, "ssh", f"{host}:{port}", facts, evidence={"kex": kex})


def _host_family(name: str) -> str:
    lowered = name.lower()
    if "ed25519" in lowered:
        return "ed25519"
    if "ed448" in lowered:
        return "ed448"
    if "rsa" in lowered:
        return "rsa"
    if "ecdsa" in lowered or "nistp" in lowered:
        return "ecdsa"
    if "dss" in lowered:
        return "dsa"
    return lowered


def _read_kexinit(host: str, port: int, timeout: float) -> tuple[str, dict[str, list[str]]]:
    with socket.create_connection((host, port), timeout) as sock:
        sock.settimeout(timeout)
        banner = _read_banner(sock)
        # Identify ourselves so the server sends KEXINIT. This is not authentication.
        sock.sendall(b"SSH-2.0-kalpqc_0.2\r\n")
        packet = _read_packet(sock)
    return banner, parse_kexinit(packet)


def _read_banner(sock: socket.socket) -> str:
    buf = b""
    while b"\n" not in buf and len(buf) < 512:
        chunk = sock.recv(256)
        if not chunk:
            break
        buf += chunk
    line = buf.split(b"\n", 1)[0].decode("utf-8", "replace").strip()
    if not line.startswith("SSH-"):
        raise OSError("not an SSH banner")
    return line


def _read_packet(sock: socket.socket) -> bytes:
    header = _read_exact(sock, 5)
    if len(header) < 5:
        raise OSError("short SSH packet")
    packet_len = struct.unpack("!I", header[:4])[0]
    padding = header[4]
    rest = _read_exact(sock, packet_len - 1)
    payload = rest[: packet_len - padding - 1]
    return payload


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    """Parse SSH_MSG_KEXINIT name-lists. Payload starts with the message type."""
    if not payload or payload[0] != 20:
        raise OSError("expected SSH KEXINIT")
    offset = 17  # type byte + 16 cookie bytes
    names = ["kex", "host_keys", "ciphers_c2s", "ciphers_s2c", "macs_c2s", "macs_s2c"]
    parsed: dict[str, list[str]] = {}
    for name in names:
        length = struct.unpack("!I", payload[offset : offset + 4])[0]
        offset += 4
        raw = payload[offset : offset + length].decode("ascii", "replace")
        offset += length
        parsed[name] = [item for item in raw.split(",") if item]
    parsed["ciphers"] = sorted(set(parsed["ciphers_c2s"]) | set(parsed["ciphers_s2c"]))
    parsed["macs"] = sorted(set(parsed["macs_c2s"]) | set(parsed["macs_s2c"]))
    return parsed


def _read_exact(sock: socket.socket, size: int) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            break
        buf += chunk
    return buf


def _is_pq(name: str) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in PQ_KEX_MARKERS)


def _weak_host_key(name: str) -> bool:
    # ssh-rsa means RSA with SHA-1 signatures. rsa-sha2-* is the modern form.
    return name == "ssh-rsa" or name.startswith("ssh-dss") or name in WEAK_HOSTKEY


def _weak_cipher(name: str) -> bool:
    lowered = name.lower()
    return any(token in lowered for token in ("arcfour", "3des", "blowfish", "cast128", "none")) or lowered.endswith("-cbc")

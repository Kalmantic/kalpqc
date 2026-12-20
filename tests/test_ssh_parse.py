import struct

from kalqscan.collectors.ssh import parse_kexinit


def _namelist(text: str) -> bytes:
    raw = text.encode()
    return struct.pack("!I", len(raw)) + raw


def test_parse_kexinit_reads_hybrid_and_host_keys():
    payload = b"\x14" + b"\x00" * 16
    payload += _namelist("mlkem768x25519-sha256,curve25519-sha256")
    payload += _namelist("ssh-ed25519,rsa-sha2-512")
    payload += _namelist("aes128-gcm@openssh.com")
    payload += _namelist("aes128-gcm@openssh.com")
    payload += _namelist("hmac-sha2-256")
    payload += _namelist("hmac-sha2-256")
    parsed = parse_kexinit(payload)
    assert "mlkem768x25519-sha256" in parsed["kex"]
    assert parsed["host_keys"] == ["ssh-ed25519", "rsa-sha2-512"]

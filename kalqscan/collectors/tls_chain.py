"""Collect the certificate chain a TLS server presents.

Python 3.12 does not expose the peer chain, so we ask the local openssl
client when it is installed. openssl completes the handshake and prints
the certificates. It sends no application data beyond the handshake.
If openssl is missing, the caller still has the leaf certificate.
"""

from __future__ import annotations

import shutil
import subprocess

from cryptography import x509

from kalqscan.collectors.certinfo import load_cert


def fetch_chain(host: str, port: int, timeout: float, servername: str | None) -> list[x509.Certificate]:
    """Return the presented chain, leaf first. Empty if openssl cannot connect."""
    openssl = shutil.which("openssl")
    if not openssl:
        return []
    command = [
        openssl,
        "s_client",
        "-connect",
        f"{host}:{port}",
        "-showcerts",
        "-verify_quiet",
    ]
    if servername:
        command.extend(["-servername", servername])
    try:
        proc = subprocess.run(
            command,
            input=b"",
            capture_output=True,
            timeout=timeout + 2,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return []
    return _parse_pems(proc.stdout.decode("utf-8", "replace"))


def _parse_pems(text: str) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    marker = "-----BEGIN CERTIFICATE-----"
    end = "-----END CERTIFICATE-----"
    start = 0
    while True:
        begin = text.find(marker, start)
        if begin < 0:
            break
        stop = text.find(end, begin)
        if stop < 0:
            break
        pem = text[begin : stop + len(end)].encode("ascii")
        try:
            certs.append(load_cert(pem))
        except ValueError:
            pass
        start = stop + len(end)
    return certs

"""Local TLS fixture. No external network is required."""

import datetime
import socket
import ssl
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from kalqscan.collectors.tls import collect_tls
from kalqscan.engine import evaluate_checks
from kalqscan.checks_load import load_checks
from kalqscan.deadlines import load_deadline_data
from kalqscan.safety import RateLimiter


def _cert(tmp_path: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=10))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "cert.pem"
    key_path = tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _serve(cert_path, key_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_path, key_path)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    port = sock.getsockname()[1]

    def loop():
        while True:
            try:
                client, _ = sock.accept()
            except OSError:
                break
            try:
                tls = ctx.wrap_socket(client, server_side=True)
                tls.recv(1024)
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                tls.close()
            except ssl.SSLError:
                client.close()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    return sock, port


def test_local_self_signed_cert_fails_trust(tmp_path):
    cert_path, key_path = _cert(tmp_path)
    sock, port = _serve(cert_path, key_path)
    try:
        asset = collect_tls("127.0.0.1", port, timeout=4, limiter=RateLimiter(0))
    finally:
        sock.close()
    assert asset.facts["tls.reachable"] is True
    assert asset.facts["cert.key_type"] == "RSA"
    assert asset.facts["cert.key_bits"] == 2048
    assert asset.facts["tls.trusted"] is False
    checks = [c for c in load_checks() if c.id == "KQ-TLS-008"]
    results = evaluate_checks([asset], checks, load_deadline_data())
    assert results[0].status == "failed"

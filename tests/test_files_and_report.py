import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from kalpqc.cbom import build_cbom
from kalpqc.collectors.code import collect_code
from kalpqc.collectors.files import collect_files
from kalpqc.report_html import render_html


def test_file_inventory_reads_certificate(tmp_path: Path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "files.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=20))
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "server.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    assets = collect_files(str(tmp_path))
    assert assets
    assert assets[0].facts["cert.key_bits"] == 2048


def test_code_scan_finds_sha1(tmp_path: Path):
    (tmp_path / "app.py").write_text("import hashlib\nhashlib.sha1(b'x')\n", encoding="utf-8")
    assets = collect_code(str(tmp_path))
    assert any(a.facts["code.algorithm"] == "SHA-1" for a in assets)


def test_html_and_cbom_render():
    report = {
        "generated_at": "2026-12-20T00:00:00+00:00",
        "profile": "bank-baseline",
        "profile_title": "Bank baseline",
        "deadline_verified_on": "2026-12-20",
        "scores": {
            "readiness": 80,
            "weak_today": 70,
            "quantum_risk": 40,
            "verified": 1,
            "failed": 1,
            "failed_by_severity": {"high": 1},
        },
        "deadlines_soon": [],
        "deadline_notes": [],
        "assets": [{"asset_id": "tls:x:443", "kind": "tls", "name": "x:443", "facts": {"cert.subject": "CN=x", "tls.reachable": True}, "evidence": {}, "error": None}],
        "results": [
            {
                "check_id": "KQ-TLS-008",
                "title": "trust",
                "asset_id": "tls:x:443",
                "asset_name": "x:443",
                "status": "failed",
                "severity": "high",
                "category": "weak-today",
                "reason": "untrusted",
                "remediation": "fix",
                "standards": [],
                "plain": "untrusted",
                "fingerprint": "KQ-TLS-008|tls:x:443",
            }
        ],
    }
    html = render_html(report)
    assert "Deadlines in the next 90 days" in html
    assert "Overall readiness" in html
    assert "KalPQC" in html
    assert "Find your weak crypto today, plan your quantum migration tomorrow." in html
    cbom = build_cbom(report)
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"

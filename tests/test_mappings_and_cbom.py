from pathlib import Path

from kalpqc.cbom_csv import COLUMNS, build_rows
from kalpqc.checks_load import load_checks
from kalpqc.deadlines import load_deadline_data
from kalpqc.export_json import write_jsonl, write_sarif, write_syslog
from kalpqc.mappings import load_mappings, references_for, unmapped_note
from kalpqc.report_html import render_html


def test_every_mapping_check_id_is_a_real_check():
    known = {check.id for check in load_checks()}
    data = load_mappings()
    mapped = [row["check"] for row in data["mappings"]]
    unmapped = [row["check"] for row in data["unmapped"]]
    missing = [check_id for check_id in mapped + unmapped if check_id not in known]
    assert missing == []


def test_every_check_has_a_reference_or_an_unmapped_note():
    data = load_mappings()
    mapped = {row["check"] for row in data["mappings"]}
    unmapped = {row["check"]: row.get("note") for row in data["unmapped"]}
    for check in load_checks():
        refs = references_for(check.id, data)
        note = unmapped_note(check.id, data)
        assert refs or note, check.id
        if check.id in mapped:
            assert refs
            for ref in refs:
                assert ref["framework"]
                assert ref["clause"]
                assert ref["title"]
                assert ref["url"]
                assert ref["status"] in {"binding", "advisory", "planning"}
        else:
            assert check.id in unmapped
            assert unmapped[check.id]


def test_deadline_milestones_are_in_the_data_file():
    dates = {item["id"]: item["date"] for item in load_deadline_data()["deadlines"]}
    assert dates["dst-foundations-2027"] == "2027-12-31"
    assert dates["dst-high-priority-2028"] == "2028-12-31"
    assert dates["dst-full-adoption-2029"] == "2029-12-31"
    assert dates["rbi-qsafe-inventory-2027"] == "2027-12-31"
    assert dates["in-cca-dsc-2027"] == "2027-01-01"
    assert dates["nist-ir8547-deprecate"] == "2031-01-01"


def test_exports_carry_references(tmp_path: Path):
    refs = references_for("KQ-TLS-002")
    report = {
        "generated_at": "2026-12-20T00:00:00+00:00",
        "profile": "rbi-qsafe",
        "results": [
            {
                "check_id": "KQ-TLS-002",
                "title": "TLS 1.0 is not accepted",
                "asset_name": "bank.example:443",
                "status": "failed",
                "severity": "high",
                "category": "weak-today",
                "reason": "TLS 1.0 accepted",
                "remediation": "Disable TLS 1.0",
                "references": refs,
                "mapping_note": "",
            }
        ],
    }
    write_jsonl(report, tmp_path / "findings.jsonl")
    write_syslog(report, tmp_path / "findings.syslog")
    write_sarif(report, tmp_path / "findings.sarif")
    jsonl = (tmp_path / "findings.jsonl").read_text(encoding="utf-8")
    syslog = (tmp_path / "findings.syslog").read_text(encoding="utf-8")
    sarif = (tmp_path / "findings.sarif").read_text(encoding="utf-8")
    assert "Para 24" in jsonl
    assert "refs=RBI:Para 21" in syslog
    assert "helpUri" in sarif
    assert "binding" in sarif


def test_cbom_csv_has_certin_and_annex_columns():
    report = {
        "assets": [
            {
                "asset_id": "tls:bank.example:443",
                "kind": "tls",
                "name": "bank.example:443",
                "facts": {
                    "tls.reachable": True,
                    "tls.negotiated_version": "TLSv1.3",
                    "tls.negotiated_cipher": "TLS_AES_128_GCM_SHA256",
                    "tls.pq_hybrid": False,
                    "tls.groups": ["x25519"],
                    "cert.subject": "CN=bank.example",
                    "cert.issuer": "CN=Example CA",
                    "cert.not_before": "2026-01-01T00:00:00+00:00",
                    "cert.not_after": "2026-12-01T00:00:00+00:00",
                    "cert.sig_alg": "sha256WithRSAEncryption",
                    "cert.key_type": "RSA",
                    "cert.key_bits": 2048,
                    "cert.validity_days": 334,
                },
            }
        ]
    }
    rows = build_rows(report)
    assert "subject_name" in COLUMNS
    assert "quantum_vulnerability_status" in COLUMNS
    cert = next(row for row in rows if row["asset_type"] == "certificate")
    assert cert["subject_name"] == "CN=bank.example"
    assert cert["quantum_vulnerability_status"] == "quantum-vulnerable"
    assert "quantum_vulnerability_status" in cert["inferred_fields"]


def test_rbi_report_has_board_summary_and_coverage():
    html = render_html(
        {
            "generated_at": "2026-12-20T00:00:00+00:00",
            "profile": "rbi-qsafe",
            "profile_title": "RBI Q-SAFE readiness",
            "deadline_verified_on": "2026-12-20",
            "scores": {"readiness": 70, "weak_today": 70, "quantum_risk": 40, "failed_by_severity": {}},
            "deadlines_soon": [],
            "deadline_notes": [],
            "assets": [],
            "results": [],
            "executive": {
                "readiness": 70,
                "systems_scanned": 2,
                "quantum_vulnerable_systems": 1,
                "certificates_expiring_soon": 1,
                "direction_breaches": 3,
                "actions": ["Renew certificates well before they lapse."],
            },
            "regulatory_coverage": {"RBI": [], "NIST": [], "CERT-In": [], "DST": [], "CCA": []},
            "agility": {
                "notice": "This section does not claim that any specific algorithm is broken.",
                "average": 80,
                "slow_assets": 0,
                "assets": [],
            },
        }
    )
    assert "Board summary" in html
    assert "Regulatory coverage" in html
    assert "Agility under faster-than-expected breaks" in html
    assert "any specific algorithm is broken" in html

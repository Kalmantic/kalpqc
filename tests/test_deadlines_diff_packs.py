from datetime import date
from pathlib import Path

from kalqscan.deadlines import deadline_checks, load_deadline_data, upcoming
from kalqscan.diff import diff_reports
from kalqscan.packs import verify_pack, write_checksums


def test_deadline_dates_live_in_data_file():
    data = load_deadline_data()
    dates = {item["id"]: item["date"] for item in data["deadlines"]}
    assert dates["in-cca-dsc-2027"] == "2027-01-01"
    assert dates["windows-p256-root-2027"] == "2027-02-23"
    assert dates["browsers-p256-ca-2027"] == "2027-03-15"
    assert dates["nist-ir8547-deprecate"] == "2031-01-01"
    assert data["horizon_days"] == 90


def test_upcoming_window_includes_2027_dates():
    rows = upcoming(load_deadline_data(), today=date(2026, 12, 20))
    ids = {row["id"] for row in rows}
    assert "in-cca-dsc-2027" in ids
    assert "browsers-p256-ca-2027" in ids
    assert "nist-ir8547-deprecate" not in ids


def test_deadline_checks_are_generated():
    checks = deadline_checks()
    assert any(check.deadline_id == "browsers-p256-ca-2027" for check in checks)


def test_diff_detects_new_critical():
    baseline = {"run_id": "a", "results": []}
    current = {
        "results": [
            {
                "fingerprint": "KQ-TLS-006|tls:x:443",
                "severity": "critical",
                "status": "failed",
            }
        ]
    }
    diff = diff_reports(current, baseline)
    assert len(diff["new_criticals"]) == 1


def test_pack_checksum_roundtrip(tmp_path: Path):
    pack = tmp_path / "extra"
    pack.mkdir()
    (pack / "custom.yaml").write_text("id: X\ntitle: t\n", encoding="utf-8")
    write_checksums(pack)
    assert verify_pack(pack) == []
    (pack / "custom.yaml").write_text("changed\n", encoding="utf-8")
    assert verify_pack(pack)

from kalqscan.match import evaluate
from kalqscan.targets import load_targets, parse_target_token


def test_contains_none_passes_when_legacy_tls_absent():
    facts = {"tls.versions": ["TLSv1.2", "TLSv1.3"]}
    assert evaluate({"fact": "tls.versions", "contains_none": ["TLSv1", "TLSv1.1"]}, facts)


def test_contains_none_fails_when_tls10_present():
    facts = {"tls.versions": ["TLSv1", "TLSv1.2"]}
    assert not evaluate({"fact": "tls.versions", "contains_none": ["TLSv1"]}, facts)


def test_not_condition():
    facts = {"chain.has_p256_ca": True}
    assert not evaluate({"not": {"fact": "chain.has_p256_ca", "equals": True}}, facts)


def test_parse_host_port_and_csv(tmp_path):
    assert parse_target_token("example.com:8443")[0].ports == [8443]
    path = tmp_path / "cmdb.csv"
    path.write_text("host,ports,kind,label\nbank.example,\"443,22\",auto,core\n", encoding="utf-8")
    targets = load_targets(path)
    assert targets[0].host == "bank.example"
    assert targets[0].ports == [443, 22]
    assert targets[0].label == "core"


def test_cidr_limit():
    try:
        parse_target_token("10.0.0.0/24", max_hosts=10)
        raised = False
    except ValueError:
        raised = True
    assert raised

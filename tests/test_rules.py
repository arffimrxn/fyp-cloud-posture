"""Run with: python -m pytest tests -q   (no AWS needed)"""
from scanner.rules import evaluate
from scanner.scorer import score
from tests.samples import baseline, secured


def results(snap):
    return {(f["rule"], f["resource_name"]): f["result"] for f in evaluate(snap)}


def test_baseline_fails_where_expected():
    r = results(baseline())
    assert r[("R13", "fyp-baseline-web-sg")] == "FAIL"
    assert r[("R13", "fyp-baseline-app-sg")] == "FAIL"
    assert r[("R13", "fyp-baseline-db-sg")] == "PASS"
    assert r[("R1'", "fyp-baseline-web-sg")] == "FAIL"
    assert r[("R1'", "fyp-baseline-app-sg")] == "FAIL"
    assert r[("R14", "default security group")] == "FAIL"
    assert r[("R12", "default network ACL")] == "FAIL"
    assert r[("R2", "fyp-baseline-web-role")] == "FAIL"
    assert r[("R2", "fyp-baseline-app-role")] == "FAIL"
    assert r[("R4", "fyp-baseline-data-111122223333")] == "FAIL"
    assert r[("R3", "fyp-baseline-data-111122223333")] == "FAIL"
    assert r[("R10", "fyp-baseline-vpc")] == "FAIL"


def test_secured_passes_everything():
    assert all(v == "PASS" for v in results(secured()).values())


def test_nacl_rules_are_read_in_order():
    # the deny rules 10 and 20 come before allow-all 100, so ports 22 and 3389 are blocked
    r = results(secured())
    assert r[("R12", "default network ACL")] == "PASS"


def test_describe_log_groups_on_star_is_not_a_wildcard():
    r = results(secured())
    assert r[("R2", "fyp-secured-flow-logs-role")] == "PASS"


def test_scores():
    s = score(evaluate(baseline()))
    assert s["Web"]["normalised"] == 100.0 and s["App"]["normalised"] == 100.0
    assert s["Database"]["normalised"] == 0.0
    assert score(evaluate(secured()))["Overall"]["raw"] == 0

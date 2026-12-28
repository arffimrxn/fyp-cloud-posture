"""Tests for "Add a scan" (dashboard/scan_import.py). Run with: python -m pytest tests -q   (no AWS needed)"""
import copy
import json

import pytest

from dashboard.scan_import import ScanError, parse_scan, save_scan


def _finding(rule, tier, result, severity="High"):
    return {"rule": rule, "cis": "6.3", "title": "No admin ports from 0.0.0.0/0", "severity": severity,
            "control": "C3 Tier-to-tier security groups", "tier": tier, "resource_id": "sg-0123456789abcdef0",
            "resource_name": f"fyp-baseline-{tier.lower()}-sg", "result": result,
            "evidence": "port 22 open to 0.0.0.0/0", "risk": "Anyone can try to log in.", "fix": "Remove the rule."}


def sample_scan():
    """A small scan shaped like the scanner's result files (fake account number)."""
    findings = [_finding("R13", "Web", "FAIL"), _finding("R13", "App", "PASS")]
    return {
        "scanned_at": "2026-12-12T02:35:55+00:00", "variant": "baseline", "account": "123456789012",
        "region": "ap-southeast-2",
        "identity": "arn:aws:sts::123456789012:assumed-role/fyp-scanner-readonly/fyp-scanner",
        "duration_seconds": 12.4, "vpc": {"id": "vpc-0b5f93163387a45b0", "name": "fyp-baseline-vpc"},
        "scores": {"Web": {"checks": 1, "failed": 1, "raw": 5, "max": 5, "normalised": 100.0},
                   "App": {"checks": 1, "failed": 0, "raw": 0, "max": 5, "normalised": 0.0},
                   "Overall": {"checks": 2, "failed": 1, "raw": 5, "max": 10, "normalised": 50.0}},
        "findings": findings,
    }


def test_good_scan_is_accepted_from_text_and_bytes():
    text = json.dumps(sample_scan())
    assert parse_scan(text)["variant"] == "baseline"
    assert parse_scan(("\ufeff" + text).encode("utf-8"))["variant"] == "baseline"   # saved by Notepad


@pytest.mark.parametrize("raw, reason", [
    ("", "empty"),
    ("{not json", "not valid JSON"),
    ("[1, 2]", "not a scan"),
    (json.dumps({"scanned_at": "x", "security_groups": []}), "snapshot"),
])
def test_bad_text_is_refused(raw, reason):
    with pytest.raises(ScanError, match=reason):
        parse_scan(raw)


def broken(change):
    scan = copy.deepcopy(sample_scan())
    change(scan)
    return json.dumps(scan)


@pytest.mark.parametrize("change, reason", [
    (lambda s: s.pop("findings"), "Missing: findings"),
    (lambda s: s.update(variant="hardened"), "variant"),
    (lambda s: s["vpc"].update(name="<img src=x onerror=alert(1)>"), "< or >"),
    (lambda s: s.update(identity="arn:aws:iam::123456789012:user/admin"), "read-only role"),
    (lambda s: s["findings"][0].update(severity="Severe"), "severity"),
    (lambda s: s["scores"]["Overall"].update(failed=0), "does not match"),
    (lambda s: s["scores"]["Web"].update(normalised=150), "between 0 and 100"),
])
def test_edited_or_wrong_scans_are_refused(change, reason):
    with pytest.raises(ScanError, match=reason):
        parse_scan(broken(change))


def test_save_never_overwrites_or_duplicates(tmp_path):
    scan = parse_scan(json.dumps(sample_scan()))
    path = save_scan(scan, tmp_path)
    assert path.name.startswith("baseline-") and path.name.endswith("-uploaded.json")
    assert json.loads(path.read_text(encoding="utf-8"))["source"] == "uploaded"
    with pytest.raises(ScanError, match="already in your saved scans"):
        save_scan(scan, tmp_path)                  # the same scan a second time
    assert len(list(tmp_path.glob("*.json"))) == 1

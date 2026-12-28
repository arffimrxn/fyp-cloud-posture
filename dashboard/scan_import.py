"""Checks and saves a scan that was uploaded or pasted into the dashboard ("Add a scan").

A scan must look like the result files the scanner writes (scanner/reporter.py). Every field
is checked before the scan is saved, so a broken or edited file cannot crash the dashboard,
and a file with HTML in it cannot put its own content on the page.
This module does not use Streamlit, so tests/test_scan_import.py can test it directly.
"""
import json
import re
from datetime import datetime

MAX_BYTES = 2_000_000                              # a real scan file is about 10-12 KB
VARIANTS = ("baseline", "secured")
SEVERITIES = ("Critical", "High", "Medium", "Low")
TIERS = ("Web", "App", "Database", "Account and network", "Overall")
SCAN_FIELDS = ("scanned_at", "variant", "region", "identity", "duration_seconds", "vpc", "scores", "findings")
SCORE_FIELDS = ("checks", "failed", "raw", "max", "normalised")
FINDING_FIELDS = ("rule", "cis", "title", "severity", "control", "tier", "resource_id",
                  "resource_name", "result", "evidence", "risk", "fix")
REGION = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")                         # e.g. ap-southeast-2
ROLE_ARN = re.compile(r"^arn:aws:sts::\d{12}:assumed-role/[\w+=,.@-]+/[\w+=,.@-]+$")
VPC_ID = re.compile(r"^vpc-[0-9a-f]{8,17}$")


class ScanError(ValueError):
    """The text is not a scan the dashboard can show. The message says why, in plain words."""


def parse_scan(raw):
    """Turn an uploaded file (bytes) or pasted text (str) into a checked scan, or raise ScanError."""
    if raw is None:
        raise ScanError("Nothing to add: choose a file or paste a scan first.")
    if isinstance(raw, bytes):
        if len(raw) > MAX_BYTES:
            raise ScanError("The file is too big for a scan (over 2 MB).")
        try:
            raw = raw.decode("utf-8-sig")              # -sig also accepts files saved by Notepad
        except UnicodeDecodeError:
            raise ScanError("This is not a text file. Choose a scan's .json file from a results folder.")
    if len(raw.encode("utf-8")) > MAX_BYTES:
        raise ScanError("The text is too long for a scan (over 2 MB).")
    if not raw.strip():
        raise ScanError("Nothing to add: the box is empty.")
    try:
        scan = json.loads(raw)
    except json.JSONDecodeError as err:
        raise ScanError(f"This is not valid JSON (line {err.lineno}, column {err.colno}: {err.msg}). "
                        "Copy the whole file, from the first { to the last }.")
    check_scan(scan)
    return scan


def _strings(value):
    """Every text value inside the scan, however deeply nested."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield str(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def check_scan(scan):
    """Raise ScanError with a clear reason if the scan is not shaped like the scanner's own files."""
    if not isinstance(scan, dict):
        raise ScanError("This JSON is not a scan: a scan starts with { and has named fields.")
    if scan.get("scanned_at") and "findings" not in scan and "security_groups" in scan:
        raise ScanError("This is a -snapshot.json file (the raw AWS settings). Add the scan file "
                        "with the same name but without -snapshot.")
    missing = [k for k in SCAN_FIELDS if k not in scan]
    if missing:
        raise ScanError("This is not a scan from the posture scanner. Missing: " + ", ".join(missing) + ".")
    if any("<" in s or ">" in s for s in _strings(scan)):
        raise ScanError("The scan contains < or > characters. Scans never have them, so the file "
                        "may have been changed. It was not added.")

    if scan["variant"] not in VARIANTS:
        raise ScanError(f"variant must be baseline or secured, not {scan['variant']!r}.")
    try:
        datetime.fromisoformat(scan["scanned_at"])
    except (TypeError, ValueError):
        raise ScanError("scanned_at is not a date and time (expected e.g. 2026-12-12T02:35:55+00:00).")
    if not isinstance(scan["region"], str) or not REGION.match(scan["region"]):
        raise ScanError(f"region is not an AWS region (got {scan['region']!r}).")
    if not isinstance(scan["identity"], str) or not ROLE_ARN.match(scan["identity"]):
        raise ScanError("identity must be the read-only role the scan ran as "
                        "(arn:aws:sts::<account>:assumed-role/<role>/<session>).")
    if not _number(scan["duration_seconds"]) or scan["duration_seconds"] < 0:
        raise ScanError("duration_seconds must be a number of seconds.")
    vpc = scan["vpc"]
    if (not isinstance(vpc, dict) or not isinstance(vpc.get("id"), str) or not VPC_ID.match(vpc["id"])
            or not isinstance(vpc.get("name"), str)):
        raise ScanError("vpc must have an id (vpc-...) and a name.")

    findings = scan["findings"]
    if not isinstance(findings, list) or not findings:
        raise ScanError("findings must be a list with at least one check.")
    for n, f in enumerate(findings, 1):
        if not isinstance(f, dict):
            raise ScanError(f"Check {n} in findings is not a set of named fields.")
        gaps = [k for k in FINDING_FIELDS if not isinstance(f.get(k), str)]
        if gaps:
            raise ScanError(f"Check {n} in findings is missing: " + ", ".join(gaps) + ".")
        if f["severity"] not in SEVERITIES:
            raise ScanError(f"Check {n} ({f['rule']}) has an unknown severity {f['severity']!r}.")
        if f["result"] not in ("PASS", "FAIL"):
            raise ScanError(f"Check {n} ({f['rule']}) must be PASS or FAIL, not {f['result']!r}.")
        if f["tier"] not in TIERS[:-1]:
            raise ScanError(f"Check {n} ({f['rule']}) has an unknown tier {f['tier']!r}.")

    scores = scan["scores"]
    if not isinstance(scores, dict) or "Overall" not in scores:
        raise ScanError("scores must include an Overall score.")
    for tier, s in scores.items():
        if tier not in TIERS:
            raise ScanError(f"scores has an unknown tier {tier!r}.")
        if not isinstance(s, dict) or not all(_number(s.get(k)) for k in SCORE_FIELDS):
            raise ScanError(f"The {tier} score must have " + ", ".join(SCORE_FIELDS) + " as numbers.")
        if not 0 <= s["normalised"] <= 100:
            raise ScanError(f"The {tier} risk score must be between 0 and 100.")
        in_tier = findings if tier == "Overall" else [f for f in findings if f["tier"] == tier]
        failed = sum(f["result"] == "FAIL" for f in in_tier)
        if s["checks"] != len(in_tier) or s["failed"] != failed:
            raise ScanError(f"The {tier} score does not match the findings ({s['failed']} of {s['checks']} "
                            f"failed in scores, {failed} of {len(in_tier)} in findings). "
                            "The file may have been edited.")


def same_scan(a, b):
    """True if two scans are the same run (same variant, VPC and scan time)."""
    return (a.get("variant"), a.get("scanned_at"), (a.get("vpc") or {}).get("id")) == \
           (b.get("variant"), b.get("scanned_at"), (b.get("vpc") or {}).get("id"))


def save_scan(scan, results_dir):
    """Save a checked scan in the results folder as <variant>-<scan time>-uploaded.json.
    Never overwrites a file, and refuses a scan that is already saved. Returns the new path."""
    results_dir.mkdir(parents=True, exist_ok=True)
    for p in results_dir.glob("*.json"):
        if p.name.endswith("-snapshot.json"):
            continue
        try:
            existing = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if isinstance(existing, dict) and same_scan(existing, scan):
            raise ScanError(f"This scan is already in your saved scans (results/{p.name}).")
    t = datetime.fromisoformat(scan["scanned_at"]).astimezone()
    path = results_dir / f"{scan['variant']}-{t:%Y%m%d-%H%M%S}-uploaded.json"
    if path.exists():
        raise ScanError(f"results/{path.name} already exists, so the scan was not saved.")
    saved = dict(scan, source="uploaded")          # the saved scans list marks it as uploaded
    path.write_text(json.dumps(saved, indent=2), encoding="utf-8")
    return path

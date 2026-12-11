"""Scorer: severity-weighted risk score per tier (Section 3.8.4).

R_t = sum of the weights of the failed checks in tier t
S_t = R_t / M_t x 100, where M_t is the sum of the weights of all checks in tier t
"""
from scanner.config import TIERS, WEIGHTS


def score(findings):
    rows = {}
    for tier in TIERS + ["Overall"]:
        in_tier = [f for f in findings if tier == "Overall" or f["tier"] == tier]
        if not in_tier:
            continue
        raw = sum(WEIGHTS[f["severity"]] for f in in_tier if f["result"] == "FAIL")
        maximum = sum(WEIGHTS[f["severity"]] for f in in_tier)
        rows[tier] = {"checks": len(in_tier),
                      "failed": sum(f["result"] == "FAIL" for f in in_tier),
                      "raw": raw, "max": maximum,
                      "normalised": round(raw / maximum * 100, 1) if maximum else 0.0}
    return rows

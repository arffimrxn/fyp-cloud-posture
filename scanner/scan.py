"""Entry point: python -m scanner.scan

Collect -> check the rules -> score -> save and print (Figure 3.5).
"""
import argparse
import time

import boto3

from scanner import config
from scanner.collector import collect
from scanner.reporter import print_summary, save
from scanner.rules import evaluate
from scanner.scorer import score


def run(profile=config.PROFILE):
    start = time.perf_counter()
    session = boto3.Session(profile_name=profile, region_name=config.REGION)
    snap = collect(session)
    findings = evaluate(snap)
    scores = score(findings)
    duration = round(time.perf_counter() - start, 1)
    path = save(snap, findings, scores, duration) if snap.get("vpc") else None
    return snap, findings, scores, path, duration


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Read-only posture scan of the project's AWS resources")
    parser.add_argument("--profile", default=config.PROFILE, help="AWS profile (default: fyp-scan, read-only)")
    args = parser.parse_args()
    snap, findings, scores, path, duration = run(args.profile)
    print_summary(snap, findings, scores, path, duration)

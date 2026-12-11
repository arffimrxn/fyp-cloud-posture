"""Reporter: saves the JSON report and prints a coloured summary in the terminal."""
import json
import os
from datetime import datetime

from scanner import config

GREEN, RED, BOLD, DIM, RESET = "\033[92m", "\033[91m", "\033[1m", "\033[2m", "\033[0m"


def save(snap, findings, scores, duration_s):
    """Write results/<variant>-<timestamp>.json and the raw snapshot next to it."""
    os.makedirs(config.RESULTS_DIR, exist_ok=True)
    variant = (snap.get("vpc") or {}).get("variant") or "none"
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = os.path.join(config.RESULTS_DIR, f"{variant}-{stamp}")
    report = {
        "scanned_at": snap["scanned_at"], "variant": variant, "account": snap["account"],
        "region": snap["region"], "identity": snap["identity"], "duration_seconds": duration_s,
        "vpc": snap.get("vpc"), "scores": scores, "findings": findings,
    }
    with open(base + ".json", "w") as f:
        json.dump(report, f, indent=2, default=str)
    with open(base + "-snapshot.json", "w") as f:
        json.dump(snap, f, indent=2, default=str)
    return base + ".json"


def print_summary(snap, findings, scores, path, duration_s):
    os.system("")                        # lets the Windows terminal show colours
    if not snap.get("vpc"):
        print("No project VPC found. Deploy a variant first (terraform apply).")
        return
    v = snap["vpc"]
    print(f"\n{BOLD}Posture scan: {v['name']} ({v['variant']}){RESET}   "
          f"{DIM}as {snap['identity'].split('/')[-2]}, {duration_s:.1f} s{RESET}\n")
    for f in findings:
        mark = f"{GREEN}PASS{RESET}" if f["result"] == "PASS" else f"{RED}FAIL{RESET}"
        print(f"  {mark}  {f['rule']:<4} CIS {f['cis']:<6} {f['severity']:<8} {f['tier']:<20} {f['resource_name']}")
        print(f"        {DIM}{f['evidence']}{RESET}")
        if f["result"] == "FAIL":
            print(f"        Risk: {f['risk']}")
            print(f"        Fix:  {f['fix']}")
    print(f"\n{BOLD}Risk score per tier{RESET} (0 = no risk found, 100 = every check failed)")
    for tier, s in scores.items():
        colour = RED if s["raw"] else GREEN
        print(f"  {tier:<20} {colour}{s['normalised']:>5}{RESET}   "
              f"{DIM}raw {s['raw']}/{s['max']}, {s['failed']} of {s['checks']} checks failed{RESET}")
    for w in snap.get("warnings", []):
        print(f"  Warning: {w}")
    print(f"\nSaved: {path}")

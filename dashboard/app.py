"""Cloud posture dashboard (Streamlit).

D1: shows saved scan results from the results folder. This part makes no AWS calls,
    so it also works offline (for example if the internet fails during the demo).
D2: "Run scan" button. It runs the posture scanner through the read-only role
    (profile fyp-scan) and shows the new results. It cannot change anything in AWS.

Run from the project folder:
    streamlit run dashboard/app.py
"""
import json
import sys
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent     # the project folder
RESULTS_DIR = ROOT / "results"

sys.path.insert(0, str(ROOT))                      # lets the dashboard use the scanner package
from scanner import config as scanner_config       # noqa: E402
scanner_config.RESULTS_DIR = str(RESULTS_DIR)      # save new scans in the project's results folder
TIERS = ["Web", "App", "Database", "Account and network"]
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}

# Status colours (text shades that stay readable on a white page)
GOOD, WARN, BAD, MUTED = "#0A7A1F", "#9A6200", "#C8293A", "#5B6573"

st.set_page_config(page_title="Cloud Posture Dashboard", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.kpi {border: 1px solid #E3E7EC; border-radius: 10px; padding: 14px 18px; background: #FFFFFF;}
.kpi-label {font-size: 0.85rem; color: #5B6573; margin-bottom: 4px;}
.kpi-value {font-size: 2.1rem; font-weight: 700; line-height: 1.15;}
.kpi-sub {font-size: 0.85rem; font-weight: 600; margin-top: 4px;}
</style>
""", unsafe_allow_html=True)


def risk_level(score):
    """Dashboard display bands for the 0-100 risk score: (label, colour, icon)."""
    if score < 20:
        return "Low risk", GOOD, "✅"
    if score < 50:
        return "Medium risk", WARN, "⚠️"
    return "High risk", BAD, "⛔"


def kpi(label, value, sub, colour=None, sub_colour=None):
    """A headline number card; colour is only used for status (with an icon and words beside it)."""
    colour = colour or "#1F2933"
    sub_colour = sub_colour or MUTED
    return (f'<div class="kpi"><div class="kpi-label">{label}</div>'
            f'<div class="kpi-value" style="color:{colour}">{value}</div>'
            f'<div class="kpi-sub" style="color:{sub_colour}">{sub}</div></div>')


# ---------------------------------------------------------------- loading saved scans
def saved_scans():
    """All saved result files, newest first (the -snapshot files are raw data, not results)."""
    if not RESULTS_DIR.exists():
        return []
    files = [p for p in RESULTS_DIR.glob("*.json") if not p.name.endswith("-snapshot.json")]
    return sorted(files, key=lambda p: p.name.split("-", 1)[1], reverse=True)


def load_scan(path):
    return json.loads(path.read_text(encoding="utf-8"))


def scan_time(scan):
    """The scan time in this computer's time zone, e.g. 12 Dec 2026, 07:13."""
    t = datetime.fromisoformat(scan["scanned_at"]).astimezone()
    return t.strftime("%d %b %Y, %H:%M")


def scan_label(path):
    scan = load_scan(path)
    return f"{scan['variant'].capitalize()}  ·  {scan_time(scan)}"


# ---------------------------------------------------------------- live scan (D2)
def run_live_scan():
    """Run the read-only scanner, save the results and show them. Nothing in AWS is changed."""
    with st.spinner(f"Scanning AWS with the read-only role (profile {scanner_config.PROFILE}). "
                    "This takes about 15 seconds..."):
        try:
            from scanner.scan import run           # imported here so the offline view never needs AWS
            snap, findings, scores, path, duration = run(scanner_config.PROFILE)
        except Exception as err:                   # expired sign-in, no internet, missing profile...
            st.session_state["scan_error"] = f"{type(err).__name__}: {err}"
            return
    if not path:
        st.session_state["scan_error"] = "NO_VPC"
        return
    st.session_state["scan_choice"] = Path(path)   # select the new scan in the list
    st.session_state["scan_done"] = (f"Scan complete: {snap['vpc']['variant']} variant, "
                                     f"{scores['Overall']['failed']} of {scores['Overall']['checks']} "
                                     f"checks failed, {duration:.1f} s.")
    st.rerun()


# ---------------------------------------------------------------- sidebar
st.sidebar.title("🛡️ Cloud Posture")
st.sidebar.caption("Three-tier AWS prototype · CIS AWS Foundations v7.1.0")

st.sidebar.subheader("Live scan")
st.sidebar.caption("Reads the deployed variant through the read-only role. It cannot change anything in AWS.")
if st.sidebar.button("🔍 Run scan", type="primary", width="stretch"):
    run_live_scan()

# messages from the last scan attempt
if "scan_done" in st.session_state:
    st.success("✅ " + st.session_state.pop("scan_done"))
error = st.session_state.pop("scan_error", None)
if error == "NO_VPC":
    st.warning("⚠️ No deployed variant was found in AWS (no VPC tagged Project = fyp-cloud-posture). "
               "Deploy a variant first, then run the scan again.")
elif error:
    st.error("⛔ The scan could not run.")
    st.markdown("If your AWS sign-in has expired, run this in the terminal, then press **Run scan** again:")
    st.code("aws login --profile fyp", language="powershell")
    with st.expander("Error details"):
        st.code(error, language="text")

files = saved_scans()
if not files:
    st.title("Cloud Posture Dashboard")
    st.info("No saved scans yet. Deploy a variant, then press **Run scan**.")
    st.stop()

st.sidebar.subheader("Saved scans")
if st.session_state.get("scan_choice") not in files:
    st.session_state.pop("scan_choice", None)      # the remembered file no longer exists
chosen = st.sidebar.selectbox("Show results for", files, format_func=scan_label, key="scan_choice")
scan = load_scan(chosen)
st.sidebar.caption(f"File: results/{chosen.name}")

# ---------------------------------------------------------------- header and headline numbers
findings = scan["findings"]
overall = scan["scores"]["Overall"]
role = scan["identity"].split("/")[-2]          # e.g. fyp-scanner-readonly

st.title("Cloud Posture Dashboard")
st.caption(f"{scan['variant'].capitalize()} variant  ·  VPC {scan['vpc']['name']} ({scan['vpc']['id']})  ·  "
           f"region {scan['region']}  ·  scanned {scan_time(scan)}  ·  🔒 read-only role {role}")

level, level_colour, level_icon = risk_level(overall["normalised"])
n_failed, n_checks = overall["failed"], overall["checks"]
fail_colour = BAD if n_failed else GOOD
fail_sub = f"⛔ {n_failed} failed · {n_checks - n_failed} passed" if n_failed else "✅ All checks passed"
fast = scan["duration_seconds"] <= 60

c1, c2, c3, c4 = st.columns(4)
c1.markdown(kpi("Overall risk score (0-100)", f"{overall['normalised']:.1f}", f"{level_icon} {level}",
                level_colour, level_colour), unsafe_allow_html=True)
c2.markdown(kpi("Failed checks", f"{n_failed} of {n_checks}", fail_sub, fail_colour, fail_colour),
            unsafe_allow_html=True)
c3.markdown(kpi("Access", "Read-only", f"🔒 {role}"), unsafe_allow_html=True)
c4.markdown(kpi("Scan time", f"{scan['duration_seconds']:.1f} s",
                "✅ Within the 60 s limit (NFR4)" if fast else "⛔ Over the 60 s limit (NFR4)",
                None, GOOD if fast else BAD), unsafe_allow_html=True)
st.caption("Risk score: 0 means no risk found and 100 means every check failed, weighted by severity "
           "(Critical 10, High 5, Medium 2, Low 1). Levels: Low below 20, Medium 20 to 49.9, High 50 and above.")
st.write("")

tab_results, = st.tabs(["Results"])

with tab_results:
    # ------------------------------------------------------------ risk score per tier
    st.subheader("Risk Score per Tier")
    tier_rows = []
    for tier in TIERS + ["Overall"]:
        s = scan["scores"].get(tier)
        if s:
            lvl, _, icon = risk_level(s["normalised"])
            tier_rows.append({"Tier": tier, "Risk score": s["normalised"], "Level": f"{icon} {lvl}",
                              "Failed checks": f"{s['failed']} of {s['checks']}",
                              "Raw score": f"{s['raw']} of {s['max']}"})
    st.dataframe(
        pd.DataFrame(tier_rows), hide_index=True, width="stretch",
        column_config={"Risk score": st.column_config.ProgressColumn(
            "Risk score (0-100)", min_value=0, max_value=100, format="%.1f")},
    )

    # ------------------------------------------------------------ failed checks, explained
    failed = sorted([f for f in findings if f["result"] == "FAIL"],
                    key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["rule"]))
    st.subheader(f"Findings & Remediation ({len(failed)})")
    if not failed:
        st.success("✅ No findings. Every check passed for the eight prototype rules.")
    for f in failed:
        with st.expander(f"⛔ {f['severity'].upper()}  ·  {f['rule']} (CIS {f['cis']})  ·  {f['resource_name']}"):
            st.markdown(f"**Requirement:** {f['title']}")
            st.markdown(f"**Observed:** {f['evidence']}")
            st.markdown(f"**Risk:** {f['risk']}")
            st.markdown(f"**Remediation:** {f['fix']}")
            st.caption(f"Tier: {f['tier']}  ·  Control: {f['control']}  ·  Resource ID: {f['resource_id']}")

    # ------------------------------------------------------------ every check
    st.subheader(f"All Checks ({len(findings)})")
    table = pd.DataFrame([{
        "Result": "✅ PASS" if f["result"] == "PASS" else "⛔ FAIL",
        "Rule": f["rule"], "CIS": f["cis"], "Severity": f["severity"], "Tier": f["tier"],
        "Resource": f["resource_name"], "Evidence": f["evidence"],
    } for f in findings])
    result_colour = lambda v: f"color: {GOOD if 'PASS' in v else BAD}; font-weight: 600"
    st.dataframe(table.style.map(result_colour, subset=["Result"]), hide_index=True, width="stretch")

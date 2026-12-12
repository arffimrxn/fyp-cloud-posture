"""Cloud posture dashboard (Streamlit).

D1: shows saved scan results from the results folder. This part makes no AWS calls,
    so it also works offline (for example if the internet fails during the demo).
D2: "Run scan" button. It runs the posture scanner through the read-only role
    (profile fyp-scan) and shows the new results. It cannot change anything in AWS.
Rules tab: all 15 CIS rules (plus R1') from docs/scanner-rules.md and docs/threat-model.md,
    with their status and how each rule did in the selected scan.
D3: Deploy and Destroy buttons. They run Terraform in the infra folder after a confirmation
    pop-up, one variant at a time, and always destroy the variant that is actually deployed.

Run from the project folder:
    streamlit run dashboard/app.py
"""
import json
import shutil
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent     # the project folder
RESULTS_DIR = ROOT / "results"
DOCS_DIR = ROOT / "docs"
INFRA_DIR = ROOT / "infra"
STATE_FILE = INFRA_DIR / "terraform.tfstate"      # Terraform's record of what is deployed
LOG_DIR = RESULTS_DIR / "logs"                     # one log file per Deploy or Destroy
EXPECTED_RESOURCES = {"secured": 42, "baseline": 38}

sys.path.insert(0, str(ROOT))                      # lets the dashboard use the scanner package
from scanner import config as scanner_config       # noqa: E402
scanner_config.RESULTS_DIR = str(RESULTS_DIR)      # save new scans in the project's results folder
TIERS = ["Web", "App", "Database", "Account and network"]
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
WEIGHTS = {"Critical": 10, "High": 5, "Medium": 2, "Low": 1}
CONTROL_NAMES = {   # same names as Figure 3.4 and the scanner's findings
    "C1": "C1 WAF managed rules", "C2": "C2 No public IP", "C3": "C3 Tier-to-tier security groups",
    "C4": "C4 Network ACLs", "C5": "C5 RDS not public", "C6": "C6 Encryption at rest (KMS)",
    "C7": "C7 Secrets Manager", "C8": "C8 Least-privilege IAM", "C9": "C9 S3 protection",
    "C10": "C10 Backups, deletion protection", "C11": "C11 Logging",
    "Account setup": "Account setup: MFA on root",
}
STRIDE = {"S": "Spoofing", "T": "Tampering", "R": "Repudiation", "I": "Information disclosure",
          "D": "Denial of service", "E": "Elevation of privilege"}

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


def md(text):
    """Escape characters that Streamlit would read as formatting, e.g. the * in 's3:* on *'."""
    for ch in "\\`*_~[]":
        text = str(text).replace(ch, "\\" + ch)
    return text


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


# ---------------------------------------------------------------- rules catalogue (Rules tab)
def markdown_rows(text, heading):
    """Rows of the first markdown table under a '## heading', as lists of cell strings."""
    rows, inside = [], False
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("## "):
            inside = line[3:].strip().lower() == heading.lower()
            continue
        if inside and line.startswith("|") and not line.startswith("|---"):
            rows.append([c.strip() for c in line.strip("|").split("|")])
    return rows[1:]                                 # drop the header row


def rules_catalogue():
    """The 15 design rules plus R1', merged from docs/scanner-rules.md and the scanner itself."""
    from scanner.rules import RULES as PROTOTYPE   # the rules the prototype actually runs
    built = {r["id"]: r for r in PROTOTYPE}
    text = (DOCS_DIR / "scanner-rules.md").read_text(encoding="utf-8")
    trace = {r[0]: r for r in markdown_rows(text, "Traceability")}
    rows = []
    for rid, cis, title, tier, severity in markdown_rows(text, "The 15 rules"):
        _, control, threats, _prowler = trace.get(rid, [rid, "", "", ""])
        if rid in built:
            title, status = built[rid]["title"], "✅ In prototype"
        elif rid == "R1":
            status = "🕒 Pending for FYP2 (replaced by R1' for now)"
        else:
            status = "🕒 Pending for FYP2"
        rows.append({"id": rid, "cis": cis, "title": title, "tier": tier, "severity": severity,
                     "control": ", ".join(CONTROL_NAMES.get(c.strip(), c.strip()) for c in control.split(",")),
                     "threats": threats, "status": status})
        if rid == "R1" and "R1'" in built:          # the prototype's stand-in for R1
            r13 = trace.get("R13", ["", "", "", ""])
            sub = built["R1'"]
            rows.append({"id": "R1'", "cis": sub["cis"], "title": sub["title"], "tier": "Web, App, DB",
                         "severity": sub["severity"], "control": sub["control"], "threats": r13[2],
                         "status": "✅ In prototype (replaces R1)"})
    return rows


def threat_list():
    """Threat ID -> 'component · STRIDE category: threat sentence', from docs/threat-model.md."""
    threats = {}
    path = DOCS_DIR / "threat-model.md"
    if not path.exists():
        return threats
    for line in path.read_text(encoding="utf-8").splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 4 and cells[0].startswith("T-"):
            threats[cells[0]] = f"{cells[1]} · {STRIDE.get(cells[2], cells[2])}: {cells[3]}"
    return threats


def rule_result(rule_id, findings):
    """How one rule did in the selected scan, e.g. '⛔ 2 failed · 2 passed'."""
    mine = [f for f in findings if f["rule"] == rule_id]
    if not mine:
        return "—"
    failed = sum(f["result"] == "FAIL" for f in mine)
    passed = len(mine) - failed
    if failed:
        return f"⛔ {failed} failed · {passed} passed" if passed else f"⛔ {failed} failed"
    return f"✅ {passed} passed"


# ---------------------------------------------------------------- deploy and destroy (D3)
def deployed_state():
    """(variant, number of resources) from Terraform's local state file; (None, 0) if nothing is deployed.

    This reads a file on this computer only; it does not call AWS."""
    if not STATE_FILE.exists():
        return None, 0
    try:
        state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):                  # Terraform may be writing the file right now
        return "unknown", 0
    managed = [r for r in state.get("resources", []) if r.get("mode") == "managed"]
    count = sum(len(r.get("instances", [])) for r in managed)
    if count == 0:
        return None, 0
    variant = "unknown"
    for r in managed:
        if r.get("type") == "aws_vpc":
            for inst in r.get("instances", []):
                attrs = inst.get("attributes", {})
                tags = attrs.get("tags_all") or attrs.get("tags") or {}
                variant = tags.get("Variant", variant)
    return variant, count


class TerraformJob:
    """Runs one terraform apply or destroy in a background thread and keeps its output.

    The thread lives in the dashboard's server process, so the run carries on even if the page
    is refreshed, and every browser tab sees the same job."""

    def __init__(self, action, variant):
        self.action, self.variant = action, variant
        self.lines, self.done, self.code = [], False, None
        self.started, self.finished = datetime.now(), None
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        self.log_path = LOG_DIR / f"{self.started:%Y%m%d-%H%M%S}-{action}-{variant}.log"
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        terraform = shutil.which("terraform")
        verb = "apply" if self.action == "deploy" else "destroy"
        cmd = [terraform or "terraform", verb, "-auto-approve", "-input=false", "-no-color",
               f"-var=environment={self.variant}"]
        with open(self.log_path, "w", encoding="utf-8") as log:
            log.write(f"> terraform {verb} -auto-approve -var=environment={self.variant}   (in {INFRA_DIR})\n")
            if not terraform:
                self.lines.append("Terraform was not found. Check that `terraform -version` works in a terminal.")
                self.code = -1
            else:
                try:
                    proc = subprocess.Popen(cmd, cwd=INFRA_DIR, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                            text=True, encoding="utf-8", errors="replace")
                    for line in proc.stdout:
                        line = line.rstrip("\n")
                        self.lines.append(line)
                        log.write(line + "\n")
                        log.flush()
                    self.code = proc.wait()
                except OSError as err:
                    self.lines.append(f"Could not start Terraform: {err}")
                    self.code = -1
            log.write(f"\nExit code: {self.code}\n")
        self.finished, self.done = datetime.now(), True

    @property
    def running(self):
        return not self.done

    def elapsed(self):
        seconds = int(((self.finished or datetime.now()) - self.started).total_seconds())
        return f"{seconds // 60} min {seconds % 60:02d} s" if seconds >= 60 else f"{seconds} s"


@st.cache_resource
def job_slot():
    """One shared place for the current Terraform job (only one may run at a time)."""
    return {"job": None}


def current_job():
    return job_slot()["job"]


def start_job(action, variant):
    job = current_job()
    if job and job.running:                        # never start a second run
        return
    job_slot()["job"] = TerraformJob(action, variant)


@st.dialog("Confirm deployment")
def confirm_deploy(variant):
    st.markdown(f"Create the **{variant}** variant (about {EXPECTED_RESOURCES[variant]} resources) "
                f"in AWS region **ap-southeast-2**?")
    if variant == "baseline":
        st.warning("⚠️ The baseline is deliberately insecure (for example SSH open to the internet). "
                   "Destroy it when you have finished.")
    st.caption("Terraform uses your fyp sign-in. Only one variant can be deployed at a time.")
    c1, c2 = st.columns(2)
    if c1.button("🚀 Confirm deploy", type="primary", width="stretch"):
        start_job("deploy", variant)
        st.rerun()
    if c2.button("Cancel", width="stretch"):
        st.rerun()


@st.dialog("Confirm destroy")
def confirm_destroy(variant, count):
    st.markdown(f"Delete the deployed **{variant}** variant ({count} resources) from AWS?")
    st.caption("This uses the variant recorded in Terraform's state, so it always matches what is deployed. "
               "Saved scan results are kept.")
    c1, c2 = st.columns(2)
    if c1.button("🗑️ Confirm destroy", type="primary", width="stretch"):
        start_job("destroy", variant)
        st.rerun()
    if c2.button("Cancel", width="stretch"):
        st.rerun()


@st.fragment(run_every=1)
def live_terraform_log():
    """Refreshes every second while Terraform runs; reloads the whole page when it finishes."""
    job = current_job()
    if not job:
        return
    if job.done:
        st.rerun()                                 # refresh the sidebar status and the buttons
    doing = "Deploying" if job.action == "deploy" else "Destroying"
    st.info(f"⏳ {doing} the **{job.variant}** variant with Terraform... {job.elapsed()} so far. "
            "You can keep reading results; the buttons unlock when it finishes.")
    st.code("\n".join(job.lines[-20:]) or "Starting Terraform...", language="text")


def terraform_result_panel(job):
    """The outcome of the last Deploy or Destroy, with the full log."""
    did = "Deploy" if job.action == "deploy" else "Destroy"
    if job.code == 0:
        nxt = " Press **Run scan** to check it." if job.action == "deploy" else ""
        st.success(f"✅ {did} complete: {job.variant} variant, {job.elapsed()}.{nxt}")
    else:
        st.error(f"⛔ {did} of the {job.variant} variant failed (exit code {job.code}).")
        text = "\n".join(job.lines).lower()
        if any(k in text for k in ("expired", "login", "credential", "token")):
            st.markdown("Your AWS sign-in may have expired. Run this in the terminal, then try again:")
            st.code("aws login --profile fyp", language="powershell")
    with st.expander(f"Terraform log (saved as results/logs/{job.log_path.name})"):
        st.code("\n".join(job.lines[-400:]) or "(no output)", language="text")
    if st.button("Clear this message"):
        job_slot()["job"] = None
        st.rerun()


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

job = current_job()
busy = bool(job and job.running)
variant_now, resources_now = deployed_state()

st.sidebar.subheader("Deployment")
if busy:
    st.sidebar.info(f"⏳ {'Deploying' if job.action == 'deploy' else 'Destroying'} {job.variant}...")
elif variant_now is None:
    st.sidebar.markdown("**Now:** nothing deployed")
elif variant_now == "unknown":
    st.sidebar.warning("⚠️ Terraform state shows resources but no variant tag. Check `terraform state list` in infra.")
else:
    st.sidebar.markdown(f"**Now:** 🟢 {variant_now.capitalize()} deployed ({resources_now} resources)")

pick = st.sidebar.radio("Variant to deploy", ["secured", "baseline"], format_func=str.capitalize,
                        horizontal=True, disabled=busy or variant_now is not None)
d1, d2 = st.sidebar.columns(2)
if d1.button("🚀 Deploy", width="stretch", disabled=busy or variant_now is not None,
             help="Disabled while a variant is deployed: destroy it first."):
    confirm_deploy(pick)
if d2.button("🗑️ Destroy", width="stretch", disabled=busy or variant_now in (None, "unknown"),
             help="Always destroys the variant that is actually deployed."):
    confirm_destroy(variant_now, resources_now)

st.sidebar.subheader("Live scan")
st.sidebar.caption("Reads the deployed variant through the read-only role. It cannot change anything in AWS.")
if st.sidebar.button("🔍 Run scan", type="primary", width="stretch", disabled=busy):
    run_live_scan()

# Terraform progress, or the result of the last run
if busy:
    live_terraform_log()
elif job:
    terraform_result_panel(job)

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

tab_results, tab_rules = st.tabs(["Results", "Rules"])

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
            st.markdown(f"**Requirement:** {md(f['title'])}")
            st.markdown(f"**Observed:** {md(f['evidence'])}")
            st.markdown(f"**Risk:** {md(f['risk'])}")
            st.markdown(f"**Remediation:** {md(f['fix'])}")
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

with tab_rules:
    try:
        catalogue = rules_catalogue()
    except (OSError, ValueError) as err:
        st.warning(f"⚠️ Could not read docs/scanner-rules.md ({err}).")
        catalogue = []
    if catalogue:
        in_proto = sum(r["status"].startswith("✅") for r in catalogue)
        pending = sum(r["status"].startswith("🕒") for r in catalogue)
        st.subheader("Scanner Rules")
        st.markdown(f"**15 rules from the CIS AWS Foundations Benchmark v7.1.0.** The prototype runs "
                    f"**{in_proto}**: {in_proto - 1} of the 15, plus R1', which stands in for R1 until the account "
                    f"is upgraded. The other **{pending}** are pending for FYP2: R1 and {pending - 1} rules that "
                    f"need charged resources such as EC2, RDS, KMS or CloudTrail.")
        rules_table = pd.DataFrame([{
            "Rule": r["id"], "CIS": r["cis"], "What it checks": md(r["title"]),
            "Severity": f"{r['severity']} ({WEIGHTS.get(r['severity'], '?')})", "Tier": r["tier"],
            "Control": r["control"], "Threats": r["threats"].replace("-", "\u2011"), "Status": r["status"],
            "This scan": rule_result(r["id"], findings),
        } for r in catalogue])

        def this_scan_colour(v):
            return f"color: {BAD}; font-weight: 600" if "failed" in v else (
                f"color: {GOOD}; font-weight: 600" if "passed" in v else f"color: {MUTED}")

        def status_colour(v):
            return f"color: {GOOD}; font-weight: 600" if v.startswith("✅") else f"color: {MUTED}"

        st.table(rules_table.style.hide(axis="index")
                 .map(this_scan_colour, subset=["This scan"])
                 .map(status_colour, subset=["Status"]))
        st.caption(f"\"This scan\" shows how each rule did in the scan selected in the sidebar "
                   f"({scan['variant']}, {scan_time(scan)}). Severity weights: Critical 10, High 5, Medium 2, Low 1.")

        threats = threat_list()
        used = sorted({t.strip() for r in catalogue for t in r["threats"].split(",") if t.strip()},
                      key=lambda t: (t[:3], int(t[3:]) if t[3:].isdigit() else 0))
        if threats and used:
            with st.expander("What the threat IDs mean (from the STRIDE threat model)"):
                for t in used:
                    st.markdown(f"**{t}** · {md(threats.get(t, 'not found in docs/threat-model.md'))}")

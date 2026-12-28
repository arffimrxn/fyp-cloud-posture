"""ScopeX dashboard (Streamlit): the cloud posture dashboard of the FYP prototype.

D1: shows saved scan results from the results folder. This part makes no AWS calls,
    so it also works offline (for example if the internet fails during the demo).
D2: "Run scan" button. It runs the posture scanner through the read-only role
    (profile fyp-scan) and shows the new results. It cannot change anything in AWS.
Rules tab: all 15 CIS rules (plus R1') from docs/scanner-rules.md and docs/threat-model.md,
    with their status and how each rule did in the selected scan.
D3: Deploy and Destroy buttons. They run Terraform in the infra folder after a confirmation
    pop-up, one variant at a time, and always destroy the variant that is actually deployed.
D4: Comparison tab. Puts a baseline scan and a secured scan side by side (headline change,
    risk score per tier, and the result of every rule in both scans).
Threats tab: the 13 STRIDE threats from docs/threat-model.md, the rules that check each one,
    and whether the selected scan shows the threat as exposed.
D5: "PDF report" button. Makes an A4 PDF of the scan being viewed (with fpdf2): scan details,
    scores, findings with remediation, every check and the threats.
"Delete scans" button: moves the chosen saved scans (and their snapshot files) to results/deleted.
    Nothing in AWS is touched, and a scan can be restored by moving its files back.
"Add a scan": upload a scan file or paste its JSON (for example a scan run on the Kali VM).
    dashboard/scan_import.py checks it before it is saved to results as <variant>-<time>-uploaded.json.
Results tab: the failed checks card counts failures by severity, and every finding names the
    Terraform resource that fixes it in the secured variant. Comparison tab: risk score over time.

Run from the project folder:
    streamlit run dashboard/app.py
"""
import json
import shutil
import subprocess
import sys
import threading
from collections import Counter
from datetime import datetime
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

try:                                               # PDF report (D5); the rest works without it
    from fpdf import FPDF
    from fpdf.fonts import FontFace
except ImportError:
    FPDF = None

ROOT = Path(__file__).resolve().parent.parent     # the project folder
RESULTS_DIR = ROOT / "results"
DOCS_DIR = ROOT / "docs"
INFRA_DIR = ROOT / "infra"
STATE_FILE = INFRA_DIR / "terraform.tfstate"      # Terraform's record of what is deployed
LOG_DIR = RESULTS_DIR / "logs"                     # one log file per Deploy or Destroy
DELETED_DIR = RESULTS_DIR / "deleted"              # deleted scans are moved here, not erased
ASSETS_DIR = Path(__file__).resolve().parent / "assets"
LOGO_FILE = ASSETS_DIR / "scopex_logo.png"         # ScopeX logo at the top of the sidebar
ICON_FILE = ASSETS_DIR / "scopex_icon.png"         # ScopeX icon in the browser tab
EXPECTED_RESOURCES = {"secured": 42, "baseline": 38}

sys.path.insert(0, str(ROOT))                      # lets the dashboard use the scanner package
from scanner import config as scanner_config       # noqa: E402
scanner_config.RESULTS_DIR = str(RESULTS_DIR)      # save new scans in the project's results folder
from dashboard.scan_import import ScanError, parse_scan, save_scan  # noqa: E402  ("Add a scan")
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
# Controls that no CIS rule checks; they get custom checks in FYP2 (scanner-rules.md, open decision 1)
CUSTOM_CHECKS = {"C1": "WAF", "C2": "no public IP", "C7": "Secrets Manager", "C10": "backups"}
# Where the secured variant fixes each prototype rule in the Terraform code (Module A): file, resource, how
TF_FIX = {
    "R13": ("infra/security.tf", "aws_vpc_security_group_ingress_rule.ssh_any_ipv4",
            "Only the baseline creates these rules. The secured variant sets count to 0, so they are never made."),
    "R1'": ("infra/security.tf", "aws_vpc_security_group_ingress_rule.ssh_any_ipv6",
            "Only the baseline creates these rules. The secured variant sets count to 0, so they are never made."),
    "R14": ("infra/security.tf", "aws_default_security_group.default",
            "The secured variant takes over the VPC's default security group and removes all its rules."),
    "R12": ("infra/security.tf", "aws_default_network_acl.default",
            "The secured variant denies ports 22 and 3389 from 0.0.0.0/0, and the database subnets "
            "get their own ACL (aws_network_acl.db)."),
    "R2": ("infra/iam.tf", "aws_iam_policy.web, aws_iam_policy.app",
           "The secured variant limits each tier to its own S3 folder (s3:GetObject, s3:PutObject) "
           "instead of s3:* and rds:* on every resource."),
    "R4": ("infra/storage.tf", "aws_s3_bucket_public_access_block.data",
           "All four Block Public Access settings are true in the secured variant."),
    "R3": ("infra/storage.tf", "aws_s3_bucket_policy.https_only",
           "Only the secured variant adds this policy, which denies requests where aws:SecureTransport is false."),
    "R10": ("infra/logging.tf", "aws_flow_log.vpc",
            "Only the secured variant creates the flow log, its CloudWatch log group and its IAM role."),
}

# Status colours (text shades that stay readable on a white page)
GOOD, WARN, BAD, MUTED = "#0A7A1F", "#9A6200", "#C8293A", "#5B6573"
# Series colours for the two variants in charts (identity, not status; checked for colour blindness)
VARIANT_COLOURS = {"Baseline": "#257DE0", "Secured": "#F47230"}

st.set_page_config(page_title="ScopeX Dashboard", layout="wide",
                   page_icon=str(ICON_FILE) if ICON_FILE.exists() else "🛡️")

st.markdown("""
<style>
.kpi {border: 1px solid #E3E7EC; border-radius: 10px; padding: 14px 18px; background: #FFFFFF;
     min-height: 144px;}  /* same height when a card's last line wraps (e.g. the severity counts) */
.kpi-label {font-size: 0.85rem; color: #5B6573; margin-bottom: 4px;}
.kpi-value {font-size: 2.1rem; font-weight: 700; line-height: 1.15;}
.kpi-sub {font-size: 0.85rem; font-weight: 600; margin-top: 4px;}
/* Deploy buttons green, Destroy buttons red; locked buttons stay grey */
.st-key-deploy_btn button, .st-key-confirm_deploy button {
    background-color: #0A7A1F; border-color: #0A7A1F; color: #FFFFFF;}
.st-key-deploy_btn button:hover, .st-key-confirm_deploy button:hover {
    background-color: #08621A; border-color: #08621A; color: #FFFFFF;}
.st-key-destroy_btn button, .st-key-confirm_destroy button, .st-key-confirm_delete_scans button {
    background-color: #C8293A; border-color: #C8293A; color: #FFFFFF;}
.st-key-destroy_btn button:hover, .st-key-confirm_destroy button:hover, .st-key-confirm_delete_scans button:hover {
    background-color: #A8202F; border-color: #A8202F; color: #FFFFFF;}
.st-key-confirm_delete_scans button:disabled {
    background-color: #EEF0F3; border-color: #DDE1E6; color: #9AA4B2;}
.st-key-deploy_btn button:disabled, .st-key-destroy_btn button:disabled {
    background-color: #EEF0F3; border-color: #DDE1E6; color: #9AA4B2;}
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
    uploaded = "  ·  uploaded" if scan.get("source") == "uploaded" else ""
    return f"{scan['variant'].capitalize()}  ·  {scan_time(scan)}{uploaded}"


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


# ---------------------------------------------------------------- threats (Threats tab)
def threat_rows():
    """The 13 threats from docs/threat-model.md, in the document's order (Web, App, Database, Account).

    The severity comes from the 'Severity scale' table, which lists every threat ID."""
    text = (DOCS_DIR / "threat-model.md").read_text(encoding="utf-8")
    severity = {}
    for row in markdown_rows(text, "Severity scale"):
        for t in row[-1].split(","):
            severity[t.strip()] = row[0]
    rows = []
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 6 and cells[0].startswith("T-"):
            tid = cells[0]
            rows.append({"id": tid, "component": cells[1], "stride": cells[2], "threat": cells[3],
                         "control": cells[5], "severity": severity.get(tid, cells[6] if len(cells) > 6 else "?")})
    return rows


def control_text(cell):
    """'C2, C3' -> 'C2 No public IP, C3 Tier-to-tier security groups'; 'New: C11 ...' -> '... (proposed)'."""
    if cell.startswith("New:"):
        return cell[4:].strip() + " (proposed)"
    return ", ".join(CONTROL_NAMES.get(c.strip(), c.strip()) for c in cell.split(","))


def threat_status(threat, catalogue, outcomes):
    """('Checked by' text, 'This scan' status) for one threat.

    catalogue: the Rules tab rows (R1' carries the same threats as R13).
    outcomes: rule ID -> (failed, total) in the selected scan."""
    linked = [r for r in catalogue if threat["id"] in [t.strip() for t in r["threats"].split(",")]]
    linked.sort(key=lambda r: 13.5 if r["id"] == "R1'" else int(r["id"][1:]))   # R1' next to R13
    built = [r["id"] for r in linked if r["status"].startswith("✅")]
    pending = [r["id"] for r in linked if not r["status"].startswith("✅")]
    if linked:
        checked_by = ", ".join(built)
        if pending:
            checked_by += (" · " if built else "") + ", ".join(pending) + " (FYP2)"
    else:
        controls = [c.strip() for c in threat["control"].split(",")]
        names = [CUSTOM_CHECKS[c] for c in controls if c in CUSTOM_CHECKS] or [threat["control"]]
        checked_by = f"custom check, {', '.join(names)} (FYP2)"
    ran = [outcomes[r] for r in built if r in outcomes]
    if any(failed for failed, _total in ran):
        status = "⛔ Exposed"
    elif ran:
        status = "✅ No failing check"
    else:
        status = "🕒 Not checked yet"
    return checked_by, status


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
    if c1.button("Confirm deploy", key="confirm_deploy", width="stretch"):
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
    if c1.button("Confirm destroy", key="confirm_destroy", width="stretch"):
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


# ---------------------------------------------------------------- comparison (D4)
def rule_outcomes(findings):
    """Rule ID -> (failed, total) for one scan."""
    out = {}
    for f in findings:
        failed, total = out.get(f["rule"], (0, 0))
        out[f["rule"]] = (failed + (f["result"] == "FAIL"), total + 1)
    return out


def outcome_text(outcome):
    if not outcome:
        return "—"
    failed, total = outcome
    return f"⛔ FAIL ({failed} of {total})" if failed else f"✅ PASS ({total} of {total})"


def change_text(before, after):
    if not before or not after:
        return "—"
    b_fail, a_fail = before[0] > 0, after[0] > 0
    if b_fail and not a_fail:
        return "✅ Fixed"
    if b_fail and a_fail:
        return "⛔ Still failing"
    if a_fail:
        return "⚠️ New failure"
    return "Passed in both"


def tier_chart(base_scan, sec_scan):
    """Grouped bars: risk score per tier for the baseline and the secured scan, with values labelled."""
    rows = []
    for tier in TIERS + ["Overall"]:
        for name, sc in (("Baseline", base_scan), ("Secured", sec_scan)):
            s = sc["scores"].get(tier)
            if s:
                rows.append({"Tier": tier, "Variant": name, "Risk score": s["normalised"],
                             "Failed checks": f"{s['failed']} of {s['checks']}"})
    data = pd.DataFrame(rows)
    enc = dict(
        y=alt.Y("Tier:N", sort=TIERS + ["Overall"], title=None,
                axis=alt.Axis(labelFontSize=13, labelColor="#1F2933", labelLimit=220, ticks=False, domain=False)),
        yOffset=alt.YOffset("Variant:N", sort=["Baseline", "Secured"], scale=alt.Scale(paddingInner=0.15)),
        x=alt.X("Risk score:Q", scale=alt.Scale(domain=[0, 105]), title="Risk score (0-100)",
                axis=alt.Axis(values=[0, 20, 50, 100], gridColor="#E7E7E7", domain=False, tickColor="#C2C2C2")),
        color=alt.Color("Variant:N", sort=["Baseline", "Secured"],
                        scale=alt.Scale(domain=list(VARIANT_COLOURS), range=list(VARIANT_COLOURS.values())),
                        legend=alt.Legend(orient="top", title=None, labelFontSize=13, symbolType="square")),
        tooltip=["Tier", "Variant", alt.Tooltip("Risk score:Q", format=".1f"), "Failed checks"],
    )
    bars = alt.Chart(data).mark_bar(cornerRadiusEnd=4, height=14).encode(**enc)
    # A score of 0 has no bar, so a small dot in the variant's colour keeps the series visible
    dots = alt.Chart(data).transform_filter("datum['Risk score'] == 0").mark_point(
        filled=True, size=55, opacity=1).encode(**enc)
    text_enc = {k: v for k, v in enc.items() if k != "color"}   # labels use the text colour, not the series colour
    labels = alt.Chart(data).transform_calculate(
        label="datum['Risk score'] == 0 ? '0.0 · no risk found' : format(datum['Risk score'], '.1f')"
    ).mark_text(align="left", dx=8, fontSize=12, color="#3F4E61").encode(text="label:N", **text_enc)
    return (bars + dots + labels).properties(height=330).configure_view(stroke=None)


def history_chart(paths):
    """Overall risk score of every saved scan over time: one line per variant, a point per scan."""
    rows = []
    for p in paths:
        try:
            s = load_scan(p)
            o = s["scores"]["Overall"]
            t = datetime.fromisoformat(s["scanned_at"]).astimezone()
            rows.append({"t": t, "Variant": s["variant"].capitalize(), "Risk score": o["normalised"],
                         "Failed checks": f"{o['failed']} of {o['checks']}", "When": scan_time(s),
                         "File": p.name})
        except (OSError, ValueError, KeyError, TypeError):
            continue                               # a broken file should not stop the chart
    rows.sort(key=lambda r: r["t"])
    for n, r in enumerate(rows, 1):                # evenly spaced, in the order the scans were run
        r["Scan"] = f"{r['t']:%d %b, %H:%M}"
        if any(q["Scan"] == r["Scan"] for q in rows[:n - 1]):
            r["Scan"] += f" ({n})"                 # two scans in the same minute stay apart
        del r["t"]
    data = pd.DataFrame(rows)
    x = alt.X("Scan:N", sort=None, title=None,
              axis=alt.Axis(labelAngle=0, labelFontSize=12, labelColor="#3F4E61", grid=False,
                            domain=False, ticks=False, labelLimit=120))
    y = alt.Y("Risk score:Q", scale=alt.Scale(domain=[-3, 105]), title="Risk score (0-100)",
              axis=alt.Axis(values=[0, 20, 50, 100], gridColor="#E7E7E7", domain=False, tickColor="#C2C2C2"))
    color = alt.Color("Variant:N", sort=list(VARIANT_COLOURS),
                      scale=alt.Scale(domain=list(VARIANT_COLOURS), range=list(VARIANT_COLOURS.values())),
                      legend=alt.Legend(orient="top", title=None, labelFontSize=13, symbolType="circle"))
    tooltip = ["Variant", "When", alt.Tooltip("Risk score:Q", format=".1f"), "Failed checks", "File"]
    lines = alt.Chart(data).mark_line(strokeWidth=2).encode(x=x, y=y, color=color)
    points = alt.Chart(data).mark_point(filled=True, size=110, opacity=1, stroke="#FFFFFF", strokeWidth=2).encode(
        x=x, y=y, color=color, tooltip=tooltip)
    return (lines + points).properties(height=280).configure_view(stroke=None)


# ---------------------------------------------------------------- PDF report (D5)
INK = "#1F2933"                                    # normal text colour
PROJECT_TITLE = ("Detecting Security Misconfigurations in Three-Tier Cloud Infrastructure "
                 "Using Automated IaC-Integrated Posture Scanning")


def rgb(hex_colour):
    h = hex_colour.lstrip("#")
    return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))


def pdf_text(text):
    """The PDF's built-in font only knows Latin-1 characters, so swap arrows and dashes and drop emoji."""
    text = str(text)
    for old, new in {"→": "->", "—": "-", "–": "-", "‑": "-", "’": "'", "‘": "'",
                     "“": '"', "”": '"', "…": "..."}.items():
        text = text.replace(old, new)
    return text.encode("latin-1", "ignore").decode("latin-1").strip()


def status_colour_for(text):
    """Green for good results, red for bad ones, grey for the rest (same as the dashboard)."""
    t = text.lower()
    if "fail" in t and "no failing" not in t or "exposed" in t or "high risk" in t:
        return BAD
    if "medium risk" in t:
        return WARN
    if "pass" in t or "no failing" in t or "low risk" in t:
        return GOOD
    return MUTED


class ScanPDF(FPDF if FPDF else object):
    """A4 report with the same footer on every page."""

    def __init__(self, made_at):
        super().__init__(format="A4")
        self.made_at = made_at
        self.set_margins(15, 15, 15)
        self.set_auto_page_break(True, margin=18)

    def footer(self):
        self.set_y(-13)
        self.set_font("Helvetica", size=8)
        self.set_text_color(*rgb(MUTED))
        self.cell(0, 5, f"Generated {self.made_at} by the Cloud Posture Dashboard")
        self.set_x(self.l_margin)
        self.cell(0, 5, f"Page {self.page_no()} of {{nb}}", align="R")

    def font(self, size=9, bold=False, colour=INK):
        self.set_font("Helvetica", "B" if bold else "", size)
        self.set_text_color(*rgb(colour))

    def heading(self, text):
        if self.get_y() > self.h - 55:              # don't leave a heading alone at the bottom of a page
            self.add_page()
        self.ln(5)
        self.font(13, bold=True)
        self.cell(0, 8, pdf_text(text), new_x="LMARGIN", new_y="NEXT")
        self.ln(1)

    def note(self, text):
        self.font(8, colour=MUTED)
        self.multi_cell(0, 4, pdf_text(text), align="L", new_x="LMARGIN", new_y="NEXT")

    def box(self, x, w, label, value, sub, colour):
        """A headline number card, like the dashboard's KPI cards."""
        y = self.get_y()
        self.set_draw_color(227, 231, 236)
        self.rect(x, y, w, 24, style="D", round_corners=True, corner_radius=2)
        self.set_xy(x + 4, y + 3)
        self.font(8, colour=MUTED)
        self.cell(w - 8, 4, pdf_text(label))
        self.set_xy(x + 4, y + 8)
        self.font(18, bold=True, colour=colour)
        self.cell(w - 8, 8, pdf_text(value))
        self.set_xy(x + 4, y + 17)
        self.font(8, bold=True, colour=colour)
        self.cell(w - 8, 4, pdf_text(sub))
        self.set_y(y)

    def grid(self, headings, rows, widths, coloured=()):
        """A table; the columns listed in `coloured` get green/red/grey status text."""
        self.font(8)
        self.set_draw_color(221, 225, 230)
        head = FontFace(emphasis="BOLD", color=rgb(INK), fill_color=(238, 240, 243))
        with self.table(col_widths=widths, headings_style=head, line_height=4.2, text_align="LEFT",
                        borders_layout="HORIZONTAL_LINES", padding=1.2, v_align="TOP") as table:
            table.row([pdf_text(h) for h in headings])
            for values in rows:
                row = table.row()
                for i, v in enumerate(values):
                    style = FontFace(emphasis="BOLD", color=rgb(status_colour_for(v))) if i in coloured else None
                    row.cell(pdf_text(v), style=style)

    def pairs(self, items, label_width=30):
        """Label / value lines without borders (scan details, one finding)."""
        self.font(9)
        label_style = FontFace(emphasis="BOLD", color=rgb(MUTED))
        with self.table(col_widths=(label_width, 180 - label_width), first_row_as_headings=False,
                        borders_layout="NONE", line_height=4.6, text_align="LEFT", padding=0.6,
                        v_align="TOP") as table:
            for label, value in items:
                row = table.row()
                row.cell(pdf_text(label), style=label_style)
                row.cell(pdf_text(value))


def build_pdf(scan):
    """The PDF report of one saved scan, as bytes."""
    findings = scan["findings"]
    overall = scan["scores"]["Overall"]
    role = scan["identity"].split("/")[-2]
    n_rules = len({f["rule"] for f in findings})
    pdf = ScanPDF(datetime.now().strftime("%d %b %Y, %H:%M"))
    pdf.set_title(f"Cloud Posture Scan Report ({scan['variant']}, {scan_time(scan)})")
    pdf.add_page()

    # ------------------------------------------------------------ page 1: details and headline numbers
    pdf.font(20, bold=True)
    pdf.cell(0, 10, "Cloud Posture Scan Report", new_x="LMARGIN", new_y="NEXT")
    pdf.font(9.5, colour=MUTED)
    pdf.multi_cell(0, 5, PROJECT_TITLE, align="L", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)
    pdf.pairs([
        ("Variant", scan["variant"].capitalize()),
        ("VPC", f"{scan['vpc']['name']} ({scan['vpc']['id']})"),
        ("Region", scan["region"]),
        ("Scanned", scan_time(scan)),
        ("Access", f"Read-only role {role} (it cannot change anything in AWS)"),
        ("Scan duration", f"{scan['duration_seconds']:.1f} s"),
        ("Benchmark", f"CIS AWS Foundations Benchmark v7.1.0 · {n_rules} rules run in the prototype "
                      "(R1' stands in for R1)"),
    ])
    pdf.ln(5)
    level, level_colour, _ = risk_level(overall["normalised"])
    n_failed, n_checks = overall["failed"], overall["checks"]
    pdf.box(15, 88, "Overall risk score (0-100)", f"{overall['normalised']:.1f}", level, level_colour)
    pdf.box(107, 88, "Failed checks", f"{n_failed} of {n_checks}",
            f"{n_failed} failed · {n_checks - n_failed} passed" if n_failed else "All checks passed",
            BAD if n_failed else GOOD)
    pdf.ln(28)
    pdf.note("Risk score: 0 means no risk found and 100 means every check failed, weighted by severity "
             "(Critical 10, High 5, Medium 2, Low 1). Levels: Low below 20, Medium 20 to 49.9, High 50 and above.")

    pdf.heading("Risk Score per Tier")
    tiers = []
    for tier in TIERS + ["Overall"]:
        s = scan["scores"].get(tier)
        if s:
            tiers.append([tier, f"{s['normalised']:.1f}", risk_level(s["normalised"])[0],
                          f"{s['failed']} of {s['checks']}", f"{s['raw']} of {s['max']}"])
    pdf.grid(["Tier", "Risk score (0-100)", "Level", "Failed checks", "Raw score"], tiers,
             (52, 32, 32, 32, 32), coloured=(2,))

    # ------------------------------------------------------------ failed checks, explained
    failed = sorted([f for f in findings if f["result"] == "FAIL"],
                    key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["rule"]))
    pdf.heading(f"Findings & Remediation ({len(failed)})")
    if not failed:
        pdf.font(9.5, bold=True, colour=GOOD)
        pdf.cell(0, 6, "No findings. Every check passed.", new_x="LMARGIN", new_y="NEXT")
    for f in failed:
        if pdf.get_y() > pdf.h - 60:                # keep each finding on one page
            pdf.add_page()
        pdf.font(9.5, bold=True, colour=BAD)
        pdf.multi_cell(0, 5.5, pdf_text(f"{f['severity'].upper()}  ·  {f['rule']} (CIS {f['cis']})  ·  "
                                        f"{f['resource_name']}"), align="L", new_x="LMARGIN", new_y="NEXT")
        pdf.pairs([("Requirement", f["title"]), ("Observed", f["evidence"]),
                   ("Risk", f["risk"]), ("Remediation", f["fix"])], label_width=26)
        pdf.note(f"Tier: {f['tier']}  ·  Control: {f['control']}  ·  Resource ID: {f['resource_id']}")
        pdf.ln(3)

    # ------------------------------------------------------------ every check
    pdf.heading(f"All Checks ({len(findings)})")
    pdf.grid(["Result", "Rule", "CIS", "Severity", "Tier", "Resource"],
             [[f["result"], f["rule"], f["cis"], f["severity"], f["tier"], f["resource_name"]] for f in findings],
             (16, 13, 14, 20, 40, 77), coloured=(0,))

    # ------------------------------------------------------------ threats
    try:
        threats, catalogue = threat_rows(), rules_catalogue()
    except (OSError, ValueError):
        threats = []
    if threats:
        outcomes = rule_outcomes(findings)
        rows = []
        for t in threats:
            checked_by, status = threat_status(t, catalogue, outcomes)
            rows.append([t["id"], f"{t['severity']} ({WEIGHTS.get(t['severity'], '?')})",
                         f"{t['stride']} · {STRIDE.get(t['stride'], t['stride'])}", t["component"],
                         t["threat"], checked_by, status])
        counts = [sum(word in r[-1] for r in rows) for word in ("Exposed", "No failing", "Not checked")]
        pdf.heading("STRIDE Threats")
        pdf.font(9)
        pdf.cell(0, 5, f"{len(rows)} threats in the STRIDE threat model: {counts[0]} exposed · "
                       f"{counts[1]} with no failing check · {counts[2]} not checked yet",
                 new_x="LMARGIN", new_y="NEXT")
        pdf.ln(2)
        pdf.grid(["Threat", "Severity", "STRIDE", "Component", "What could happen", "Checked by", "This scan"],
                 rows, (13, 17, 23, 21, 57, 28, 21), coloured=(6,))
        pdf.ln(2)
        pdf.note("Exposed: a rule linked to the threat failed. No failing check: the linked rules that the prototype "
                 "runs found no problem; this does not prove the threat is mitigated. Not checked yet: the rules or "
                 "custom checks for this threat are planned for FYP2. R1' checks the same threats as R13.")
    return bytes(pdf.output())


def pdf_file_name(scan):
    t = datetime.fromisoformat(scan["scanned_at"]).astimezone()
    return f"posture-report-{scan['variant']}-{t:%Y%m%d-%H%M}.pdf"


# ---------------------------------------------------------------- delete saved scans
def move_to_deleted(paths):
    """Move each scan and its snapshot file into results/deleted (they can be moved back)."""
    DELETED_DIR.mkdir(parents=True, exist_ok=True)
    for path in paths:
        for f in (path, path.with_name(path.stem + "-snapshot.json")):
            if f.exists():
                f.replace(DELETED_DIR / f.name)


@st.dialog("Delete saved scans")
def confirm_delete_scans(files, current):
    picked = st.multiselect("Scans to delete", files, default=[current], format_func=scan_label)
    st.caption("They are moved to results/deleted on this computer, together with their snapshot files. "
               "Nothing in AWS is touched. To get a scan back, move its two files back into the results folder.")
    c1, c2 = st.columns(2)
    label = f"Delete {len(picked)} scan" + ("" if len(picked) == 1 else "s")
    if c1.button(label, key="confirm_delete_scans", width="stretch", disabled=not picked):
        move_to_deleted(picked)
        st.session_state["scans_deleted"] = len(picked)
        st.rerun()
    if c2.button("Cancel", width="stretch"):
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


# ---------------------------------------------------------------- add a scan (upload or paste)
def add_scan(raw):
    """Check an uploaded or pasted scan and save it to results. Returns an error message, or reruns."""
    try:
        scan = parse_scan(raw)
        path = save_scan(scan, RESULTS_DIR)
    except ScanError as err:
        return str(err)
    except OSError as err:                         # e.g. the results folder cannot be written
        return f"The scan could not be saved ({type(err).__name__}: {err})."
    o = scan["scores"]["Overall"]
    st.session_state["scan_choice"] = path         # show the new scan
    st.session_state["add_n"] = st.session_state.get("add_n", 0) + 1   # empties the upload and paste boxes
    st.session_state["scan_added"] = (f"Scan added: {scan['variant']} variant, {o['failed']} of {o['checks']} "
                                      f"checks failed. Saved as results/{path.name}.")
    st.rerun()


# ---------------------------------------------------------------- sidebar
if LOGO_FILE.exists():
    st.sidebar.image(str(LOGO_FILE), width=200)
else:                                             # the logo file is missing: show the name as text
    st.sidebar.title("🛡️ ScopeX")
st.sidebar.caption("Scan on Deploy  \nThree-tier AWS prototype · CIS AWS Foundations v7.1.0")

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
if d1.button("Deploy", key="deploy_btn", width="stretch", disabled=busy or variant_now is not None,
             help="Disabled while a variant is deployed: destroy it first."):
    confirm_deploy(pick)
if d2.button("Destroy", key="destroy_btn", width="stretch", disabled=busy or variant_now in (None, "unknown"),
             help="Always destroys the variant that is actually deployed."):
    confirm_destroy(variant_now, resources_now)

st.sidebar.subheader("Live scan")
st.sidebar.caption("Reads the deployed variant through the read-only role. It cannot change anything in AWS.")
if st.sidebar.button("Run scan", type="primary", width="stretch", disabled=busy):
    run_live_scan()

st.sidebar.subheader("Add a scan")
with st.sidebar.expander("Upload a file or paste JSON"):
    n_added = st.session_state.get("add_n", 0)     # a new key gives empty boxes after a scan is added
    how = st.radio("How", ["Upload file", "Paste JSON"], horizontal=True, label_visibility="collapsed",
                   key="add_how")
    if how == "Upload file":
        upload = st.file_uploader("Scan file (.json)", type=["json"], key=f"add_file_{n_added}",
                                  max_upload_size=2)          # a real scan is about 10 KB
        raw = upload.getvalue() if upload else None
    else:
        raw = st.text_area("Scan JSON", height=160, key=f"add_text_{n_added}",
                           placeholder='{"scanned_at": "...", "variant": "baseline", ...}')
    if st.button("Add scan", key="add_scan_btn", width="stretch"):
        problem = add_scan(raw)
        if problem:
            st.error(f"⛔ {problem}")
    st.caption("Add a scan saved on another computer. Use the file without -snapshot in its name, "
               "for example `baseline-20261212-103604.json`, not `baseline-20261212-103604-snapshot.json`. "
               "Nothing is sent to AWS.")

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

if "scans_deleted" in st.session_state:
    n = st.session_state.pop("scans_deleted")
    st.success(f"✅ {n} saved scan{'' if n == 1 else 's'} moved to results/deleted.")
if "scan_added" in st.session_state:
    st.success("✅ " + st.session_state.pop("scan_added"))

files = saved_scans()
if not files:
    st.title("ScopeX Dashboard")
    st.markdown("**Scan on Deploy:** Automated Detection of Security Misconfigurations in IaaS Cloud Applications")
    st.info("No saved scans yet. Deploy a variant, then press **Run scan**, or add a scan file in the sidebar.")
    st.stop()

st.sidebar.subheader("Saved scans")
if st.session_state.get("scan_choice") not in files:
    st.session_state["scan_choice"] = files[0]     # the remembered file is gone: show the newest scan
chosen = st.sidebar.selectbox("Show results for", files, format_func=scan_label, key="scan_choice")
scan = load_scan(chosen)
st.sidebar.caption(f"File: results/{chosen.name}")
b1, b2 = st.sidebar.columns(2)
if FPDF is None:
    b1.caption("PDF report needs fpdf2: `pip install fpdf2`")
else:
    try:
        b1.download_button("PDF report", data=build_pdf(scan), file_name=pdf_file_name(scan),
                           mime="application/pdf", key="pdf_btn", width="stretch",
                           help="Download a PDF report of the scan shown on this page.")
    except Exception as err:                       # a broken scan file should not stop the dashboard
        b1.caption(f"PDF report failed: {type(err).__name__}")
if b2.button("Delete scans", key="delete_scans_btn", width="stretch",
             help="Moves saved scans to results/deleted. Nothing in AWS is touched."):
    confirm_delete_scans(files, chosen)

# ---------------------------------------------------------------- header and headline numbers
findings = scan["findings"]
overall = scan["scores"]["Overall"]
role = scan["identity"].split("/")[-2]          # e.g. fyp-scanner-readonly

st.title("ScopeX Dashboard")
st.markdown("**Scan on Deploy:** Automated Detection of Security Misconfigurations in IaaS Cloud Applications")
st.caption(f"{scan['variant'].capitalize()} variant  ·  VPC {scan['vpc']['name']} ({scan['vpc']['id']})  ·  "
           f"region {scan['region']}  ·  scanned {scan_time(scan)}  ·  🔒 read-only role {role}")

level, level_colour, level_icon = risk_level(overall["normalised"])
n_failed, n_checks = overall["failed"], overall["checks"]
fail_colour = BAD if n_failed else GOOD
by_severity = Counter(f["severity"] for f in findings if f["result"] == "FAIL")
fail_sub = ("⛔ " + " · ".join(f"{by_severity[s]} {s}" for s in SEVERITY_ORDER if by_severity[s])
            if n_failed else "✅ All checks passed")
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

tab_results, tab_compare, tab_threats, tab_rules = st.tabs(["Results", "Comparison", "Threats", "Rules"])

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
            if f["rule"] in TF_FIX:
                tf_file, tf_resource, tf_how = TF_FIX[f["rule"]]
                st.markdown(f"**Fix in Terraform:** `{tf_file}` · `{tf_resource}`  \n{md(tf_how)}")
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

with tab_threats:
    try:
        threats_doc, rules_doc = threat_rows(), rules_catalogue()
    except (OSError, ValueError) as err:
        st.warning(f"⚠️ Could not read docs/threat-model.md or docs/scanner-rules.md ({err}).")
        threats_doc = []
    if threats_doc:
        outcomes = rule_outcomes(findings)
        threat_table = []
        for t in threats_doc:
            checked_by, status = threat_status(t, rules_doc, outcomes)
            threat_table.append({
                "Threat": t["id"].replace("-", "‑"),
                "Severity": f"{t['severity']} ({WEIGHTS.get(t['severity'], '?')})",
                "STRIDE": f"{t['stride']} · {STRIDE.get(t['stride'], t['stride'])}",
                "Component": t["component"], "What could happen": md(t["threat"]),
                "Control": control_text(t["control"]), "Checked by": checked_by, "This scan": status,
            })
        count = lambda word: sum(word in r["This scan"] for r in threat_table)
        n_exposed, n_clear, n_unchecked = count("Exposed"), count("No failing"), count("Not checked")

        st.subheader("STRIDE Threats")
        st.markdown(
            f'<b>{len(threat_table)} threats</b> in the STRIDE threat model &nbsp;·&nbsp; '
            f'<span style="color:{BAD if n_exposed else MUTED}; font-weight:600">⛔ {n_exposed} exposed</span> &nbsp;·&nbsp; '
            f'<span style="color:{GOOD if n_clear else MUTED}; font-weight:600">✅ {n_clear} with no failing check</span> &nbsp;·&nbsp; '
            f'<span style="color:{MUTED}; font-weight:600">🕒 {n_unchecked} not checked yet</span>',
            unsafe_allow_html=True)

        def threat_colour(v):
            return (f"color: {BAD}; font-weight: 600" if "Exposed" in v else
                    f"color: {GOOD}; font-weight: 600" if "No failing" in v else f"color: {MUTED}")

        st.table(pd.DataFrame(threat_table).style.hide(axis="index").map(threat_colour, subset=["This scan"]))
        st.caption(f"\"This scan\" uses the scan selected in the sidebar ({scan['variant']}, {scan_time(scan)}). "
                   "⛔ Exposed: a rule linked to the threat failed. ✅ No failing check: the linked rules that the "
                   "prototype runs found no problem; this does not prove the threat is mitigated. "
                   "🕒 Not checked yet: the rules or custom checks for this threat are planned for FYP2. "
                   "R1' checks the same threats as R13.")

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
            with st.expander("Threat ID (Based on STRIDE)"):
                for t in used:
                    st.markdown(f"**{t}** · {md(threats.get(t, 'not found in docs/threat-model.md'))}")


with tab_compare:
    baselines = [p for p in files if p.name.startswith("baseline-")]
    secureds = [p for p in files if p.name.startswith("secured-")]
    if not baselines or not secureds:
        st.info("The comparison needs at least one baseline scan and one secured scan. "
                "Deploy each variant, press Run scan, then destroy it.")
    else:
        st.subheader("Baseline vs Secured")
        for key, options in (("cmp_base", baselines), ("cmp_sec", secureds)):
            if key in st.session_state and st.session_state[key] not in options:
                st.session_state[key] = options[0]  # that scan was deleted: show the newest one
        p1, p2 = st.columns(2)
        base_path = p1.selectbox("Baseline scan", baselines, format_func=scan_label, key="cmp_base")
        sec_path = p2.selectbox("Secured scan", secureds, format_func=scan_label, key="cmp_sec")
        base, sec = load_scan(base_path), load_scan(sec_path)
        b_all, s_all = base["scores"]["Overall"], sec["scores"]["Overall"]
        b_lvl, b_col, _ = risk_level(b_all["normalised"])
        s_lvl, s_col, _ = risk_level(s_all["normalised"])
        drop = b_all["normalised"] - s_all["normalised"]
        pct = f"{drop / b_all['normalised'] * 100:.0f}% lower" if b_all["normalised"] else "no change"
        b_rules, s_rules = rule_outcomes(base["findings"]), rule_outcomes(sec["findings"])
        fixed = sum(1 for f in base["findings"] if f["result"] == "FAIL") - s_all["failed"]

        k1, k2, k3 = st.columns(3)
        arrow = '<span style="color:#5B6573; font-weight:400"> → </span>'
        k1.markdown(kpi("Overall risk score (0-100)",
                        f'<span style="color:{b_col}">{b_all["normalised"]:.1f}</span>{arrow}'
                        f'<span style="color:{s_col}">{s_all["normalised"]:.1f}</span>',
                        f"▼ {drop:.1f} points ({pct}) · {b_lvl} → {s_lvl}",
                        None, GOOD if drop > 0 else MUTED), unsafe_allow_html=True)
        k2.markdown(kpi("Failed checks",
                        f'<span style="color:{BAD if b_all["failed"] else GOOD}">{b_all["failed"]} of {b_all["checks"]}</span>'
                        f'{arrow}<span style="color:{BAD if s_all["failed"] else GOOD}">{s_all["failed"]} of {s_all["checks"]}</span>',
                        "baseline → secured"), unsafe_allow_html=True)
        k3.markdown(kpi("Findings fixed", f"{max(fixed, 0)}",
                        f"✅ fixed by the secured variant · {s_all['failed']} still failing",
                        GOOD if fixed > 0 else None, GOOD if s_all["failed"] == 0 else BAD), unsafe_allow_html=True)
        st.write("")

        st.subheader("Risk Score per Tier")
        st.altair_chart(tier_chart(base, sec), width="stretch")
        st.caption("The secured variant has more checks than the baseline (17 against 15 in the prototype) because "
                   "it has more resources to check, such as the database network ACL and the flow log role. "
                   "That is why the variants are compared by their 0-100 scores rather than by raw counts.")

        st.subheader("Every Rule in Both Scans")
        rule_ids = sorted(set(b_rules) | set(s_rules),
                          key=lambda r: next((SEVERITY_ORDER.get(f["severity"], 9) for f in base["findings"] + sec["findings"]
                                              if f["rule"] == r), 9))
        meta = {f["rule"]: f for f in base["findings"] + sec["findings"]}
        cmp_table = pd.DataFrame([{
            "Rule": r, "CIS": meta[r]["cis"], "Severity": meta[r]["severity"], "Check": md(meta[r]["title"]),
            "Baseline": outcome_text(b_rules.get(r)), "Secured": outcome_text(s_rules.get(r)),
            "Change": change_text(b_rules.get(r), s_rules.get(r)),
        } for r in rule_ids])

        def result_colour(v):
            return (f"color: {BAD}; font-weight: 600" if ("FAIL" in v or "Still" in v) else
                    f"color: {GOOD}; font-weight: 600" if ("PASS" in v or "Fixed" in v) else
                    f"color: {WARN}; font-weight: 600" if "New" in v else f"color: {MUTED}")

        st.table(cmp_table.style.hide(axis="index").map(result_colour, subset=["Baseline", "Secured", "Change"]))
        st.caption("(n of m) counts resources: for example, R13 checks every security group in the VPC.")

    if len(files) >= 2:
        st.subheader("Risk Score Over Time")
        st.altair_chart(history_chart(files), width="stretch")
        st.caption("Every saved scan, in the order it was run; hover over a point for its details. The baseline "
                   "should stay high and the secured variant at 0. A secured scan above 0 usually means a "
                   "setting was changed after deployment, as in the drift test.")


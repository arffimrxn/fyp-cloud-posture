"""Rule engine: the 8 prototype rules. Each rule reads the snapshot and returns findings.

A finding is one check of one resource: PASS or FAIL, with the evidence that decided it.
"""

ADMIN_PORTS = (22, 3389)          # SSH and Remote Desktop
ANYWHERE_V4, ANYWHERE_V6 = "0.0.0.0/0", "::/0"


# ---------- helpers that turn AWS settings into words (from check_r14.py)
def describe_traffic(perm):
    if perm.get("IpProtocol") == "-1":
        return "all traffic"
    start, end = perm.get("FromPort"), perm.get("ToPort")
    proto = perm["IpProtocol"].upper()
    return f"{proto} port {start}" if start == end else f"{proto} ports {start}-{end}"


def describe_sources(perm, own_group_id):
    places = []
    for r in perm.get("IpRanges", []):
        places.append("anywhere (0.0.0.0/0)" if r["CidrIp"] == ANYWHERE_V4 else r["CidrIp"])
    for r in perm.get("Ipv6Ranges", []):
        places.append("anywhere, IPv6 (::/0)" if r["CidrIpv6"] == ANYWHERE_V6 else r["CidrIpv6"])
    for g in perm.get("UserIdGroupPairs", []):
        places.append(f"itself ({g['GroupId']})" if g["GroupId"] == own_group_id else f"security group {g['GroupId']}")
    for p in perm.get("PrefixListIds", []):
        places.append(f"prefix list {p['PrefixListId']}")
    return places


def _covers_port(perm, port):
    """Does this security-group permission include the given TCP port?"""
    if perm.get("IpProtocol") == "-1":
        return True
    if perm.get("IpProtocol") not in ("tcp", "6"):
        return False
    return perm.get("FromPort", 0) <= port <= perm.get("ToPort", 65535)


def _finding(rule, resource_id, resource_name, tier, passed, evidence):
    return {"rule": rule["id"], "cis": rule["cis"], "title": rule["title"], "severity": rule["severity"],
            "control": rule["control"], "tier": tier, "resource_id": resource_id, "resource_name": resource_name,
            "result": "PASS" if passed else "FAIL", "evidence": evidence,
            "risk": rule["risk"], "fix": rule["fix"]}


# ---------- network rules
def _admin_ports_open_to(snap, rule, cidr_key, range_key, anywhere):
    out = []
    for sg in snap["security_groups"]:
        bad = []
        for perm in sg["ingress"]:
            open_to_all = any(r.get(cidr_key) == anywhere for r in perm.get(range_key, []))
            if open_to_all and any(_covers_port(perm, p) for p in ADMIN_PORTS):
                bad.append(f"{describe_traffic(perm)} from {anywhere}")
        evidence = "; ".join(bad) if bad else f"no rule opens port 22 or 3389 to {anywhere}"
        name = "default security group" if sg["is_default"] else sg["name"]
        out.append(_finding(rule, sg["id"], name, sg["tier"], not bad, evidence))
    return out


def r13(snap, rule):
    return _admin_ports_open_to(snap, rule, "CidrIp", "IpRanges", ANYWHERE_V4)


def r1p(snap, rule):
    return _admin_ports_open_to(snap, rule, "CidrIpv6", "Ipv6Ranges", ANYWHERE_V6)


def r14(snap, rule):
    out = []
    for sg in snap["security_groups"]:
        if not sg["is_default"]:
            continue
        lines = [f"inbound: {describe_traffic(p)} from {s}" for p in sg["ingress"] for s in describe_sources(p, sg["id"])]
        lines += [f"outbound: {describe_traffic(p)} to {s}" for p in sg["egress"] for s in describe_sources(p, sg["id"])]
        evidence = "; ".join(lines) if lines else "no inbound and no outbound rules"
        out.append(_finding(rule, sg["id"], "default security group", sg["tier"], not lines, evidence))
    return out


def _nacl_entry_matches(entry, port):
    if entry.get("CidrBlock") != ANYWHERE_V4:
        return False
    if entry["Protocol"] == "-1":
        return True
    if entry["Protocol"] not in ("6", "tcp"):
        return False
    rng = entry.get("PortRange", {})
    return rng.get("From", 0) <= port <= rng.get("To", 65535)


def r12(snap, rule):
    """CIS 6.2: AWS reads network ACL rules in rule-number order; the first match decides."""
    out = []
    for acl in snap["network_acls"]:
        inbound = sorted((e for e in acl["entries"] if not e["Egress"]), key=lambda e: e["RuleNumber"])
        problems, notes = [], []
        for port in ADMIN_PORTS:
            first = next((e for e in inbound if _nacl_entry_matches(e, port)), None)
            if first is None:
                notes.append(f"port {port}: no rule matches, so it is denied")
            elif first["RuleAction"] == "allow":
                num = "*" if first["RuleNumber"] == 32767 else first["RuleNumber"]
                problems.append(f"port {port}: rule {num} allows it from 0.0.0.0/0")
            else:
                num = "*" if first["RuleNumber"] == 32767 else first["RuleNumber"]
                notes.append(f"port {port}: rule {num} denies it")
        name = ("default network ACL" if acl["is_default"] else acl["name"])
        out.append(_finding(rule, acl["id"], name, "Account and network", not problems,
                            "; ".join(problems) if problems else "; ".join(notes)))
    return out


def r10(snap, rule):
    vpc = snap["vpc"]
    active = [f for f in snap["flow_logs"] if f.get("FlowLogStatus") == "ACTIVE"]
    if active:
        f = active[0]
        dest = f.get("LogGroupName") or f.get("LogDestination", "")
        evidence = f"flow log {f['FlowLogId']} is active: traffic {f.get('TrafficType')} to {dest}"
    else:
        evidence = "no flow log is attached to this VPC"
    return [_finding(rule, vpc["id"], vpc["name"], "Account and network", bool(active), evidence)]


# ---------- IAM, S3 rules
def _as_list(x):
    return x if isinstance(x, list) else [x]


def r2(snap, rule):
    """CIS 2.14 (no *:* admin) plus our extension: no service-wide wildcard such as s3:* on every resource."""
    out = []
    for role in snap["roles"]:
        admin, wide = [], []
        for pol in role["policies"]:
            for st in _as_list(pol["document"].get("Statement", [])):
                if st.get("Effect") != "Allow":
                    continue
                if "*" not in _as_list(st.get("Resource", [])):
                    continue
                for action in _as_list(st.get("Action", [])):
                    if action in ("*", "*:*"):
                        admin.append(f"{pol['name']}: {action} on *")
                    elif action.endswith(":*"):
                        wide.append(f"{pol['name']}: {action} on *")
        if admin:
            evidence = "full admin (CIS 2.14): " + ", ".join(admin)
        elif wide:
            evidence = "service-wide wildcard (scanner extension): " + ", ".join(wide)
        else:
            evidence = f"{len(role['policies'])} policy(ies) checked; no admin or service-wide wildcard on *"
        out.append(_finding(rule, role["arn"], role["name"], "Account and network", not (admin or wide), evidence))
    return out


PAB_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def r4(snap, rule):
    out = []
    account = snap.get("account_public_access_block") or {}
    account_on = all(account.get(k) for k in PAB_KEYS)
    for b in snap["buckets"]:
        pab = b["public_access_block"] or {}
        off = [k for k in PAB_KEYS if not pab.get(k)]
        if not off:
            passed, evidence = True, "all four Block Public Access settings are on for this bucket"
        elif account_on:
            passed, evidence = True, "bucket settings are off, but Block Public Access is on for the whole account"
        else:
            passed, evidence = False, "Block Public Access off: " + ", ".join(off)
        out.append(_finding(rule, b["name"], b["name"], "Account and network", passed, evidence))
    return out


def _denies_http(policy):
    for st in _as_list((policy or {}).get("Statement", [])):
        if st.get("Effect") != "Deny":
            continue
        cond = st.get("Condition", {}).get("Bool", {})
        if str(cond.get("aws:SecureTransport", "")).lower() == "false":
            return True
    return False


def r3(snap, rule):
    out = []
    for b in snap["buckets"]:
        if b["policy"] is None:
            passed, evidence = False, "the bucket has no bucket policy"
        elif _denies_http(b["policy"]):
            passed, evidence = True, "bucket policy denies requests where aws:SecureTransport is false"
        else:
            passed, evidence = False, "bucket policy has no Deny for aws:SecureTransport = false"
        out.append(_finding(rule, b["name"], b["name"], "Account and network", passed, evidence))
    return out


# ---------- the rule list (metadata from Table 3.10 and Table 4.2)
RULES = [
    {"id": "R13", "cis": "6.3", "severity": "High", "control": "C3 Tier-to-tier security groups", "check": r13,
     "title": "No security group allows administration ports (22, 3389) from 0.0.0.0/0",
     "risk": "Anyone on the internet can try to log in to the servers (SSH or Remote Desktop).",
     "fix": "Remove the rule, or allow the port only from a trusted address."},
    {"id": "R1'", "cis": "6.4", "severity": "High", "control": "C3 Tier-to-tier security groups", "check": r1p,
     "title": "No security group allows administration ports (22, 3389) from ::/0",
     "risk": "The same exposure as R13, over IPv6.",
     "fix": "Remove the ::/0 rule for ports 22 and 3389."},
    {"id": "R14", "cis": "6.5", "severity": "Medium", "control": "C3 Tier-to-tier security groups", "check": r14,
     "title": "The VPC's default security group restricts all traffic",
     "risk": "A server placed in this group by mistake can reach the internet and other members.",
     "fix": "Remove all rules from the default security group."},
    {"id": "R12", "cis": "6.2", "severity": "Medium", "control": "C4 Network ACLs", "check": r12,
     "title": "No network ACL allows administration ports from 0.0.0.0/0",
     "risk": "The subnet-level firewall lets login attempts through from anywhere.",
     "fix": "Add deny rules for ports 22 and 3389 from 0.0.0.0/0 before any allow rule."},
    {"id": "R2", "cis": "2.14", "severity": "High", "control": "C8 Least-privilege IAM", "check": r2,
     "title": "No IAM policy grants full admin (*:*) or a service-wide wildcard on every resource",
     "risk": "A stolen server credential could read, change or delete everything in the service.",
     "fix": "Allow only the actions and resources the tier needs."},
    {"id": "R4", "cis": "3.1.4", "severity": "Critical", "control": "C9 S3 protection", "check": r4,
     "title": "S3 Block Public Access is enabled",
     "risk": "One wrong policy or ACL would make the bucket's data public.",
     "fix": "Turn on all four Block Public Access settings."},
    {"id": "R3", "cis": "3.1.1", "severity": "Medium", "control": "C9 S3 protection", "check": r3,
     "title": "S3 bucket policy denies HTTP requests",
     "risk": "Data can be sent to and from the bucket without encryption in transit.",
     "fix": "Add a bucket policy that denies requests where aws:SecureTransport is false."},
    {"id": "R10", "cis": "4.7", "severity": "Low", "control": "C11 Logging", "check": r10,
     "title": "VPC flow logging is enabled",
     "risk": "Network traffic is not recorded, so an attack cannot be investigated.",
     "fix": "Turn on VPC flow logs to CloudWatch Logs."},
]


def evaluate(snap):
    """Run every rule on the snapshot and return all findings."""
    if not snap.get("vpc"):
        return []
    findings = []
    for rule in RULES:
        findings.extend(rule["check"](snap, rule))
    return findings

"""Prototype check for rule R14 (CIS 6.5): the default security group must have no rules."""
import os
import boto3

PROFILE = "fyp"
REGION = "ap-southeast-2"
PROJECT = "fyp-cloud-posture"

os.system("")  # lets the Windows terminal show colours
GREEN, RED, BOLD, RESET = "\033[92m", "\033[91m", "\033[1m", "\033[0m"


def describe_traffic(perm):
    """Turn one AWS permission into words, e.g. 'TCP port 22' or 'all traffic'."""
    if perm["IpProtocol"] == "-1":
        return "all traffic"
    protocol = perm["IpProtocol"].upper()
    start, end = perm.get("FromPort"), perm.get("ToPort")
    if start == end:
        return f"{protocol} port {start}"
    return f"{protocol} ports {start}-{end}"


def describe_sources(perm, own_group_id):
    """List every source or destination in one permission, in plain words."""
    places = []
    for r in perm.get("IpRanges", []):
        cidr = r["CidrIp"]
        places.append("anywhere (0.0.0.0/0)" if cidr == "0.0.0.0/0" else cidr)
    for r in perm.get("Ipv6Ranges", []):
        cidr = r["CidrIpv6"]
        places.append("anywhere, IPv6 (::/0)" if cidr == "::/0" else cidr)
    for g in perm.get("UserIdGroupPairs", []):
        gid = g["GroupId"]
        places.append(f"itself ({gid})" if gid == own_group_id else f"security group {gid}")
    for p in perm.get("PrefixListIds", []):
        places.append(f"prefix list {p['PrefixListId']}")
    return places


def print_rules(title, permissions, direction, own_group_id):
    """Print each rule on its own line and return how many rules there are."""
    lines = []
    for perm in permissions:
        for place in describe_sources(perm, own_group_id):
            lines.append(f"{describe_traffic(perm)} {direction} {place}")
    print(f"    {title} ({len(lines)}):")
    for line in lines:
        print(f"      - {line}")
    if not lines:
        print("      - none")
    return len(lines)


session = boto3.Session(profile_name=PROFILE, region_name=REGION)
ec2 = session.client("ec2")

vpcs = ec2.describe_vpcs(Filters=[{"Name": "tag:Project", "Values": [PROJECT]}])["Vpcs"]
if not vpcs:
    print("No project VPC found. Deploy a variant first (terraform apply).")

for vpc in vpcs:
    tags = {t["Key"]: t["Value"] for t in vpc.get("Tags", [])}
    print(f"\n{BOLD}Project VPC:{RESET} {tags.get('Name')} ({vpc['VpcId']})")
    print(f"  Variant: {tags.get('Variant')}   CIDR: {vpc['CidrBlock']}")
    print(f"\n{BOLD}Rule R14 (CIS 6.5):{RESET} the default security group must have no rules")

    groups = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc["VpcId"]]},
        {"Name": "group-name", "Values": ["default"]},
    ])["SecurityGroups"]

    for sg in groups:
        gid = sg["GroupId"]
        print(f"  Default security group: {gid}")
        inbound = print_rules("Inbound rules", sg["IpPermissions"], "from", gid)
        outbound = print_rules("Outbound rules", sg["IpPermissionsEgress"], "to", gid)
        total = inbound + outbound
        if total == 0:
            print(f"  Result: {GREEN}PASS{RESET} - no rules, so nothing placed in this group can send or receive traffic.")
        else:
            print(f"  Result: {RED}FAIL{RESET} - {total} rule(s) found, 0 allowed.")
            print("  Risk:   a server placed in this group by mistake can reach the internet and other members.")
            print("  Fix:    remove all rules from the default security group (control C3).")
"""Collector: reads the settings of the project's resources with read-only API calls.

It returns one "snapshot" (a plain dictionary) that the rules check.
Because the rules only read the snapshot, they can be tested without AWS.
"""
import json
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

from scanner import config


def _tags(tag_list):
    """Turn AWS's [{'Key': k, 'Value': v}] list into a normal dictionary."""
    return {t["Key"]: t["Value"] for t in (tag_list or [])}


def _tier(tags, name):
    """Work out the tier from the Tier tag, or from the name if there is no tag."""
    text = (tags.get("Tier") or name or "").lower()
    if "web" in text:
        return "Web"
    if "app" in text:
        return "App"
    if "db" in text or "data" in text:
        return "Database"
    return "Account and network"


def _error_code(err):
    return err.response.get("Error", {}).get("Code", "")


def collect(session):
    """Read everything the 8 prototype rules need and return it as one dictionary."""
    ec2 = session.client("ec2")
    iam = session.client("iam")
    s3 = session.client("s3")
    sts = session.client("sts")

    me = sts.get_caller_identity()
    snap = {
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "account": me["Account"],
        "identity": me["Arn"],
        "region": session.region_name,
        "project": config.PROJECT,
        "vpc": None,
        "security_groups": [],
        "network_acls": [],
        "flow_logs": [],
        "roles": [],
        "buckets": [],
        "account_public_access_block": None,
        "warnings": [],
    }

    # ---- network: the project VPC, found by its Project tag
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "tag:Project", "Values": [config.PROJECT]}])["Vpcs"]
    if not vpcs:
        return snap                      # nothing deployed
    vpc = vpcs[0]
    vtags = _tags(vpc.get("Tags"))
    snap["vpc"] = {"id": vpc["VpcId"], "name": vtags.get("Name"), "variant": vtags.get("Variant"),
                   "cidr": vpc["CidrBlock"]}
    in_vpc = [{"Name": "vpc-id", "Values": [vpc["VpcId"]]}]

    for sg in ec2.describe_security_groups(Filters=in_vpc)["SecurityGroups"]:
        tags = _tags(sg.get("Tags"))
        snap["security_groups"].append({
            "id": sg["GroupId"], "name": tags.get("Name") or sg["GroupName"],
            "group_name": sg["GroupName"], "is_default": sg["GroupName"] == "default",
            "tier": _tier(tags, sg["GroupName"]) if sg["GroupName"] != "default" else "Account and network",
            "ingress": sg["IpPermissions"], "egress": sg["IpPermissionsEgress"]})

    for acl in ec2.describe_network_acls(Filters=in_vpc)["NetworkAcls"]:
        tags = _tags(acl.get("Tags"))
        snap["network_acls"].append({
            "id": acl["NetworkAclId"], "name": tags.get("Name") or ("default" if acl["IsDefault"] else acl["NetworkAclId"]),
            "is_default": acl["IsDefault"], "entries": acl["Entries"],
            "subnets": [a["SubnetId"] for a in acl.get("Associations", [])]})

    snap["flow_logs"] = ec2.describe_flow_logs(
        Filters=[{"Name": "resource-id", "Values": [vpc["VpcId"]]}])["FlowLogs"]

    variant = vtags.get("Variant")

    # ---- IAM: roles with the Project tag (and the same Variant), with every policy document
    for page in iam.get_paginator("list_roles").paginate():
        for role in page["Roles"]:
            if role["Path"].startswith("/aws-service-role/"):
                continue                 # service-linked roles belong to AWS
            rtags = _tags(iam.list_role_tags(RoleName=role["RoleName"])["Tags"])
            if rtags.get("Project") != config.PROJECT or (variant and rtags.get("Variant") != variant):
                continue
            policies = []
            for p in iam.list_attached_role_policies(RoleName=role["RoleName"])["AttachedPolicies"]:
                if p["PolicyArn"].startswith("arn:aws:iam::aws:policy/"):
                    continue             # AWS-managed policies are skipped (Section 4.4.6)
                ver = iam.get_policy(PolicyArn=p["PolicyArn"])["Policy"]["DefaultVersionId"]
                doc = iam.get_policy_version(PolicyArn=p["PolicyArn"], VersionId=ver)["PolicyVersion"]["Document"]
                policies.append({"name": p["PolicyName"], "kind": "customer-managed", "document": doc})
            for name in iam.list_role_policies(RoleName=role["RoleName"])["PolicyNames"]:
                doc = iam.get_role_policy(RoleName=role["RoleName"], PolicyName=name)["PolicyDocument"]
                policies.append({"name": name, "kind": "inline", "document": doc})
            snap["roles"].append({"name": role["RoleName"], "arn": role["Arn"],
                                  "tier": _tier(rtags, role["RoleName"]), "policies": policies})

    # ---- S3: buckets with the Project tag (and the same Variant)
    for b in s3.list_buckets()["Buckets"]:
        name = b["Name"]
        if not name.startswith("fyp-"):
            continue                     # project buckets are named fyp-<variant>-data-<account>
        try:
            btags = _tags(s3.get_bucket_tagging(Bucket=name)["TagSet"])
        except ClientError as err:
            if _error_code(err) == "AccessDenied" and variant and name.startswith(f"fyp-{variant}-"):
                btags = {"Project": config.PROJECT, "Variant": variant}
                snap["warnings"].append(f"could not read tags of {name}; matched it by name")
            else:
                continue                 # no tags, or a bucket of another variant or region
        if btags.get("Project") != config.PROJECT or (variant and btags.get("Variant") != variant):
            continue
        bucket = {"name": name, "public_access_block": None, "policy": None}
        try:
            bucket["public_access_block"] = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError as err:
            if _error_code(err) != "NoSuchPublicAccessBlockConfiguration":
                raise
        try:
            bucket["policy"] = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
        except ClientError as err:
            if _error_code(err) != "NoSuchBucketPolicy":
                raise
        snap["buckets"].append(bucket)

    # Account-wide S3 Block Public Access also counts for CIS 3.1.4
    try:
        s3c = session.client("s3control")
        snap["account_public_access_block"] = s3c.get_public_access_block(
            AccountId=me["Account"])["PublicAccessBlockConfiguration"]
    except ClientError:
        pass

    return snap


if __name__ == "__main__":
    # Quick check: python -m scanner.collector
    s = boto3.Session(profile_name=config.PROFILE, region_name=config.REGION)
    snap = collect(s)
    print("Scanning as:", snap["identity"])
    if not snap["vpc"]:
        print("No project VPC found. Deploy a variant first.")
    else:
        print(f"VPC: {snap['vpc']['name']} ({snap['vpc']['id']}), variant {snap['vpc']['variant']}")
        print(f"Security groups: {len(snap['security_groups'])}   Network ACLs: {len(snap['network_acls'])}"
              f"   Flow logs: {len(snap['flow_logs'])}")
        print(f"IAM roles: {[r['name'] for r in snap['roles']]}")
        print(f"S3 buckets: {[b['name'] for b in snap['buckets']]}")

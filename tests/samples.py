"""Sample snapshots shaped like real AWS responses, for testing rules without AWS."""

def _sg(gid, name, group_name, tier, ingress, egress=None, default=False):
    egress = egress if egress is not None else [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                                                  "Ipv6Ranges": [], "UserIdGroupPairs": [], "PrefixListIds": []}]
    return {"id": gid, "name": name, "group_name": group_name, "is_default": default, "tier": tier,
            "ingress": ingress, "egress": egress}

def _tcp(port, v4=(), v6=(), groups=()):
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port,
            "IpRanges": [{"CidrIp": c} for c in v4], "Ipv6Ranges": [{"CidrIpv6": c} for c in v6],
            "UserIdGroupPairs": [{"GroupId": g} for g in groups], "PrefixListIds": []}

def _acl_entry(num, action, proto="-1", cidr="0.0.0.0/0", egress=False, ports=None):
    e = {"RuleNumber": num, "RuleAction": action, "Protocol": proto, "CidrBlock": cidr, "Egress": egress}
    if ports:
        e["PortRange"] = {"From": ports[0], "To": ports[1]}
    return e

def _doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}

BUCKET_ARN = "arn:aws:s3:::fyp-{v}-data-111122223333"

def baseline():
    return {
        "scanned_at": "2026-12-12T00:00:00+00:00", "account": "111122223333",
        "identity": "arn:aws:sts::111122223333:assumed-role/fyp-scanner-readonly/fyp-scanner",
        "region": "ap-southeast-2", "project": "fyp-cloud-posture",
        "vpc": {"id": "vpc-b", "name": "fyp-baseline-vpc", "variant": "baseline", "cidr": "10.0.0.0/16"},
        "security_groups": [
            _sg("sg-def", "default", "default", "Account and network",
                [{"IpProtocol": "-1", "IpRanges": [], "Ipv6Ranges": [], "UserIdGroupPairs": [{"GroupId": "sg-def"}], "PrefixListIds": []}],
                default=True),
            _sg("sg-web", "fyp-baseline-web-sg", "fyp-baseline-web-sg", "Web",
                [_tcp(443, v4=["0.0.0.0/0"]), _tcp(22, v4=["0.0.0.0/0"], v6=["::/0"])]),
            _sg("sg-app", "fyp-baseline-app-sg", "fyp-baseline-app-sg", "App",
                [_tcp(8080, groups=["sg-web"]), _tcp(22, v4=["0.0.0.0/0"], v6=["::/0"])]),
            _sg("sg-db", "fyp-baseline-db-sg", "fyp-baseline-db-sg", "Database", [_tcp(3306, v4=["10.0.0.0/16"])]),
        ],
        "network_acls": [{"id": "acl-def", "name": "default", "is_default": True, "subnets": [],
                          "entries": [_acl_entry(100, "allow"), _acl_entry(32767, "deny"),
                                      _acl_entry(100, "allow", egress=True), _acl_entry(32767, "deny", egress=True)]}],
        "flow_logs": [],
        "roles": [
            {"name": "fyp-baseline-web-role", "arn": "arn:aws:iam::111122223333:role/fyp-baseline-web-role", "tier": "Web",
             "policies": [{"name": "fyp-baseline-web-policy", "kind": "customer-managed",
                           "document": _doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"})}]},
            {"name": "fyp-baseline-app-role", "arn": "arn:aws:iam::111122223333:role/fyp-baseline-app-role", "tier": "App",
             "policies": [{"name": "fyp-baseline-app-policy", "kind": "customer-managed",
                           "document": _doc({"Effect": "Allow", "Action": ["s3:*", "rds:*"], "Resource": "*"})}]},
        ],
        "buckets": [{"name": "fyp-baseline-data-111122223333",
                     "public_access_block": {"BlockPublicAcls": False, "IgnorePublicAcls": False,
                                             "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
                     "policy": None}],
        "account_public_access_block": None,
    }

def secured():
    b = BUCKET_ARN.format(v="secured")
    return {
        "scanned_at": "2026-12-12T00:00:00+00:00", "account": "111122223333",
        "identity": "arn:aws:sts::111122223333:assumed-role/fyp-scanner-readonly/fyp-scanner",
        "region": "ap-southeast-2", "project": "fyp-cloud-posture",
        "vpc": {"id": "vpc-s", "name": "fyp-secured-vpc", "variant": "secured", "cidr": "10.0.0.0/16"},
        "security_groups": [
            _sg("sg-def", "default", "default", "Account and network", [], egress=[], default=True),
            _sg("sg-web", "fyp-secured-web-sg", "fyp-secured-web-sg", "Web", [_tcp(443, v4=["0.0.0.0/0"])]),
            _sg("sg-app", "fyp-secured-app-sg", "fyp-secured-app-sg", "App", [_tcp(8080, groups=["sg-web"])]),
            _sg("sg-db", "fyp-secured-db-sg", "fyp-secured-db-sg", "Database", [_tcp(3306, groups=["sg-app"])]),
        ],
        "network_acls": [
            {"id": "acl-def", "name": "default", "is_default": True, "subnets": [],
             "entries": [_acl_entry(10, "deny", "6", ports=(22, 22)), _acl_entry(20, "deny", "6", ports=(3389, 3389)),
                         _acl_entry(100, "allow"), _acl_entry(32767, "deny"),
                         _acl_entry(100, "allow", egress=True), _acl_entry(32767, "deny", egress=True)]},
            {"id": "acl-db", "name": "fyp-secured-db-nacl", "is_default": False, "subnets": [],
             "entries": [_acl_entry(100, "allow", "6", "10.0.11.0/24", ports=(3306, 3306)),
                         _acl_entry(110, "allow", "6", "10.0.12.0/24", ports=(3306, 3306)),
                         _acl_entry(32767, "deny"),
                         _acl_entry(100, "allow", "6", "10.0.11.0/24", egress=True, ports=(1024, 65535)),
                         _acl_entry(32767, "deny", egress=True)]},
        ],
        "flow_logs": [{"FlowLogId": "fl-1", "FlowLogStatus": "ACTIVE", "TrafficType": "ALL",
                       "LogGroupName": "/fyp/secured/vpc-flow-logs"}],
        "roles": [
            {"name": "fyp-secured-web-role", "arn": "arn:aws:iam::111122223333:role/fyp-secured-web-role", "tier": "Web",
             "policies": [{"name": "web", "kind": "customer-managed",
                           "document": _doc({"Effect": "Allow", "Action": "s3:GetObject", "Resource": b + "/static/*"})}]},
            {"name": "fyp-secured-app-role", "arn": "arn:aws:iam::111122223333:role/fyp-secured-app-role", "tier": "App",
             "policies": [{"name": "app", "kind": "customer-managed",
                           "document": _doc({"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": b + "/app/*"})}]},
            {"name": "fyp-secured-flow-logs-role", "arn": "arn:aws:iam::111122223333:role/fyp-secured-flow-logs-role",
             "tier": "Account and network",
             "policies": [{"name": "flow-logs", "kind": "inline", "document": _doc(
                 {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                  "Resource": "arn:aws:logs:ap-southeast-2:111122223333:log-group:/fyp/secured/vpc-flow-logs:*"},
                 {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"})}]},
        ],
        "buckets": [{"name": "fyp-secured-data-111122223333",
                     "public_access_block": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                             "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                     "policy": _doc({"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
                                     "Resource": [b, b + "/*"], "Condition": {"Bool": {"aws:SecureTransport": "false"}}})}],
        "account_public_access_block": None,
    }

import boto3

# Connect to AWS using your "fyp" login, in your Sydney region
session = boto3.Session(profile_name="fyp", region_name="ap-southeast-2")
ec2 = session.client("ec2")

# Ask AWS: "show me only the VPCs tagged as part of my project"
response = ec2.describe_vpcs(
    Filters=[{"Name": "tag:Project", "Values": ["fyp-cloud-posture"]}]
)

for vpc in response["Vpcs"]:
    tags = {t["Key"]: t["Value"] for t in vpc.get("Tags", [])}
    print(f"VPC {vpc['VpcId']}  name={tags.get('Name')}  "
          f"cidr={vpc['CidrBlock']}  variant={tags.get('Variant')}")

    # Look at this VPC's default security group (what rule R14 checks)
    sgs = ec2.describe_security_groups(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc["VpcId"]]},
            {"Name": "group-name", "Values": ["default"]},
        ]
    )
    for sg in sgs["SecurityGroups"]:
        print(f"  default security group {sg['GroupId']}: "
              f"{len(sg['IpPermissions'])} inbound rule(s), "
              f"{len(sg['IpPermissionsEgress'])} outbound rule(s)")
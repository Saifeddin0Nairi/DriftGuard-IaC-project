"""Play the role of a person who changes the lab by hand, outside Terraform.

    python tools/manual_change.py open-ssh        SSH open to 0.0.0.0/0
    python tools/manual_change.py public-bucket   the bucket becomes public
    python tools/manual_change.py admin-policy    the role receives administrator rights
    python tools/manual_change.py default-group   SSH open in the default group of the network
    python tools/manual_change.py copy-bucket     every new file is copied to another account (Terraform cannot undo it)
    python tools/manual_change.py stop-copy       the human fix for copy-bucket
    python tools/manual_change.py shadow-group    a new security group that nobody reviewed
    python tools/manual_change.py remove-shadow   the human fix for shadow-group

Several changes can be given in one command. The script calls the AWS API like the AWS console
does, but only on the local emulator.
"""
from __future__ import annotations

import json
import sys

from common import use_project_python

BUCKET, ROLE = "driftguard-lab-reports", "driftguard-report-reader"


def change(action: str) -> None:
    import boto3
    from driftguard.settings import load_settings

    aws = load_settings().aws  # stops here if the address is not local
    ec2, s3, iam = (boto3.client(name, **aws) for name in ("ec2", "s3", "iam"))
    anywhere = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]

    def group(name: str) -> str:
        found = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": [name]}])["SecurityGroups"]
        if not found:
            sys.exit(f"The security group {name} does not exist. Deploy first: driftguard deploy")
        return found[0]["GroupId"]

    def policy(**statement) -> str:
        return json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", **statement}]})

    if action == "open-ssh":
        ec2.authorize_security_group_ingress(GroupId=group("driftguard-admin"), IpPermissions=anywhere)
        print("Done by hand: SSH is open to 0.0.0.0/0 in the security group driftguard-admin")
    elif action == "public-bucket":
        s3.delete_public_access_block(Bucket=BUCKET)
        s3.put_bucket_policy(Bucket=BUCKET, Policy=policy(
            Principal="*", Action="s3:GetObject", Resource=f"arn:aws:s3:::{BUCKET}/*"))
        print(f"Done by hand: anyone can read the bucket {BUCKET}")
    elif action == "admin-policy":
        iam.put_role_policy(RoleName=ROLE, PolicyName="read-reports", PolicyDocument=policy(Action="*", Resource="*"))
        iam.attach_role_policy(RoleName=ROLE, PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
        print(f"Done by hand: the role {ROLE} has administrator rights")
    elif action == "default-group":
        network = [vpc for vpc in ec2.describe_vpcs()["Vpcs"] if not vpc["IsDefault"]][0]["VpcId"]
        groups = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [network]}, {"Name": "group-name", "Values": ["default"]}])
        ec2.authorize_security_group_ingress(GroupId=groups["SecurityGroups"][0]["GroupId"], IpPermissions=anywhere)
        print("Done by hand: SSH is open to 0.0.0.0/0 in the default group of the network")
    elif action == "copy-bucket":
        s3.create_bucket(Bucket="other-account-copy", CreateBucketConfiguration={"LocationConstraint": aws["region_name"]})
        s3.put_bucket_versioning(Bucket="other-account-copy", VersioningConfiguration={"Status": "Enabled"})
        s3.put_bucket_replication(Bucket=BUCKET, ReplicationConfiguration={"Role": "arn:aws:iam::999999999999:role/copy", "Rules": [
            {"ID": "copy-everything", "Status": "Enabled", "Priority": 1, "Filter": {"Prefix": ""},
             "DeleteMarkerReplication": {"Status": "Disabled"}, "Destination": {"Bucket": "arn:aws:s3:::other-account-copy"}}]})
        s3.delete_bucket(Bucket="other-account-copy")  # in reality this bucket is in an account that we cannot see
        print(f"Done by hand: every new file of {BUCKET} is copied to another account")
    elif action == "stop-copy":
        s3.delete_bucket_replication(Bucket=BUCKET)
        print(f"Done by hand: the files of {BUCKET} are not copied any more")
    elif action == "shadow-group":
        new = ec2.create_security_group(GroupName="quick-test", Description="temporary, will delete later",
                                        VpcId=[v for v in ec2.describe_vpcs()["Vpcs"] if not v["IsDefault"]][0]["VpcId"])
        ec2.authorize_security_group_ingress(GroupId=new["GroupId"], IpPermissions=anywhere)
        print("Done by hand: a new security group quick-test opens SSH to 0.0.0.0/0")
    elif action == "remove-shadow":
        ec2.delete_security_group(GroupId=group("quick-test"))
        print("Done by hand: the security group quick-test is deleted")
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    use_project_python()
    for name in sys.argv[1:] or [""]:
        change(name)

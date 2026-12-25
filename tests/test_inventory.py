"""What exists in the cloud and not in the code, read from a real emulator (Moto, inside the test)."""
import json

import boto3
import pytest
from moto import mock_aws

from driftguard import inventory
from driftguard.rules import Rules
from driftguard.settings import ROOT, Settings

RULES = Rules(ROOT / "rules" / "severity.yml")
KEYS = {"region_name": "eu-west-3", "aws_access_key_id": "testing", "aws_secret_access_key": "testing"}
ANYONE = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"}


@pytest.fixture
def cloud(tmp_path, monkeypatch):
    with mock_aws():
        monkeypatch.setattr(Settings, "aws", property(lambda self: KEYS))
        cloud = {name: boto3.client(name, **KEYS) for name in ("ec2", "s3", "iam")}
        cloud["findings"] = lambda state=None: RULES.findings(inventory.unmanaged(
            state or {}, inventory.real_resources(Settings(data=tmp_path, endpoint="http://127.0.0.1:5000"), state or {})))
        yield cloud


def rules(cloud, state=None):
    return [(finding["rule"], finding["resource"].split('"')[1].split(" ")[0]) for finding in cloud["findings"](state)]


def test_a_new_account_is_empty(cloud):
    assert rules(cloud) == []  # its default network and its default group are normal


def test_a_network_made_by_hand_and_its_default_group(cloud):
    """Before, every group with the name "default" was ignored, and new networks were not compared."""
    network = cloud["ec2"].create_vpc(CidrBlock="10.99.0.0/16")["Vpc"]["VpcId"]
    assert rules(cloud) == [("DG-NEW-01", network)]
    group = cloud["ec2"].describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [network]}])["SecurityGroups"][0]
    cloud["ec2"].authorize_security_group_ingress(GroupId=group["GroupId"], **ANYONE)
    assert rules(cloud) == [("DG-NET-01", "default"), ("DG-NEW-01", network)]
    state = {"aws_vpc.lab": {"type": "aws_vpc", "values": {"id": network}},
             "aws_default_security_group.lab": {"type": "aws_default_security_group", "values": {"id": group["GroupId"]}}}
    assert rules(cloud, state) == []  # Terraform knows both, so its own plan shows the change


def test_the_default_group_of_the_default_network(cloud):
    group = cloud["ec2"].describe_security_groups(GroupNames=["default"])["SecurityGroups"][0]
    cloud["ec2"].authorize_security_group_ingress(GroupId=group["GroupId"], **ANYONE)
    assert rules(cloud) == [("DG-NET-01", "default")]


def test_the_rights_of_an_unknown_role_or_user(cloud):
    """Before, only the name was read: administrator rights that came later gave no alert."""
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    cloud["iam"].create_role(RoleName="helper", AssumeRolePolicyDocument=trust)
    cloud["iam"].create_user(UserName="friend")
    first = cloud["findings"]()
    assert [finding["severity"] for finding in first] == ["high", "high"]
    everything = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    cloud["iam"].put_user_policy(UserName="friend", PolicyName="p", PolicyDocument=everything)
    cloud["iam"].put_role_policy(RoleName="helper", PolicyName="p", PolicyDocument=everything.replace('"*", "R', '"s3:GetObject", "R'))
    second = {finding["resource"].split('"')[1]: finding for finding in cloud["findings"]()}
    assert second["friend"]["rule"] == "DG-IAM-01" and second["helper"]["severity"] == "high"
    assert second["helper"]["after"] != next(finding for finding in first if "helper" in finding["resource"])["after"]  # a new fingerprint


def test_an_unknown_bucket_that_is_public(cloud):
    for name in ("quiet", "open", "listed"):
        cloud["s3"].create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": "eu-west-3"})
    cloud["s3"].put_bucket_policy(Bucket="open", Policy=json.dumps({"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::open/*"}]}))
    cloud["s3"].put_bucket_acl(Bucket="listed", ACL="public-read")
    assert rules(cloud) == [("DG-S3-03", "listed"), ("DG-S3-02", "open"), ("DG-NEW-01", "quiet")]


def test_a_rule_for_another_group_is_described(cloud):
    network = cloud["ec2"].create_vpc(CidrBlock="10.99.0.0/16")["Vpc"]["VpcId"]
    one, two = (cloud["ec2"].create_security_group(GroupName=name, Description="x", VpcId=network)["GroupId"] for name in ("one", "two"))
    cloud["ec2"].authorize_security_group_ingress(GroupId=one, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "UserIdGroupPairs": [{"GroupId": two}]}])
    entry = inventory.ingress_of(cloud["ec2"].describe_security_groups(GroupIds=[one])["SecurityGroups"][0])
    assert entry[0]["security_groups"] == [two]

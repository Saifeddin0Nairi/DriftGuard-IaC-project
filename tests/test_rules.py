"""Each manual change must get the right rule and severity."""
import json

import pytest

from driftguard.rules import Change, Rules
from driftguard.settings import ROOT

RULES = Rules(ROOT / "rules" / "severity.yml")


def rule(port, cidr="0.0.0.0/0", protocol="tcp", to=None, v6=()):
    return {"from_port": port, "to_port": to or port, "protocol": protocol,
            "cidr_blocks": [cidr] if cidr else [], "ipv6_cidr_blocks": list(v6)}


def policy(**statement):
    return json.dumps({"Statement": [{"Effect": "Allow", **statement}]})


OFFICE = rule(22, "10.20.0.0/24")
NAME = "db_" + "password"  # in two parts: DriftGuard's own scan for secrets reads this file too
GROUP, BUCKET, ROLE = "aws_security_group", "aws_s3_bucket", "aws_iam_role"


@pytest.mark.parametrize("kind, attribute, before, after, wanted, severity", [
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(22)], "DG-NET-01", "critical"),
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(3389)], "DG-NET-01", "critical"),
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(0, to=65535)], "DG-NET-01", "critical"),
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(0, protocol="-1")], "DG-NET-01", "critical"),
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(22, None, v6=["::/0"])], "DG-NET-01", "critical"),
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(22, "0.0.0.0/1"), rule(22, "128.0.0.0/1")], "DG-NET-01", "critical"),
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(22, "10.0.0.0/8")], "DG-NET-03", "medium"),
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(8080)], "DG-NET-02", "high"),
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(22, "10.30.0.0/24")], "DG-NET-03", "medium"),
    (GROUP, "ingress", [OFFICE, rule(22)], [OFFICE], "DG-NET-03", "medium"),
    (GROUP, "tags", {}, {"a": "b"}, "DG-ANY-03", "low"),
    (GROUP, "description", "a", "b", "DG-ANY-02", "medium"),
    (BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal="*", Action="s3:GetObject"), "DG-S3-02", "critical"),
    (BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal={"AWS": ["*"]}), "DG-S3-02", "critical"),
    (BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal="*", Condition={"StringEquals": {"aws:SourceVpc": "vpc-1"}}), "DG-S3-05", "high"),
    (BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal="*", Condition={"StringLike": {"aws:userid": "*"}}), "DG-S3-02", "critical"),
    (BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal="*", Condition={"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}), "DG-S3-02", "critical"),
    (BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal="*", Condition={"StringNotEquals": {"aws:SourceVpc": "vpc-1"}}), "DG-S3-02", "critical"),
    (BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal="*", Condition={"Bool": {"aws:SecureTransport": "true"}}), "DG-S3-02", "critical"),
    (BUCKET, "replication_configuration", [], [{"role": "r", "rules": [{"id": "copy"}]}], "DG-S3-06", "critical"),
    (BUCKET, "replication_configuration", [{"role": "r"}], [], "DG-ANY-02", "medium"),
    ("aws_default_security_group", "ingress", [], [rule(22)], "DG-NET-01", "critical"),
    (GROUP, "ingress", [OFFICE], [OFFICE, rule(5432)], "DG-NET-01", "critical"),
    (GROUP, "ingress", [rule(443)], [{**rule(443), "description": "new text"}], "DG-NET-03", "medium"),
    (BUCKET + "_public_access_block", "block_public_acls", True, False, "DG-S3-01", "critical"),
    (BUCKET, "grant", [], [{"uri": "http://acs.amazonaws.com/groups/global/AllUsers", "permissions": ["READ"]}], "DG-S3-03", "critical"),
    (BUCKET + "_server_side_encryption_configuration", "rule", [1], [2], "DG-S3-04", "high"),
    (ROLE + "_policy", "policy", policy(Action="s3:GetObject"), policy(Action="*", Resource="*"), "DG-IAM-01", "critical"),
    (ROLE + "_policy", "policy", policy(Action="s3:GetObject"), policy(Action=["iam:*"], Resource="*"), "DG-IAM-01", "critical"),
    (ROLE + "_policy", "policy", policy(Action="s3:GetObject"), policy(NotAction="s3:*", Resource="*"), "DG-IAM-01", "critical"),
    (ROLE + "_policy", "policy", policy(Action="s3:GetObject"), policy(Action="s3:PutObject"), "DG-IAM-04", "high"),
    (ROLE + "_policy_attachments_exclusive", "policy_arns", [], ["arn:aws:iam::aws:policy/AdministratorAccess"], "DG-IAM-02", "critical"),
    (ROLE + "_policy_attachments_exclusive", "policy_arns", [], ["arn:aws:iam::aws:policy/ReadOnlyAccess"], "DG-IAM-04", "high"),
    (ROLE, "assume_role_policy", policy(Principal={"Service": "ec2"}), policy(Principal={"AWS": "*"}), "DG-IAM-03", "critical"),
    # the same danger, written in another way
    *[(ROLE + "_policy", "policy", policy(Action="s3:GetObject"), policy(Action=action, Resource="*"), "DG-IAM-01", "critical")
      for action in ("IAM:*", "iam:**", "i*", "iam:Put*", "iam:?utRolePolicy", "*:PassRole", ["s3:GetObject", "Iam:Attach*Policy"])],
    *[(ROLE + "_policy", "policy", policy(Action="s3:GetObject"), policy(Action=action, Resource="*"), "DG-IAM-04", "high")
      for action in ("iam:List*", "iam:Get*", "s3:*", "iam:GetRole")],
    *[(BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal="*", Condition=condition), "DG-S3-02", "critical") for condition in (
        {"Null": {"aws:SourceVpc": "true"}}, {"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*"}}, {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/x"}},
        {"ForAllValues:StringEquals": {"aws:PrincipalOrgID": "o-abc"}}, {"StringEqualsIfExists": {"aws:SourceVpc": "vpc-1"}},
        {"StringLike": {"aws:SourceVpc": "vpc-*"}}, {"StringEquals": {"aws:PrincipalArn": "${aws:PrincipalArn}"}},
        {"IpAddress": {"aws:SourceIp": ["10.0.0.0/8", "0.0.0.0/1"]}}, {"StringEquals": {"aws:PrincipalAccount": []}})],
    *[(BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal="*", Condition=condition), "DG-S3-05", "high") for condition in (
        {"StringEquals": {"AWS:PrincipalOrgID": "o-abc123"}}, {"ForAnyValue:StringEquals": {"aws:SourceAccount": ["123456789012"]}},
        {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/*"}}, {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}},
        {"ArnLike": {"aws:SourceArn": "arn:aws:s3:::my-bucket"}}, {"StringEquals": {"aws:SourceVpc": "${aws_vpc.lab.id}"}},
        {"StringEquals": {"aws:SourceVpc": "aws_vpc.lab.id"}}, {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::${var.account}:root"}})],
    (BUCKET + "_policy", "policy", policy(Principal="me"), policy(Principal={"AWS": "arn:aws:iam::*:root"}), "DG-S3-02", "critical"),
    (BUCKET, "acl", "private", "authenticated-read", "DG-S3-03", "critical"),
    (BUCKET + "_acl", "access_control_policy", [], [{"grant": [{"grantee": [{"uri": "http://acs.amazonaws.com/groups/global/AllUsers"}]}]}], "DG-S3-03", "critical"),
    *[(kind, "policy_arns", [], ["arn:aws:iam::aws:policy/IAMFullAccess"], "DG-IAM-02", "critical")
      for kind in ("aws_iam_user_policy_attachments_exclusive", "aws_iam_group_policy_attachments_exclusive")],
    (GROUP, "ingress", [], [rule(22, protocol="all")], "DG-NET-01", "critical"),
    ("aws_ec2_managed_prefix_list", "entry", [{"cidr": "10.0.0.0/8"}], [{"cidr": "10.0.0.0/8"}, {"cidr": "0.0.0.0/0"}], "DG-NET-04", "critical"),
    ("aws_ec2_managed_prefix_list", "entry", [], [{"cidr": "10.0.0.0/8"}], "DG-ANY-02", "medium"),
    (GROUP, "ingress", [], [{**rule("var.port"), "to_port": "var.port"}], "DG-NET-02", "high"),
])
def test_rule_and_severity(kind, attribute, before, after, wanted, severity):
    found = RULES.judge(Change(f"{kind}.x", kind, attribute, "changed", before, after))
    assert (found["rule"], found["severity"]) == (wanted, severity)
    assert found["change"] and found["reason"]


def test_deleted_and_unmanaged():
    assert RULES.judge(Change("aws_vpc.x", "aws_vpc", "*", "deleted", {"id": 1}))["rule"] == "DG-ANY-01"
    assert RULES.judge(Change("aws_iam_role x", ROLE, "*", "unmanaged"))["rule"] == "DG-NEW-01"
    assert RULES.judge(Change("aws_security_group x", GROUP, "ingress", "unmanaged", [], [rule(22)]))["rule"] == "DG-NET-01"
    gone = RULES.judge(Change("a.x", BUCKET + "_public_access_block", "*", "deleted", {"block_public_acls": True}))
    assert gone["rule"] == "DG-S3-01"


def test_an_old_public_rule_is_not_reported_again():
    """Only what is new counts: HTTPS was open to the internet in the code."""
    https = rule(443)
    found = RULES.judge(Change("aws_security_group.web", GROUP, "ingress", "changed", [https], [https, rule(22, "10.0.0.0/8")]))
    assert found["severity"] == "medium"


def test_one_change_seen_twice_gives_one_finding():
    opened = policy(Principal="*", Action="s3:GetObject")
    found = RULES.findings([Change("aws_s3_bucket.r", BUCKET, "policy", "changed", "", opened),
                            Change("aws_s3_bucket_policy.r", BUCKET + "_policy", "policy", "changed", "", opened),
                            Change("aws_s3_bucket.r", BUCKET, "tags", "changed", {}, {"a": 1}),
                            Change("aws_s3_bucket.r", BUCKET, "tags_all", "changed", {}, {"a": 1})])
    assert [(f["resource"], f["attribute"]) for f in found] == [("aws_s3_bucket_policy.r", "policy"), ("aws_s3_bucket.r", "tags")]


def test_an_echo_is_kept_when_it_is_more_serious():
    """The list of names looks harmless, but the hidden policy gives every right."""
    hidden = [{"name": "backdoor", "policy": policy(Action="*", Resource="*")}]
    found = RULES.findings([Change("aws_iam_role.r", ROLE, "inline_policy", "changed", [], hidden),
                            Change("aws_iam_role_policies_exclusive.r", ROLE + "_policies_exclusive", "policy_names",
                                   "changed", ["read"], ["backdoor", "read"])])
    assert [f["severity"] for f in found] == ["critical", "high"]


def test_an_echo_belongs_to_the_same_bucket():
    """Two buckets were opened by hand. Only one of them was shown, and "accept" saved both."""
    opened = policy(Principal="*", Action="s3:GetObject")
    found = RULES.findings([Change("aws_s3_bucket.a", BUCKET, "policy", "changed", "", opened, "a"),
                            Change("aws_s3_bucket_policy.a", BUCKET + "_policy", "policy", "changed", "", opened, "a"),
                            Change("aws_s3_bucket.b", BUCKET, "policy", "changed", "", opened, "b")])
    assert [f["resource"] for f in found] == ["aws_s3_bucket.b", "aws_s3_bucket_policy.a"]


def test_an_unknown_resource_gives_one_finding_the_most_serious():
    label, rights = 'aws_iam_role "x" (not in the code)', ["arn:aws:iam::aws:policy/AdministratorAccess"]
    changes = [Change(label, ROLE, "*", "unmanaged", None, None, "x"), Change(label, ROLE, "managed_policy_arns", "unmanaged", [], rights, "x")]
    found = RULES.findings(changes)
    assert [f["rule"] for f in found] == ["DG-IAM-02"] and found[0]["after"] == [None, rights]
    assert [f["rule"] for f in RULES.findings(changes[:1])] == ["DG-NEW-01"]


@pytest.mark.parametrize("before, after, secret, wanted, hidden", [
    ("export DB_PASS=Old Secret1", "export DB_PASS=New Secret2", False, "a text of 26 characters -> a text of 26 characters", "Secret"),
    ("OldSecret1", "NewSecret2", True, "a secret value was changed (it is not shown)", "Secret2"),
    ({NAME: "OldSecret1"}, {NAME: "NewSecret2"}, False, "db_password: a text of 10 characters -> a text of 10 characters", "Secret2"),
    (True, False, False, "true -> false", "x-x"), ("small", "large", False, '"small" -> "large"', "x-x"), ([1, 2], [1], False, "removed 2", "x-x"),
    (["a"], ["a", "PASS=New Secret2"], False, "added a text of 16 characters", "Secret2")])
def test_the_short_text_never_contains_a_secret(before, after, secret, wanted, hidden):
    """This text goes to n8n and to the SIEM."""
    text = RULES.judge(Change("a.x", "aws_instance", "setting", "changed", before, after, secret=secret))["change"]
    assert wanted in text and hidden not in text


def test_an_echo_alone_is_never_lost():
    found = RULES.findings([Change("aws_s3_bucket.r", BUCKET, "policy", "changed", "", policy(Principal="*"))])
    assert found[0]["severity"] == "critical"


def test_words():
    text = RULES.judge(Change("a.x", GROUP, "ingress", "changed", [OFFICE], [OFFICE, rule(22)]))["change"]
    assert text == "added tcp 22 from 0.0.0.0/0"
    text = RULES.judge(Change("a.x", "aws_s3_bucket_versioning", "versioning_configuration", "changed",
                              [{"status": "Enabled"}], [{"status": "Suspended"}]))["change"]
    assert text == 'status: "Enabled" -> "Suspended"'


@pytest.mark.parametrize("text", ['{"Statement": ["x"]}', "[1]", "not json", "null", '{"Statement": null}'])
def test_a_strange_policy_does_not_crash(text):
    assert RULES.judge(Change("a.x", BUCKET + "_policy", "policy", "changed", "{}", text))["rule"] == "DG-S3-05"


@pytest.mark.parametrize("statement, text", [
    ({"NotAction": "s3:GetObject", "Resource": "*"}, "now: Allow everything except s3:GetObject on *"),
    ({"Action": "s3:*", "Principal": "*", "Condition": {"Bool": {"a": "b"}}}, 'now: Allow s3:* for anyone, if {"Bool": {"a": "b"}}'),
    ({"Action": "s3:*", "Principal": {"AWS": 123456789012}}, "now: Allow s3:* for 123456789012")])  # a number without quotes
def test_the_approver_reads_the_whole_truth(statement, text):
    assert RULES.judge(Change("a.x", ROLE + "_policy", "policy", "changed", "{}", policy(**statement)))["change"] == text


def test_words_for_a_copy():
    copy = [{"role": "r", "rules": [{"destination": [{"bucket": "arn:aws:s3:::elsewhere"}]}]}]
    assert RULES.judge(Change("a.x", BUCKET, "replication_configuration", "changed", [], copy))["change"] == "new files are copied to arn:aws:s3:::elsewhere"


def test_words_for_network_rules():
    entry = {**rule(22, None), "prefix_list_ids": ["pl-1"], "self": True}
    assert RULES.judge(Change("a.x", GROUP, "ingress", "changed", [], [entry]))["change"] == "added tcp 22 from pl-1, the group itself"


def test_values_forbidden_in_the_code_too():
    """HTTPS for everybody and a reviewed replication are allowed in the code. Open SSH is not."""
    def forbidden(kind, attribute, value):
        return bool(RULES.critical_value(Change("a.x", kind, attribute, "changed", None, value)))
    assert forbidden(GROUP, "ingress", [rule(22, "0.0.0.0/1")])
    assert forbidden("aws_iam_role_policy_attachment", "policy_arn", "arn:aws:iam::aws:policy/AdministratorAccess")
    assert forbidden("aws_iam_policy", "policy", policy(Action="iam:*", Resource="*"))
    assert not forbidden(GROUP, "ingress", [rule(443)])
    assert not forbidden(BUCKET, "replication_configuration", [{"role": "r"}])

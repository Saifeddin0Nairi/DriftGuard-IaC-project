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
    ({"Action": "s3:*", "Principal": "*", "Condition": {"Bool": {"a": "b"}}}, 'now: Allow s3:* for anyone, if {"Bool": {"a": "b"}}')])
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

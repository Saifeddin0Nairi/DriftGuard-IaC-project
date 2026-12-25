from driftguard.baseline import filled_by_aws
from driftguard.detector import changes_in, fingerprint, only_filled, same, with_unresolved
from driftguard.inventory import nothing_left, unmanaged
from driftguard.rules import Change

STATE = {
    "aws_vpc.lab": {"type": "aws_vpc", "values": {"id": "vpc-1"}},
    "aws_security_group.admin": {"type": "aws_security_group", "values": {"id": "sg-1"}},
    "aws_s3_bucket.reports": {"type": "aws_s3_bucket", "values": {"bucket": "reports", "grant": "public"}},
}
REAL = {"aws_vpc": {"vpc-1": {}}, "aws_security_group": {"sg-1": {"name": "admin", "ingress": []}},
        "aws_s3_bucket": {"reports": {"name": "reports"}}, "aws_iam_role": {}}
NOTHING = {"aws_vpc": {}, "aws_security_group": {}, "aws_s3_bucket": {}, "aws_iam_role": {}}


def entry(before, after, *actions):
    return {"address": "aws_x.y", "type": "aws_x", "change": {"before": before, "after": after, "actions": list(actions)}}


def test_reading_the_plan():
    assert changes_in([entry({"a": 1}, {"a": 1}, "no-op")]) == []
    assert [c.attribute for c in changes_in([entry({"a": 1, "b": 1}, {"a": 2, "b": 1}, "update")])] == ["a"]
    assert changes_in([entry({"a": 1}, None, "delete")])[0].kind == "deleted"
    assert changes_in([entry(None, {"a": 1}, "create")])[0].kind == "created"


def test_null_and_empty_are_not_drift():
    assert changes_in([entry({"tags": None, "list": []}, {"tags": {}, "list": None}, "update")]) == []


def test_two_layouts_of_the_same_json_are_not_drift():
    assert same('{"a": 1, "b": [2]}', '{"b":[2],"a":1}')
    assert not same('{"a": 1}', '{"a": 2}')


def test_only_expected_differences_go_in_the_baseline(settings):
    class InCode:
        def resources(self): return {"aws_s3_bucket_versioning.r": {"type": "aws_s3_bucket_versioning", "values": {"bucket": "reports"}}}
    normal, rule = filled_by_aws(settings, InCode()), "aws_s3_bucket_server_side_encryption_configuration"
    assert normal(Change("x.r", rule, "rule", "changed", [{"a": 1, "b": None}], [{"a": 1, "b": 2}]))    # empty place filled
    assert not normal(Change("x.r", rule, "rule", "changed", [{"a": 1}], [{"a": 2}]))                    # other value
    assert not normal(Change("aws_s3_bucket.r", "aws_s3_bucket", "replication_configuration", "changed", [], [{"role": "r"}]))
    assert normal(Change("aws_s3_bucket.r", "aws_s3_bucket", "versioning", "changed", [False], [True], "reports"))        # echo
    assert not normal(Change("aws_s3_bucket.r", "aws_s3_bucket", "versioning", "changed", [False], [True], "other"))      # of what?
    assert not normal(Change("aws_s3_bucket.r", "aws_s3_bucket", "policy", "changed", "", "{}", "reports"))               # not in the code
    office = {"protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_blocks": ["10.0.0.0/24"]}
    assert not normal(Change("aws_security_group.a", "aws_security_group", "ingress", "changed", [], [office]))
    assert not normal(Change("aws_vpc.v", "aws_vpc", "*", "deleted", {"id": 1}))


def test_only_filled():
    assert only_filled([{"a": "x", "b": None}], [{"a": "x", "b": "new"}])
    assert not only_filled([{"a": "x"}], [{"a": "y"}])
    assert not only_filled(["one"], ["one", "two"])


def test_empty_emulator_is_not_twenty_alerts():
    assert nothing_left(STATE, NOTHING)
    assert not nothing_left(STATE, REAL)
    assert not nothing_left({}, NOTHING)                                   # nothing was deployed yet
    assert not nothing_left(STATE, {**NOTHING, "aws_vpc": {"vpc-1": {}}})  # one thing is left: real deletions


def test_resources_created_by_hand():
    extra = {**REAL, "aws_security_group": {**REAL["aws_security_group"], "sg-2": {"name": "quick-test", "ingress": []}},
             "aws_iam_role": {"intruder": {"name": "intruder"}}}
    assert unmanaged(STATE, REAL) == []
    assert [change.address for change in unmanaged(STATE, extra)] == [
        'aws_security_group "quick-test" (not in the code)', 'aws_iam_role "intruder" (not in the code)']


def test_a_change_that_terraform_forgot_is_still_reported():
    left = [{"address": "aws_s3_bucket.reports", "type": "aws_s3_bucket", "attribute": "grant", "before": "private"}]
    found = with_unresolved([], STATE, left)  # terraform says "no drift", but the state holds the bad value
    assert [(c.attribute, c.before, c.after) for c in found] == [("grant", "private", "public")]
    fixed = [Change("aws_s3_bucket.reports", "aws_s3_bucket", "grant", "changed", "public", "private")]
    assert with_unresolved(fixed, STATE, left) == []  # a human really fixed it


def test_fingerprint_depends_on_the_change_only():
    one = {"resource": "a", "attribute": "b", "kind": "changed", "after": 1}
    two = {**one, "resource": "z"}
    assert fingerprint([one, two]) == fingerprint([two, {**one, "title": "other words"}])
    assert fingerprint([one]) != fingerprint([{**one, "after": 2}])

"""A deployment must never hide or overwrite a manual change, and never write a value that nobody checked."""
from pathlib import Path

import pytest

from driftguard import deploy as module
from driftguard.baseline import store_baseline
from driftguard.deploy import deploy
from driftguard.detector import CLEAN, NOT_DEPLOYED, Check
from driftguard.settings import DriftGuardError

OPENED = {"address": "aws_security_group.admin", "type": "aws_security_group", "change": {
    "actions": ["update"], "before": {"description": "a"}, "after": {"description": "b"}}}


def new(address, after, unknown=None):
    return {"address": address, "type": address.split(".")[0], "change": {
        "actions": ["create"], "before": None, "after": after, "after_unknown": unknown or {}}}


class FakeTerraform:
    """Remembers what was applied. "drift" is what the refresh-only plan finds.

    "normal" is a list of plans: after each apply, Terraform knows more and the next one counts.
    """

    def __init__(self, folder: Path, drift=(), crash=False, normal=((),), needs=None):
        self.plans, self.drift, self.crash, self.applied = folder / "plans", list(drift), crash, []
        self.normal, self.edges, self.targets = list(normal), needs or {}, []

    def plan(self, name, *options):
        if name == "step":
            self.targets = [option.split("=", 1)[1] for option in options]
        return name == "baseline" and bool(self.drift), self.plans / f"{name}.tfplan"

    def show(self, file):
        entries = list(self.normal[0]) if file.stem in ("normal", "step") else []
        if file.stem == "step":
            entries = [entry for entry in entries if entry["address"] in self.targets]
        return {"resource_drift": self.drift, "planned_values": {}, "resource_changes": entries}

    def needs(self):
        return self.edges

    def apply(self, file):
        if self.crash:
            raise DriftGuardError("terraform apply failed")
        self.applied.append(file.stem if file.stem != "step" else tuple(self.targets))
        if file.stem in ("normal", "step") and len(self.normal) > 1:
            self.normal.pop(0)

    def resources(self):
        return {}


@pytest.fixture
def lab(settings, monkeypatch):
    settings.data.mkdir(parents=True)

    def prepare(check, **more):
        terraform = FakeTerraform(settings.data, **more)
        monkeypatch.setattr(module, "Terraform", lambda settings: terraform)
        monkeypatch.setattr(module, "run_check", lambda settings: (check, {"id": "INC-0001"}, True))
        monkeypatch.setattr(module, "emulator_answers", lambda settings: True)
        monkeypatch.setattr(module, "scan_plan", lambda settings, plan: [])
        monkeypatch.setattr(module, "real_resources", lambda settings: {"default network": {"vpc-1": {}}})
        return terraform
    return prepare


def unfinished(settings):
    return (settings.data / "deployment-unfinished").exists()


def test_no_deployment_during_drift(settings, lab, drift):
    terraform = lab(drift)
    with pytest.raises(DriftGuardError, match="REFUSED: somebody changed the lab by hand"):
        deploy(settings)
    assert terraform.applied == []


def test_a_normal_deployment(settings, lab):
    terraform = lab(Check(NOT_DEPLOYED, pending=["aws_vpc.lab"]))
    assert deploy(settings) == ["aws_vpc.lab"]
    assert terraform.applied == ["normal"] and not unfinished(settings)


def test_the_final_plan_can_stop_the_deployment(settings, lab, monkeypatch):
    terraform = lab(Check(NOT_DEPLOYED, pending=["aws_security_group.extra"]))
    monkeypatch.setattr(module, "scan_plan", lambda *args: [{"check": "CKV_AWS_24", "resource": "a.b", "reason": "SSH open"}])
    with pytest.raises(DriftGuardError, match="REFUSED: the final plan contains unsafe values"):
        deploy(settings)
    assert terraform.applied == [] and not unfinished(settings)


def test_nothing_to_deploy(settings, lab):
    terraform = lab(Check(CLEAN))
    assert deploy(settings) == [] and terraform.applied == []


def test_an_interrupted_deployment_is_remembered(settings, lab):
    lab(Check(NOT_DEPLOYED, pending=["aws_vpc.lab"]), crash=True)
    with pytest.raises(DriftGuardError):
        deploy(settings)
    assert unfinished(settings)


def test_a_manual_change_is_never_saved_in_the_baseline(settings):
    terraform = FakeTerraform(settings.data, drift=[OPENED])
    assert [change.attribute for change in store_baseline(terraform, lambda change: False)] == ["description"]
    assert terraform.applied == []
    assert store_baseline(terraform, lambda change: True) == []
    assert terraform.applied == ["baseline"]


def test_a_manual_change_during_the_deployment_is_reported(settings, lab):
    lab(Check(NOT_DEPLOYED, pending=["aws_vpc.lab"]), drift=[OPENED])
    with pytest.raises(DriftGuardError, match="changed during the deployment"):
        deploy(settings)


# ---------------------------------------------------------------- "known after apply"

BUCKET, POLICY, LIST = "aws_s3_bucket.b", "aws_iam_role_policy.p", "aws_iam_role_policies_exclusive.l"
FIRST = [new(BUCKET, {"bucket": "b"}, {"arn": True, "policy": True}), new(POLICY, {"name": "p"}, {"policy": True}), new(LIST, {"names": ["p"]})]
KNOWN = [new(POLICY, {"name": "p", "policy": "{}"}), new(LIST, {"names": ["p"]})]
WRITTEN = {"configuration": {"root_module": {"resources": [{"address": POLICY, "expressions": {"policy": {}}}, {"address": BUCKET, "expressions": {"bucket": {}}}]}}}


@pytest.fixture
def first_time(lab, monkeypatch):
    """The policy names a bucket that does not exist yet, and the list of policies needs the policy."""
    terraform = lab(Check(NOT_DEPLOYED, pending=["x"]), normal=(FIRST, KNOWN), needs={POLICY: {BUCKET}, LIST: {POLICY}})
    show = terraform.show
    terraform.show = lambda file: {**show(file), **WRITTEN}
    return terraform


def test_a_value_that_nobody_can_check_waits(settings, first_time):
    said = []
    deploy(settings, say=said.append)
    assert first_time.applied == [(BUCKET,), "normal"] and not unfinished(settings)
    assert len(said) == 1 and said[0].endswith("next step: aws_iam_role_policy.p")


def test_the_value_is_checked_when_terraform_knows_it(settings, first_time, monkeypatch):
    """The first version of DriftGuard deployed "iam:*" like this, and called the lab clean."""
    monkeypatch.setattr(module, "scan_plan", lambda settings, plan: [
        {"check": "DG-IAM-01", "resource": entry["address"], "reason": "x"} for entry in plan["resource_changes"] if entry["change"]["after"].get("policy")])
    with pytest.raises(DriftGuardError, match="DG-IAM-01  aws_iam_role_policy.p"):
        deploy(settings)
    assert first_time.applied == [(BUCKET,)] and not unfinished(settings)


def test_a_value_that_will_never_be_known_is_refused(settings, lab):
    terraform = lab(Check(NOT_DEPLOYED, pending=["x"]), normal=([new(POLICY, {}, {"policy": True})],))
    with pytest.raises(DriftGuardError, match="cannot check these values before they exist:\n    aws_iam_role_policy.p: policy"):
        deploy(settings)
    assert terraform.applied == []


def test_a_replaced_resource_can_be_a_part_of_a_step(settings, first_time):
    """It is not a target, but Terraform adds it when a target needs it. It was checked in the big plan."""
    old = {**new("aws_vpc.v", {"cidr": "10.0.0.0/8"}), "change": {"actions": ["delete", "create"], "before": {}, "after": {"cidr": "10.0.0.0/8"}, "after_unknown": {}}}
    first_time.normal[0] = [*first_time.normal[0], old]
    show = first_time.show
    first_time.show = lambda file: {**show(file), **({"resource_changes": [show(file)["resource_changes"][0], old]} if file.stem == "step" else {})}
    deploy(settings)
    assert first_time.applied == [(BUCKET,), "normal"]


def test_the_smaller_plan_must_be_a_part_of_the_checked_one(settings, first_time):
    show = first_time.show
    first_time.show = lambda file: {**show(file), **({"resource_changes": [new(BUCKET, {"bucket": "other"})]} if file.stem == "step" else {})}
    with pytest.raises(DriftGuardError, match="is not the one that was checked"):
        deploy(settings)
    assert first_time.applied == []

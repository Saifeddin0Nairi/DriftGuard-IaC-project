"""A deployment must never hide or overwrite a manual change."""
from pathlib import Path

import pytest

from driftguard import repair as module
from driftguard.detector import CLEAN, NOT_DEPLOYED, Check
from driftguard.repair import deploy, store_baseline
from driftguard.settings import DriftGuardError

OPENED = {"address": "aws_security_group.admin", "type": "aws_security_group", "change": {
    "actions": ["update"], "before": {"ingress": [1]}, "after": {"ingress": [1, 2]}}}


class FakeTerraform:
    """Remembers what was applied. "drift" is what the refresh-only plan finds."""

    def __init__(self, folder: Path, drift=(), crash=False):
        self.plans, self.drift, self.crash, self.applied = folder / "plans", list(drift), crash, []

    def plan(self, name, *options):
        return name == "baseline" and bool(self.drift), self.plans / f"{name}.tfplan"

    def show(self, file):
        return {"resource_drift": self.drift, "planned_values": {}}

    def apply(self, file):
        if self.crash:
            raise DriftGuardError("terraform apply failed")
        self.applied.append(file.stem)

    def resources(self):
        return {}


@pytest.fixture
def lab(settings, monkeypatch):
    settings.data.mkdir(parents=True)

    def prepare(check, **more):
        terraform = FakeTerraform(settings.data, **more)
        monkeypatch.setattr(module, "Terraform", lambda settings: terraform)
        monkeypatch.setattr(module, "check", lambda *args: check)
        monkeypatch.setattr(module, "emulator_answers", lambda settings: True)
        monkeypatch.setattr(module, "scan_plan", lambda *args: [])
        monkeypatch.setattr(module, "real_resources", lambda settings: {"default network": {"vpc-1": {}}})
        return terraform
    return prepare


def test_no_deployment_during_drift(settings, lab, drift):
    terraform = lab(drift)
    with pytest.raises(DriftGuardError, match="REFUSED: somebody changed the lab by hand"):
        deploy(settings)
    assert terraform.applied == []


def test_a_normal_deployment(settings, lab):
    terraform = lab(Check(NOT_DEPLOYED, pending=["aws_vpc.lab"]))
    assert deploy(settings) == ["aws_vpc.lab"]
    assert terraform.applied == ["normal"]
    assert not (settings.data / "deployment-unfinished").exists()


def test_the_final_plan_can_stop_the_deployment(settings, lab, monkeypatch):
    terraform = lab(Check(NOT_DEPLOYED, pending=["aws_security_group.extra"]))
    monkeypatch.setattr(module, "scan_plan", lambda *args: [{"check": "CKV_AWS_24", "resource": "a.b", "reason": "SSH open"}])
    with pytest.raises(DriftGuardError, match="REFUSED: the final plan contains unsafe values"):
        deploy(settings)
    assert terraform.applied == [] and not (settings.data / "deployment-unfinished").exists()


def test_nothing_to_deploy(settings, lab):
    terraform = lab(Check(CLEAN))
    assert deploy(settings) == [] and terraform.applied == []


def test_an_interrupted_deployment_is_remembered(settings, lab):
    lab(Check(NOT_DEPLOYED, pending=["aws_vpc.lab"]), crash=True)
    with pytest.raises(DriftGuardError):
        deploy(settings)
    assert (settings.data / "deployment-unfinished").exists()


def test_a_manual_change_is_never_saved_in_the_baseline(settings):
    terraform = FakeTerraform(settings.data, drift=[OPENED])
    assert [change.attribute for change in store_baseline(terraform, lambda change: False)] == ["ingress"]
    assert terraform.applied == []
    assert store_baseline(terraform, lambda change: True) == []
    assert terraform.applied == ["baseline"]


def test_a_manual_change_during_the_deployment_is_reported(settings, lab):
    lab(Check(NOT_DEPLOYED, pending=["aws_vpc.lab"]), drift=[OPENED])
    with pytest.raises(DriftGuardError, match="changed during the deployment"):
        deploy(settings)
